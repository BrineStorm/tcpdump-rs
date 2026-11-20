// Copyright (c) 1988, 1989, 1990, 1991, 1993, 1994, 1995, 1996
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
//
//  Optimization module for BPF code intermediate representation.

//! The conversion of the flow graph into a BPF program, after optimize.c of
//! libpcap. The optimizer itself comes later.

use super::bpf::{BPF_JA, BPF_JMP, BpfInsn, bpf_class};
use super::gencode::{Block, Icode};

/// `NOP`, a statement the optimizer removed.
const NOP: i32 = -1;

/// The number of statements in the list that the optimizer kept.
///
/// optimize.c, slength.
fn slength(ic: &Icode, mut s: Option<usize>) -> u32 {
    let mut n = 0;
    while let Some(i) = s {
        if ic.stmts[i].code != NOP {
            n += 1;
        }
        s = ic.stmts[i].next;
    }
    n
}

/// Marks the block, or gives false when it is marked already.
fn mark(ic: &mut Icode, b: usize) -> bool {
    if ic.blocks[b].mark == ic.cur_mark {
        return false;
    }
    ic.blocks[b].mark = ic.cur_mark;
    true
}

/// The number of instructions the blocks reachable from `root` take.
///
/// optimize.c, count_stmts. The C code recurses, and the stack here keeps
/// deep programs off the thread stack.
fn count_stmts(ic: &mut Icode, root: usize) -> u32 {
    let mut n = 0u32;
    let mut stack = vec![root];
    while let Some(b) = stack.pop() {
        if !mark(ic, b) {
            continue;
        }
        let Block {
            stmts,
            jt,
            jf,
            longjt,
            longjf,
            ..
        } = ic.blocks[b];
        n = n
            .wrapping_add(slength(ic, stmts))
            .wrapping_add(1 + longjt + longjf);
        stack.extend(jf);
        stack.extend(jt);
    }
    n
}

/// A step of the walk of convert_code_r.
enum Step {
    Enter(usize),
    Emit(usize),
}

/// The state of one conversion, `conv_state_t`.
struct Conv {
    insns: Vec<BpfInsn>,
    ftail: usize,
}

/// Converts the flow graph into instructions. Gives `Ok(false)` when a
/// branch needs an extra jump and the conversion has to start again.
///
/// optimize.c, convert_code_r. The blocks go to the end of the program
/// first, the false branch before the true one, like in the recursion of
/// the C code.
fn convert_code(ic: &mut Icode, conv: &mut Conv, root: usize) -> Result<bool, String> {
    let mut stack = vec![Step::Enter(root)];
    while let Some(step) = stack.pop() {
        match step {
            Step::Enter(b) => {
                if !mark(ic, b) {
                    continue;
                }
                let block = &ic.blocks[b];
                stack.push(Step::Emit(b));
                stack.extend(block.jt.map(Step::Enter));
                stack.extend(block.jf.map(Step::Enter));
            }
            Step::Emit(b) => {
                if !emit_block(ic, conv, b)? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

fn ljerr(what: &str, off: u32) -> String {
    format!("{what} for block-local relative jump: off={}", off as i32)
}

fn emit_block(ic: &mut Icode, conv: &mut Conv, b: usize) -> Result<bool, String> {
    let Block {
        code,
        k,
        stmts,
        jt,
        jf,
        longjt,
        longjf,
        ..
    } = ic.blocks[b];
    let slen = slength(ic, stmts);
    conv.ftail -= (slen + 1 + longjt + longjf) as usize;
    let mut dst = conv.ftail;
    let p_offset = dst as i32;
    ic.blocks[b].offset = p_offset;

    // The first `slen` statements of the list, with those the optimizer
    // removed, like `offset[]` of the C code.
    let mut offset = Vec::new();
    let mut src = stmts;
    while let Some(i) = src {
        if offset.len() as u32 == slen {
            break;
        }
        offset.push(i);
        src = ic.stmts[i].next;
    }

    let mut off = 0u32;
    let mut src = stmts;
    while let Some(i) = src {
        let s = ic.stmts[i];
        src = s.next;
        if s.code == NOP {
            continue;
        }
        let insn = &mut conv.insns[dst];
        insn.code = s.code as u16;
        insn.k = s.k;
        let class = bpf_class(s.code as u16);
        if class == BPF_JMP && s.code as u16 != BPF_JMP | BPF_JA && off != slen.wrapping_sub(2) {
            let (Some(st), Some(sf)) = (s.jt, s.jf) else {
                return Err(ljerr("no jmp destination", off));
            };
            let mut jt = None;
            let mut jf = None;
            for (i, &stmt) in offset.iter().enumerate() {
                let rel = (i as u32).wrapping_sub(off).wrapping_sub(1);
                for (target, jump) in [(st, &mut jt), (sf, &mut jf)] {
                    if stmt == target {
                        if jump.is_some() {
                            return Err(ljerr("multiple matches", off));
                        }
                        let Ok(rel) = u8::try_from(rel) else {
                            return Err(ljerr("out-of-range jump", off));
                        };
                        *jump = Some(rel);
                    }
                }
            }
            let (Some(jt), Some(jf)) = (jt, jf) else {
                return Err(ljerr("no destination found", off));
            };
            let insn = &mut conv.insns[dst];
            insn.jt = jt;
            insn.jf = jf;
        }
        dst += 1;
        off += 1;
    }

    conv.insns[dst].code = code as u16;
    conv.insns[dst].k = k;
    if let (Some(jt), Some(jf)) = (jt, jf) {
        let mut extrajmps = 0u8;
        let base = (p_offset as u32).wrapping_add(slen);
        for (target, long, is_true) in [(jt, longjt, true), (jf, longjf, false)] {
            let target_offset = ic.blocks[target].offset as u32;
            let off = target_offset.wrapping_sub(base).wrapping_sub(1);
            let field = match u8::try_from(off) {
                Ok(off) => off,
                Err(_) => {
                    if long == 0 {
                        // Mark the branch and start again.
                        if is_true {
                            ic.blocks[b].longjt += 1;
                        } else {
                            ic.blocks[b].longjf += 1;
                        }
                        return Ok(false);
                    }
                    let field = extrajmps;
                    extrajmps += 1;
                    let extra = &mut conv.insns[dst + usize::from(extrajmps)];
                    extra.code = BPF_JMP | BPF_JA;
                    extra.k = off.wrapping_sub(u32::from(extrajmps));
                    field
                }
            };
            if is_true {
                conv.insns[dst].jt = field;
            } else {
                conv.insns[dst].jf = field;
            }
        }
    }
    Ok(true)
}

/// Converts the flow graph from `root` into a BPF program.
///
/// optimize.c, icode_to_fcode.
pub(super) fn icode_to_fcode(ic: &mut Icode, root: usize) -> Result<Vec<BpfInsn>, String> {
    loop {
        ic.cur_mark += 1;
        let n = count_stmts(ic, root) as usize;
        let mut conv = Conv {
            insns: vec![BpfInsn::default(); n],
            ftail: n,
        };
        ic.cur_mark += 1;
        if convert_code(ic, &mut conv, root)? {
            return Ok(conv.insns);
        }
    }
}
