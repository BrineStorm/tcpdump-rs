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

//! The optimizer of the flow graph and its conversion into a BPF program,
//! after optimize.c of libpcap.
//!
//! The optimizer keeps the order in which the C code walks blocks, edges and
//! values, because that order decides which of the equal programs it
//! gives. The C code recurses over the graph, and the walks here use a stack
//! with the same order instead.

use super::bpf::{
    BPF_A, BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_B, BPF_DIV, BPF_H, BPF_IMM, BPF_IND, BPF_JA,
    BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_LDX, BPF_LEN, BPF_LSH,
    BPF_MEM, BPF_MEMWORDS, BPF_MISC, BPF_MOD, BPF_MSH, BPF_MUL, BPF_NEG, BPF_OR, BPF_RET, BPF_RSH,
    BPF_ST, BPF_STX, BPF_SUB, BPF_TAX, BPF_TXA, BPF_W, BPF_X, BPF_XOR, BpfInsn, bpf_class,
    bpf_miscop, bpf_mode, bpf_op, bpf_rval, bpf_src,
};
use super::gencode::{Block, Icode, Stmt};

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

/// The atoms are the words of the scratch memory, then `A` and `X`.
/// `AX_ATOM` stands for the use of both registers.
const A_ATOM: usize = BPF_MEMWORDS as usize;
const X_ATOM: usize = A_ATOM + 1;
const N_ATOMS: usize = A_ATOM + 2;
const AX_ATOM: usize = N_ATOMS;

/// The value number of a value nothing is known about.
const VAL_UNKNOWN: u32 = 0;

/// The size of the hash table of value numbers.
const MODULUS: usize = 213;

const BITS_PER_WORD: usize = 32;

/// A BPF opcode as the C code keeps it, in an `int`.
const fn c(code: u16) -> i32 {
    code as i32
}

const LD_IMM: i32 = c(BPF_LD | BPF_IMM);
const LD_LEN: i32 = c(BPF_LD | BPF_LEN);
const LD_MEM: i32 = c(BPF_LD | BPF_MEM);
const LD_ABS_W: i32 = c(BPF_LD | BPF_ABS | BPF_W);
const LD_ABS_H: i32 = c(BPF_LD | BPF_ABS | BPF_H);
const LD_ABS_B: i32 = c(BPF_LD | BPF_ABS | BPF_B);
const LD_IND_W: i32 = c(BPF_LD | BPF_IND | BPF_W);
const LD_IND_H: i32 = c(BPF_LD | BPF_IND | BPF_H);
const LD_IND_B: i32 = c(BPF_LD | BPF_IND | BPF_B);
const LDX_IMM: i32 = c(BPF_LDX | BPF_IMM);
const LDX_MEM: i32 = c(BPF_LDX | BPF_MEM);
const LDX_MSH_B: i32 = c(BPF_LDX | BPF_MSH | BPF_B);
const ST: i32 = c(BPF_ST);
const STX: i32 = c(BPF_STX);
const ALU_NEG: i32 = c(BPF_ALU | BPF_NEG);
const MISC_TAX: i32 = c(BPF_MISC | BPF_TAX);
const MISC_TXA: i32 = c(BPF_MISC | BPF_TXA);
const JMP_JEQ_K: i32 = c(BPF_JMP | BPF_JEQ | BPF_K);
const JMP_JSET_K: i32 = c(BPF_JMP | BPF_JSET | BPF_K);
const RET_K: i32 = c(BPF_RET | BPF_K);

/// The operations of the ALU with two operands.
const ALU_OPS: [u16; 10] = [
    BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_MOD, BPF_AND, BPF_OR, BPF_XOR, BPF_LSH, BPF_RSH,
];

/// The field of an opcode, for opcodes that are not `NOP`.
fn class(code: i32) -> u16 {
    bpf_class(code as u16)
}

fn src(code: i32) -> u16 {
    bpf_src(code as u16)
}

/// The message for the places where the C code calls `abort()`.
fn abort() -> String {
    "the optimizer of libpcap stops the program on this filter".to_string()
}

/// The atom a statement reads, optimize.c, atomuse.
fn atomuse(code: i32, k: u32) -> Option<usize> {
    if code == NOP {
        return None;
    }
    let code = code as u16;
    match bpf_class(code) {
        BPF_RET => match bpf_rval(code) {
            BPF_A => Some(A_ATOM),
            BPF_X => Some(X_ATOM),
            _ => None,
        },
        BPF_LD | BPF_LDX => match bpf_mode(code) {
            BPF_IND => Some(X_ATOM),
            BPF_MEM => Some(k as usize),
            _ => None,
        },
        BPF_ST => Some(A_ATOM),
        BPF_STX => Some(X_ATOM),
        BPF_JMP | BPF_ALU if bpf_src(code) == BPF_X => Some(AX_ATOM),
        BPF_JMP | BPF_ALU => Some(A_ATOM),
        _ if bpf_miscop(code) == BPF_TXA => Some(X_ATOM),
        _ => Some(A_ATOM),
    }
}

/// The atom a statement writes, optimize.c, atomdef.
fn atomdef(code: i32, k: u32) -> Option<usize> {
    if code == NOP {
        return None;
    }
    let code = code as u16;
    match bpf_class(code) {
        BPF_LD | BPF_ALU => Some(A_ATOM),
        BPF_LDX => Some(X_ATOM),
        BPF_ST | BPF_STX => Some(k as usize),
        BPF_MISC if bpf_miscop(code) == BPF_TAX => Some(X_ATOM),
        BPF_MISC => Some(A_ATOM),
        _ => None,
    }
}

const fn atommask(atom: usize) -> u32 {
    1 << atom
}

/// Adds the atom a statement reads to `uses` unless the block defined it
/// before, the part of compute_local_ud that runs for statements and for
/// the branch.
fn add_use(atom: usize, def: u32, uses: &mut u32) {
    if atom == AX_ATOM {
        if def & atommask(X_ATOM) == 0 {
            *uses |= atommask(X_ATOM);
        }
        if def & atommask(A_ATOM) == 0 {
            *uses |= atommask(A_ATOM);
        }
    } else if def & atommask(atom) == 0 {
        *uses |= atommask(atom);
    }
}

/// Removes a statement when the atom it writes already has the value,
/// optimize.c, vstore.
fn vstore(s: &mut Stmt, val: &mut [u32; N_ATOMS], atom: usize, newval: u32, alter: bool) {
    if alter && newval != VAL_UNKNOWN && val[atom] == newval {
        s.code = NOP;
    } else {
        val[atom] = newval;
    }
}

/// The first statement of the list the optimizer kept, optimize.c,
/// this_op.
fn this_op(ic: &Icode, mut s: Option<usize>) -> Option<usize> {
    while let Some(i) = s {
        if ic.stmts[i].code != NOP {
            break;
        }
        s = ic.stmts[i].next;
    }
    s
}

/// A branch field of a block, the `struct block **` of or_pullup and
/// and_pullup. True names `JT`.
#[derive(Clone, Copy)]
struct Slot(usize, bool);

fn get(ic: &Icode, Slot(b, is_true): Slot) -> Option<usize> {
    let block = &ic.blocks[b];
    if is_true { block.jt } else { block.jf }
}

fn set(ic: &mut Icode, Slot(b, is_true): Slot, to: Option<usize>) {
    let block = &mut ic.blocks[b];
    if is_true {
        block.jt = to;
    } else {
        block.jf = to;
    }
}

/// `struct valnode`, a value number with the operation that gives it.
#[derive(Clone, Copy)]
struct ValNode {
    code: i32,
    v0: u32,
    v1: u32,
    val: u32,
    next: Option<usize>,
}

/// `struct vmapinfo`, what is known about a value number.
#[derive(Clone, Copy, Default)]
struct VmapInfo {
    is_const: bool,
    const_val: u32,
}

/// A step of the walk of find_levels_r.
enum LevelStep {
    Enter(usize),
    Exit(usize),
}

/// `opt_state_t`, the state of one optimization. The fields of `struct
/// block` and `struct edge` that only the optimizer uses live here. The
/// vectors with a block field go by the index of the block in `Icode`.
/// The bit sets go by the number the optimizer gave the block, and the
/// edge of the true branch of block `i` has number `i`, the edge of the
/// false branch `n_blocks + i`.
struct Opt {
    done: bool,
    non_branch_movement_performed: bool,
    root: usize,
    /// The blocks by their numbers.
    blocks: Vec<usize>,
    nodewords: usize,
    edgewords: usize,
    /// The first block of each level, the others follow `link`.
    levels: Vec<Option<usize>>,
    /// The dominator sets of the blocks.
    dom: Vec<u32>,
    /// The dominator sets of the edges.
    edom: Vec<u32>,
    edge_code: Vec<i32>,
    edge_next: Vec<Option<usize>>,
    id: Vec<usize>,
    level: Vec<usize>,
    link: Vec<Option<usize>>,
    in_edges: Vec<Option<usize>>,
    kill: Vec<u32>,
    in_use: Vec<u32>,
    out_use: Vec<u32>,
    oval: Vec<u32>,
    val: Vec<[u32; N_ATOMS]>,
    hashtbl: [Option<usize>; MODULUS],
    curval: u32,
    vmap: Vec<VmapInfo>,
    vnodes: Vec<ValNode>,
}

/// Optimizes the flow graph from `root` and gives the new root.
///
/// optimize.c, bpf_optimize.
pub(super) fn bpf_optimize(ic: &mut Icode, root: usize) -> Result<usize, String> {
    let mut opt = Opt::new(ic, root)?;
    opt.opt_loop(ic, false)?;
    opt.opt_loop(ic, true)?;
    opt.intern_blocks(ic);
    Ok(opt_root(ic, root))
}

/// Moves the statements of the root down to the first block that is not a
/// branch to one place, optimize.c, opt_root.
fn opt_root(ic: &mut Icode, root: usize) -> usize {
    let s = ic.blocks[root].stmts.take();
    let mut b = root;
    while class(ic.blocks[b].code) == BPF_JMP && ic.blocks[b].jt == ic.blocks[b].jf {
        let Some(next) = ic.blocks[b].jt else { break };
        b = next;
    }
    let tmp = ic.blocks[b].stmts;
    ic.blocks[b].stmts = match (s, tmp) {
        (Some(s), Some(tmp)) => {
            let mut last = s;
            while let Some(next) = ic.stmts[last].next {
                last = next;
            }
            ic.stmts[last].next = Some(tmp);
            Some(s)
        }
        // The C code dereferences the empty list here. Keeping the
        // statements of the block is what it means.
        (None, tmp) => tmp,
        (s, None) => s,
    };
    // A return needs no statements.
    if class(ic.blocks[b].code) == BPF_RET {
        ic.blocks[b].stmts = None;
    }
    b
}

impl Opt {
    /// Numbers the blocks and sets up the state, optimize.c, opt_init and
    /// number_blks_r.
    fn new(ic: &mut Icode, root: usize) -> Result<Opt, String> {
        let nb = ic.blocks.len();
        let mut id = vec![0; nb];
        let mut blocks = Vec::new();
        ic.cur_mark += 1;
        // Preorder with the true branch first, like the recursion.
        let mut stack = vec![root];
        while let Some(b) = stack.pop() {
            if !mark(ic, b) {
                continue;
            }
            id[b] = blocks.len();
            blocks.push(b);
            stack.extend(ic.blocks[b].jf);
            stack.extend(ic.blocks[b].jt);
        }
        let n = blocks.len();
        if n == 0 {
            return Err(
                "filter has no instructions; please report this as a libpcap issue".to_string(),
            );
        }
        // The value arrays have one entry for each word of the scratch
        // memory, and the generator uses no other words.
        for &b in &blocks {
            let mut s = ic.blocks[b].stmts;
            while let Some(i) = s {
                let Stmt { code, k, next, .. } = ic.stmts[i];
                let memory = [LD_MEM, LDX_MEM, ST, STX].contains(&code);
                if memory && k >= BPF_MEMWORDS {
                    return Err(abort());
                }
                s = next;
            }
        }
        let nodewords = n / BITS_PER_WORD + 1;
        let edgewords = 2 * n / BITS_PER_WORD + 1;
        Ok(Opt {
            done: false,
            non_branch_movement_performed: false,
            root,
            blocks,
            nodewords,
            edgewords,
            levels: vec![None; n],
            dom: vec![0; n * nodewords],
            edom: vec![0; 2 * n * edgewords],
            edge_code: vec![0; 2 * n],
            edge_next: vec![None; 2 * n],
            id,
            level: vec![0; nb],
            link: vec![None; nb],
            in_edges: vec![None; nb],
            kill: vec![0; nb],
            in_use: vec![0; nb],
            out_use: vec![0; nb],
            oval: vec![0; nb],
            val: vec![[0; N_ATOMS]; nb],
            hashtbl: [None; MODULUS],
            curval: 0,
            vmap: vec![VmapInfo::default()],
            vnodes: Vec::new(),
        })
    }

    fn n_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// The block an edge leaves.
    fn edge_pred(&self, e: usize) -> usize {
        self.blocks[e % self.n_blocks()]
    }

    /// The block an edge enters.
    fn edge_succ(&self, ic: &Icode, e: usize) -> Option<usize> {
        get(ic, Slot(self.edge_pred(e), e < self.n_blocks()))
    }

    fn set_edge_succ(&self, ic: &mut Icode, e: usize, to: Option<usize>) {
        set(ic, Slot(self.edge_pred(e), e < self.n_blocks()), to);
    }

    /// The edges of the true and the false branch of a block.
    fn et(&self, b: usize) -> usize {
        self.id[b]
    }

    fn ef(&self, b: usize) -> usize {
        self.n_blocks() + self.id[b]
    }

    /// The blocks of a level in the order of the list.
    fn level_blocks(&self, level: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut p = self.levels.get(level).copied().flatten();
        while let Some(b) = p {
            out.push(b);
            p = self.link[b];
        }
        out
    }

    /// Marks that the optimizer changed something other than a branch.
    fn moved(&mut self) {
        self.non_branch_movement_performed = true;
        self.done = false;
    }

    /// optimize.c, opt_loop.
    fn opt_loop(&mut self, ic: &mut Icode, do_stmts: bool) -> Result<(), String> {
        let mut loop_count = 0;
        loop {
            self.done = true;
            self.non_branch_movement_performed = false;
            self.find_levels(ic);
            self.find_dom(ic);
            // find_closure of the C code fills sets that nothing reads.
            self.find_ud(ic);
            self.find_edom(ic);
            self.opt_blks(ic, do_stmts)?;
            if self.done {
                break;
            }
            // Branch changes alone can go back and forth forever, so the
            // C code gives up after 100 rounds of them.
            if self.non_branch_movement_performed {
                loop_count = 0;
            } else {
                loop_count += 1;
                if loop_count >= 100 {
                    self.done = true;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Sorts the blocks into levels by the length of the longest path to a
    /// return, optimize.c, find_levels and find_levels_r.
    fn find_levels(&mut self, ic: &mut Icode) {
        self.levels.fill(None);
        ic.cur_mark += 1;
        let mut stack = vec![LevelStep::Enter(self.root)];
        while let Some(step) = stack.pop() {
            match step {
                LevelStep::Enter(b) => {
                    if !mark(ic, b) {
                        continue;
                    }
                    self.link[b] = None;
                    stack.push(LevelStep::Exit(b));
                    if let (Some(jt), Some(jf)) = (ic.blocks[b].jt, ic.blocks[b].jf) {
                        stack.push(LevelStep::Enter(jf));
                        stack.push(LevelStep::Enter(jt));
                    }
                }
                LevelStep::Exit(b) => {
                    let level = match (ic.blocks[b].jt, ic.blocks[b].jf) {
                        (Some(jt), Some(jf)) => self.level[jt].max(self.level[jf]) + 1,
                        _ => 0,
                    };
                    self.level[b] = level;
                    if level >= self.levels.len() {
                        self.levels.resize(level + 1, None);
                    }
                    self.link[b] = self.levels[level];
                    self.levels[level] = Some(b);
                }
            }
        }
    }

    /// The levels from the root down to the returns.
    fn levels_down(&self) -> std::iter::Rev<std::ops::RangeInclusive<usize>> {
        (0..=self.level[self.root]).rev()
    }

    /// Finds the dominators of the blocks, optimize.c, find_dom.
    fn find_dom(&mut self, ic: &Icode) {
        let nw = self.nodewords;
        self.dom.fill(0xFFFF_FFFF);
        let r = self.id[self.root] * nw;
        self.dom[r..r + nw].fill(0);
        for level in self.levels_down() {
            for b in self.level_blocks(level) {
                let id = self.id[b];
                self.dom[id * nw + id / BITS_PER_WORD] |= 1 << (id % BITS_PER_WORD);
                let (Some(jt), Some(jf)) = (ic.blocks[b].jt, ic.blocks[b].jf) else {
                    continue;
                };
                for child in [jt, jf] {
                    let to = self.id[child] * nw;
                    for w in 0..nw {
                        self.dom[to + w] &= self.dom[id * nw + w];
                    }
                }
            }
        }
    }

    fn dom_member(&self, b: usize, of: usize) -> bool {
        let id = self.id[of];
        self.dom[self.id[b] * self.nodewords + id / BITS_PER_WORD] & (1 << (id % BITS_PER_WORD))
            != 0
    }

    /// Adds an edge to its own dominators and passes them on, optimize.c,
    /// propedom.
    fn propedom(&mut self, ic: &Icode, e: usize) {
        let ew = self.edgewords;
        self.edom[e * ew + e / BITS_PER_WORD] |= 1 << (e % BITS_PER_WORD);
        if let Some(succ) = self.edge_succ(ic, e) {
            for to in [self.et(succ), self.ef(succ)] {
                for w in 0..ew {
                    self.edom[to * ew + w] &= self.edom[e * ew + w];
                }
            }
        }
    }

    /// Finds the dominators of the edges, optimize.c, find_edom.
    fn find_edom(&mut self, ic: &Icode) {
        let ew = self.edgewords;
        self.edom.fill(0xFFFF_FFFF);
        for e in [self.et(self.root), self.ef(self.root)] {
            self.edom[e * ew..(e + 1) * ew].fill(0);
        }
        for level in self.levels_down() {
            for b in self.level_blocks(level) {
                self.propedom(ic, self.et(b));
                self.propedom(ic, self.ef(b));
            }
        }
    }

    /// The atoms a block reads before it writes them and the atoms it
    /// writes first, optimize.c, compute_local_ud.
    fn compute_local_ud(&mut self, ic: &Icode, b: usize) {
        let (mut def, mut uses, mut killed) = (0, 0, 0);
        let mut s = ic.blocks[b].stmts;
        while let Some(i) = s {
            let Stmt { code, k, next, .. } = ic.stmts[i];
            s = next;
            if code == NOP {
                continue;
            }
            if let Some(atom) = atomuse(code, k) {
                add_use(atom, def, &mut uses);
            }
            if let Some(atom) = atomdef(code, k) {
                if uses & atommask(atom) == 0 {
                    killed |= atommask(atom);
                }
                def |= atommask(atom);
            }
        }
        let Block { code, k, .. } = ic.blocks[b];
        if class(code) == BPF_JMP
            && let Some(atom) = atomuse(code, k)
        {
            add_use(atom, def, &mut uses);
        }
        self.kill[b] = killed;
        self.in_use[b] = uses;
    }

    /// Finds the atoms each block and its successors read, optimize.c,
    /// find_ud.
    fn find_ud(&mut self, ic: &Icode) {
        for level in self.levels_down() {
            for p in self.level_blocks(level) {
                self.compute_local_ud(ic, p);
                self.out_use[p] = 0;
            }
        }
        for level in 1..=self.level[self.root] {
            for p in self.level_blocks(level) {
                let (Some(jt), Some(jf)) = (ic.blocks[p].jt, ic.blocks[p].jf) else {
                    continue;
                };
                self.out_use[p] |= self.in_use[jt] | self.in_use[jf];
                self.in_use[p] |= self.out_use[p] & !self.kill[p];
            }
        }
    }

    /// optimize.c, init_val.
    fn init_val(&mut self) {
        self.curval = 0;
        self.vnodes.clear();
        self.vmap.clear();
        self.vmap.push(VmapInfo::default());
        self.hashtbl = [None; MODULUS];
    }

    fn vmap(&self, v: u32) -> VmapInfo {
        self.vmap.get(v as usize).copied().unwrap_or_default()
    }

    /// The value number of an operation on two value numbers, optimize.c,
    /// F.
    fn f(&mut self, code: i32, v0: u32, v1: u32) -> u32 {
        let hash = ((code as u32) ^ (v0 << 4) ^ (v1 << 8)) as usize % MODULUS;
        let mut p = self.hashtbl[hash];
        while let Some(i) = p {
            let node = self.vnodes[i];
            if node.code == code && node.v0 == v0 && node.v1 == v1 {
                return node.val;
            }
            p = node.next;
        }
        self.curval += 1;
        let val = self.curval;
        let code16 = code as u16;
        if bpf_mode(code16) == BPF_IMM && matches!(bpf_class(code16), BPF_LD | BPF_LDX) {
            let at = val as usize;
            if self.vmap.len() <= at {
                self.vmap.resize(at + 1, VmapInfo::default());
            }
            self.vmap[at] = VmapInfo {
                is_const: true,
                const_val: v0,
            };
        }
        self.vnodes.push(ValNode {
            code,
            v0,
            v1,
            val,
            next: self.hashtbl[hash],
        });
        self.hashtbl[hash] = Some(self.vnodes.len() - 1);
        val
    }

    /// The value number of a constant, `K` of optimize.c.
    fn k(&mut self, i: u32) -> u32 {
        self.f(c(BPF_LD | BPF_IMM | BPF_W), i, 0)
    }

    /// Replaces an operation on two constants with its result, optimize.c,
    /// fold_op.
    fn fold_op(&mut self, s: &mut Stmt, v0: u32, v1: u32) -> Result<(), String> {
        let a = self.vmap(v0).const_val;
        let b = self.vmap(v1).const_val;
        s.k = match bpf_op(s.code as u16) {
            BPF_ADD => a.wrapping_add(b),
            BPF_SUB => a.wrapping_sub(b),
            BPF_MUL => a.wrapping_mul(b),
            BPF_DIV => a.checked_div(b).ok_or("division by zero")?,
            BPF_MOD => a.checked_rem(b).ok_or("modulo by zero")?,
            BPF_AND => a & b,
            BPF_OR => a | b,
            BPF_XOR => a ^ b,
            // A shift by 32 bits or more gives 0, like on the machines
            // the C code was written for.
            BPF_LSH => a.checked_shl(b).unwrap_or(0),
            BPF_RSH => a.checked_shr(b).unwrap_or(0),
            _ => return Err(abort()),
        };
        s.code = LD_IMM;
        self.moved();
        Ok(())
    }

    /// Finds the value numbers of a statement and simplifies it when
    /// `alter` is set, optimize.c, opt_stmt.
    fn opt_stmt(
        &mut self,
        s: &mut Stmt,
        val: &mut [u32; N_ATOMS],
        alter: bool,
    ) -> Result<(), String> {
        let code = s.code;
        match code {
            LD_ABS_W | LD_ABS_H | LD_ABS_B => {
                let v = self.f(code, s.k, 0);
                vstore(s, val, A_ATOM, v, alter);
            }
            LD_IND_W | LD_IND_H | LD_IND_B => {
                let mut v = val[X_ATOM];
                if alter && self.vmap(v).is_const {
                    s.code = c(BPF_LD | BPF_ABS) | (code & 0x18);
                    s.k = s.k.wrapping_add(self.vmap(v).const_val);
                    v = self.f(s.code, s.k, 0);
                    self.moved();
                } else {
                    v = self.f(code, s.k, v);
                }
                vstore(s, val, A_ATOM, v, alter);
            }
            LD_LEN => {
                let v = self.f(code, 0, 0);
                vstore(s, val, A_ATOM, v, alter);
            }
            LD_IMM => {
                let v = self.k(s.k);
                vstore(s, val, A_ATOM, v, alter);
            }
            LDX_IMM => {
                let v = self.k(s.k);
                vstore(s, val, X_ATOM, v, alter);
            }
            LDX_MSH_B => {
                let v = self.f(code, s.k, 0);
                vstore(s, val, X_ATOM, v, alter);
            }
            ALU_NEG => {
                let a = self.vmap(val[A_ATOM]);
                if alter && a.is_const {
                    s.code = LD_IMM;
                    s.k = 0u32.wrapping_sub(a.const_val);
                    val[A_ATOM] = self.k(s.k);
                } else {
                    val[A_ATOM] = self.f(code, val[A_ATOM], 0);
                }
            }
            _ if ALU_OPS.iter().any(|&op| code == c(BPF_ALU | op | BPF_K)) => {
                self.opt_alu_k(s, val, alter)?;
            }
            _ if ALU_OPS.iter().any(|&op| code == c(BPF_ALU | op | BPF_X)) => {
                self.opt_alu_x(s, val, alter)?;
            }
            MISC_TXA => vstore(s, val, A_ATOM, val[X_ATOM], alter),
            LD_MEM | LDX_MEM => {
                let v = val[s.k as usize];
                if alter && self.vmap(v).is_const {
                    s.code = if code == LD_MEM { LD_IMM } else { LDX_IMM };
                    s.k = self.vmap(v).const_val;
                    self.moved();
                }
                let atom = if code == LD_MEM { A_ATOM } else { X_ATOM };
                vstore(s, val, atom, v, alter);
            }
            MISC_TAX => vstore(s, val, X_ATOM, val[A_ATOM], alter),
            ST => vstore(s, val, s.k as usize, val[A_ATOM], alter),
            STX => vstore(s, val, s.k as usize, val[X_ATOM], alter),
            _ => {}
        }
        Ok(())
    }

    /// An ALU operation with a constant, a part of opt_stmt.
    fn opt_alu_k(
        &mut self,
        s: &mut Stmt,
        val: &mut [u32; N_ATOMS],
        alter: bool,
    ) -> Result<(), String> {
        let op = bpf_op(s.code as u16);
        if alter {
            if s.k == 0 {
                if [BPF_ADD, BPF_LSH, BPF_RSH, BPF_OR, BPF_XOR].contains(&op) {
                    s.code = NOP;
                    return Ok(());
                }
                if op == BPF_MUL || op == BPF_AND {
                    s.code = LD_IMM;
                    val[A_ATOM] = self.k(s.k);
                    return Ok(());
                }
                if op == BPF_DIV {
                    return Err("division by zero".to_string());
                }
                if op == BPF_MOD {
                    return Err("modulo by zero".to_string());
                }
            }
            if self.vmap(val[A_ATOM]).is_const {
                let k = self.k(s.k);
                self.fold_op(s, val[A_ATOM], k)?;
                val[A_ATOM] = self.k(s.k);
                return Ok(());
            }
        }
        let k = self.k(s.k);
        val[A_ATOM] = self.f(s.code, val[A_ATOM], k);
        Ok(())
    }

    /// An ALU operation with `X`, a part of opt_stmt.
    fn opt_alu_x(
        &mut self,
        s: &mut Stmt,
        val: &mut [u32; N_ATOMS],
        alter: bool,
    ) -> Result<(), String> {
        let op = bpf_op(s.code as u16);
        let x = self.vmap(val[X_ATOM]);
        if alter && x.is_const {
            if self.vmap(val[A_ATOM]).is_const {
                self.fold_op(s, val[A_ATOM], val[X_ATOM])?;
                val[A_ATOM] = self.k(s.k);
            } else {
                s.code = c(BPF_ALU | BPF_K | op);
                s.k = x.const_val;
                if (op == BPF_LSH || op == BPF_RSH) && s.k > 31 {
                    return Err("shift by more than 31 bits".to_string());
                }
                self.moved();
                let k = self.k(s.k);
                val[A_ATOM] = self.f(s.code, val[A_ATOM], k);
            }
            return Ok(());
        }
        let a = self.vmap(val[A_ATOM]);
        if alter && a.is_const && a.const_val == 0 {
            if [BPF_ADD, BPF_OR, BPF_XOR].contains(&op) {
                s.code = MISC_TXA;
                vstore(s, val, A_ATOM, val[X_ATOM], alter);
                return Ok(());
            }
            if [BPF_MUL, BPF_DIV, BPF_MOD, BPF_AND, BPF_LSH, BPF_RSH].contains(&op) {
                s.code = LD_IMM;
                s.k = 0;
                let k = self.k(s.k);
                vstore(s, val, A_ATOM, k, alter);
                return Ok(());
            }
        }
        val[A_ATOM] = self.f(s.code, val[A_ATOM], val[X_ATOM]);
        Ok(())
    }

    /// Simplifies the statements of a block by patterns, optimize.c,
    /// opt_peep.
    fn opt_peep(&mut self, ic: &mut Icode, b: usize) -> Result<(), String> {
        let Some(first) = ic.blocks[b].stmts else {
            return Ok(());
        };
        // Like in the C code, `last` starts at the first statement even
        // when the optimizer removed it.
        let mut last = first;
        let mut s = Some(first);
        while let Some(si) = this_op(ic, s) {
            let Some(next) = this_op(ic, ic.stmts[si].next) else {
                break;
            };
            last = next;
            // st M[k]; ldx M[k] gives st M[k]; tax.
            if ic.stmts[si].code == ST
                && ic.stmts[next].code == LDX_MEM
                && ic.stmts[si].k == ic.stmts[next].k
            {
                self.moved();
                ic.stmts[next].code = MISC_TAX;
            }
            // ld #k; tax gives ldx #k; txa.
            if ic.stmts[si].code == LD_IMM && ic.stmts[next].code == MISC_TAX {
                ic.stmts[si].code = LDX_IMM;
                ic.stmts[next].code = MISC_TXA;
                self.moved();
            }
            if ic.stmts[si].code == LD_IMM {
                self.peep_index(ic, b, si, next);
            }
            s = Some(next);
        }
        self.peep_branch(ic, b, last)
    }

    /// Moves a constant added to the index into the offset of the load
    /// that follows, a part of opt_peep.
    fn peep_index(&mut self, ic: &mut Icode, b: usize, s: usize, next: usize) {
        if self.out_use[b] & atommask(X_ATOM) != 0 {
            return;
        }
        let add = if ic.stmts[next].code == LDX_MSH_B {
            this_op(ic, ic.stmts[next].next)
        } else {
            Some(next)
        };
        let Some(add) = add.filter(|&i| ic.stmts[i].code == c(BPF_ALU | BPF_ADD | BPF_X)) else {
            return;
        };
        let Some(tax) = this_op(ic, ic.stmts[add].next).filter(|&i| ic.stmts[i].code == MISC_TAX)
        else {
            return;
        };
        let Some(ild) = this_op(ic, ic.stmts[tax].next) else {
            return;
        };
        let ild_code = ic.stmts[ild].code;
        if class(ild_code) != BPF_LD || bpf_mode(ild_code as u16) != BPF_IND {
            return;
        }
        ic.stmts[ild].k = ic.stmts[ild].k.wrapping_add(ic.stmts[s].k);
        ic.stmts[s].code = NOP;
        ic.stmts[add].code = NOP;
        ic.stmts[tax].code = NOP;
        self.moved();
    }

    /// Simplifies the branch of a block, the end of opt_peep.
    fn peep_branch(&mut self, ic: &mut Icode, b: usize, last: usize) -> Result<(), String> {
        if ic.blocks[b].code == JMP_JEQ_K && self.out_use[b] & atommask(A_ATOM) == 0 {
            let last_code = ic.stmts[last].code;
            if last_code == c(BPF_ALU | BPF_SUB | BPF_X) {
                let x = self.vmap(self.val[b][X_ATOM]);
                if x.is_const {
                    ic.blocks[b].k = ic.blocks[b].k.wrapping_add(x.const_val);
                    ic.stmts[last].code = NOP;
                    self.moved();
                } else if ic.blocks[b].k == 0 {
                    ic.stmts[last].code = NOP;
                    ic.blocks[b].code = c(BPF_JMP | BPF_JEQ | BPF_X);
                    self.moved();
                }
            } else if last_code == c(BPF_ALU | BPF_SUB | BPF_K) {
                ic.stmts[last].code = NOP;
                ic.blocks[b].k = ic.blocks[b].k.wrapping_add(ic.stmts[last].k);
                self.moved();
            } else if last_code == c(BPF_ALU | BPF_AND | BPF_K) && ic.blocks[b].k == 0 {
                ic.blocks[b].k = ic.stmts[last].k;
                ic.blocks[b].code = JMP_JSET_K;
                ic.stmts[last].code = NOP;
                self.moved();
                // opt_not
                let block = &mut ic.blocks[b];
                std::mem::swap(&mut block.jt, &mut block.jf);
            }
        }
        // jset #0 never jumps, jset #ffffffff jumps when A != 0. optimize.c,
        // opt_peep.
        let block = &mut ic.blocks[b];
        if block.code == JMP_JSET_K {
            if block.k == 0 {
                block.jt = block.jf;
            } else if block.k == 0xffff_ffff {
                block.code = JMP_JEQ_K;
                block.k = 0;
                // opt_not
                std::mem::swap(&mut block.jt, &mut block.jf);
                self.moved();
            }
        }
        let x = self.vmap(self.val[b][X_ATOM]);
        let block = &mut ic.blocks[b];
        if x.is_const && src(block.code) == BPF_X {
            block.code &= !c(BPF_X);
            block.k = x.const_val;
        }
        let a = self.vmap(self.val[b][A_ATOM]);
        let block = &mut ic.blocks[b];
        if a.is_const && src(block.code) == BPF_K {
            let v = a.const_val;
            let taken = match bpf_op(block.code as u16) {
                BPF_JEQ => v == block.k,
                BPF_JGT => v > block.k,
                BPF_JGE => v >= block.k,
                BPF_JSET => v & block.k != 0,
                _ => return Err(abort()),
            };
            let differ = block.jf != block.jt;
            if taken {
                block.jf = block.jt;
            } else {
                block.jt = block.jf;
            }
            if differ {
                self.moved();
            }
        }
        Ok(())
    }

    /// Removes the stores whose values nothing reads, optimize.c, deadstmt
    /// and opt_deadstores.
    fn opt_deadstores(&mut self, ic: &mut Icode, b: usize) {
        let mut last: [Option<usize>; N_ATOMS] = [None; N_ATOMS];
        let mut s = ic.blocks[b].stmts;
        while let Some(i) = s {
            let Stmt { code, k, next, .. } = ic.stmts[i];
            self.deadstmt(ic, code, k, Some(i), &mut last);
            s = next;
        }
        let Block { code, k, .. } = ic.blocks[b];
        self.deadstmt(ic, code, k, None, &mut last);
        for (atom, l) in last.iter().enumerate() {
            if let Some(l) = *l
                && self.out_use[b] & atommask(atom) == 0
            {
                ic.stmts[l].code = NOP;
                self.val[b][atom] = VAL_UNKNOWN;
                self.moved();
            }
        }
    }

    /// One statement of opt_deadstores. `this` is none for the branch of
    /// the block, which writes no atom.
    fn deadstmt(
        &mut self,
        ic: &mut Icode,
        code: i32,
        k: u32,
        this: Option<usize>,
        last: &mut [Option<usize>; N_ATOMS],
    ) {
        if let Some(atom) = atomuse(code, k) {
            if atom == AX_ATOM {
                last[X_ATOM] = None;
                last[A_ATOM] = None;
            } else {
                last[atom] = None;
            }
        }
        if let Some(atom) = atomdef(code, k) {
            if let Some(l) = last[atom] {
                self.moved();
                ic.stmts[l].code = NOP;
            }
            last[atom] = this;
        }
    }

    /// Finds the value numbers of a block and simplifies it, optimize.c,
    /// opt_blk.
    fn opt_blk(&mut self, ic: &mut Icode, b: usize, do_stmts: bool) -> Result<(), String> {
        // The values coming in are those all predecessors agree on.
        let mut val = [VAL_UNKNOWN; N_ATOMS];
        if let Some(e) = self.in_edges[b] {
            val = self.val[self.edge_pred(e)];
            let mut p = self.edge_next[e];
            while let Some(e) = p {
                let pred = &self.val[self.edge_pred(e)];
                for (v, &pv) in val.iter_mut().zip(pred) {
                    if *v != pv {
                        *v = VAL_UNKNOWN;
                    }
                }
                p = self.edge_next[e];
            }
        }
        let aval = val[A_ATOM];
        let xval = val[X_ATOM];
        let mut s = ic.blocks[b].stmts;
        while let Some(i) = s {
            self.opt_stmt(&mut ic.stmts[i], &mut val, do_stmts)?;
            s = ic.stmts[i].next;
        }
        self.val[b] = val;
        // A block that leaves the registers as they came, with nothing
        // after it reading the memory, needs no statements. Neither does
        // a return.
        let same = self.out_use[b] == 0
            && aval != VAL_UNKNOWN
            && val[A_ATOM] == aval
            && xval != VAL_UNKNOWN
            && val[X_ATOM] == xval;
        if do_stmts && (same || class(ic.blocks[b].code) == BPF_RET) {
            if ic.blocks[b].stmts.take().is_some() {
                self.moved();
            }
        } else {
            self.opt_peep(ic, b)?;
            self.opt_deadstores(ic, b);
        }
        let Block { code, k, .. } = ic.blocks[b];
        self.oval[b] = if src(code) == BPF_K {
            self.k(k)
        } else {
            self.val[b][X_ATOM]
        };
        let (et, ef) = (self.et(b), self.ef(b));
        self.edge_code[et] = code;
        self.edge_code[ef] = code.wrapping_neg();
        Ok(())
    }

    /// True when the values a successor reads differ on the way from `b`,
    /// optimize.c, use_conflict.
    fn use_conflict(&self, b: usize, succ: usize) -> bool {
        let uses = self.out_use[succ];
        (0..N_ATOMS)
            .any(|atom| uses & atommask(atom) != 0 && self.val[b][atom] != self.val[succ][atom])
    }

    /// The block a branch of `child` reaches when the edge `e` already
    /// decided the test of `child`, optimize.c, fold_edge.
    fn fold_edge(&self, ic: &Icode, child: usize, e: usize) -> Option<usize> {
        let code = *self.edge_code.get(e)?;
        let sense = code >= 0;
        let code = if sense { code } else { code.wrapping_neg() };
        if ic.blocks[child].code != code {
            return None;
        }
        let pred = self.edge_pred(e);
        if self.val[child][A_ATOM] != self.val[pred][A_ATOM] {
            return None;
        }
        if self.oval[child] == self.oval[pred] {
            return if sense {
                ic.blocks[child].jt
            } else {
                ic.blocks[child].jf
            };
        }
        // An equal value failed a different equality test.
        if sense && code == JMP_JEQ_K {
            return ic.blocks[child].jf;
        }
        None
    }

    /// Points an edge past the branches its dominators decide, optimize.c,
    /// opt_j.
    fn opt_j(&mut self, ic: &mut Icode, e: usize) {
        let pred = self.edge_pred(e);
        let Some(succ) = self.edge_succ(ic, e) else {
            return;
        };
        let Some(jt) = ic.blocks[succ].jt else {
            return;
        };
        if Some(jt) == ic.blocks[succ].jf && !self.use_conflict(pred, jt) {
            self.moved();
            self.set_edge_succ(ic, e, Some(jt));
        }
        let ew = self.edgewords;
        'top: loop {
            for i in 0..ew {
                let mut x = self.edom[e * ew + i];
                while x != 0 {
                    let k = x.trailing_zeros();
                    x &= !(1 << k);
                    let k = k as usize + i * BITS_PER_WORD;
                    let Some(succ) = self.edge_succ(ic, e) else {
                        return;
                    };
                    let Some(target) = self.fold_edge(ic, succ, k) else {
                        continue;
                    };
                    if !self.use_conflict(pred, target) {
                        self.done = false;
                        self.set_edge_succ(ic, e, Some(target));
                        if ic.blocks[target].jt.is_some() {
                            continue 'top;
                        }
                        return;
                    }
                }
            }
            return;
        }
    }

    /// Pulls a block with the value of the predecessors up the chain of
    /// blocks of an `or` or an `and`, optimize.c, or_pullup and
    /// and_pullup. For `or` the chain goes along the false branches and
    /// the blocks share the true branch, for `and` the other way round.
    fn pullup(&mut self, ic: &mut Icode, b: usize, or: bool) {
        let (same, chain) = (or, !or);
        let Some(first) = self.in_edges[b] else {
            return;
        };
        // All predecessors must agree on the value of A.
        let val = self.val[self.edge_pred(first)][A_ATOM];
        let mut p = self.edge_next[first];
        while let Some(e) = p {
            if val != self.val[self.edge_pred(e)][A_ATOM] {
                return;
            }
            p = self.edge_next[e];
        }
        let pred = self.edge_pred(first);
        let mut diffp = Slot(pred, ic.blocks[pred].jt == Some(b));
        let mut at_top = true;
        let b_same = get(ic, Slot(b, same));
        loop {
            let Some(d) = get(ic, diffp) else { return };
            if get(ic, Slot(d, same)) != b_same || !self.dom_member(d, b) {
                return;
            }
            if self.val[d][A_ATOM] != val {
                break;
            }
            diffp = Slot(d, chain);
            at_top = false;
        }
        let Some(d) = get(ic, diffp) else { return };
        let mut samep = Slot(d, chain);
        loop {
            let Some(s) = get(ic, samep) else { return };
            if get(ic, Slot(s, same)) != b_same || !self.dom_member(s, b) {
                return;
            }
            if self.val[s][A_ATOM] == val {
                break;
            }
            samep = Slot(s, chain);
        }
        let Some(pull) = get(ic, samep) else { return };
        set(ic, samep, get(ic, Slot(pull, chain)));
        set(ic, Slot(pull, chain), get(ic, diffp));
        if at_top {
            let mut p = self.in_edges[b];
            while let Some(e) = p {
                let pred = self.edge_pred(e);
                let is_true = ic.blocks[pred].jt == Some(b);
                set(ic, Slot(pred, is_true), Some(pull));
                p = self.edge_next[e];
            }
        } else {
            set(ic, diffp, Some(pull));
        }
        self.done = false;
        self.find_dom(ic);
    }

    /// optimize.c, opt_blks.
    fn opt_blks(&mut self, ic: &mut Icode, do_stmts: bool) -> Result<(), String> {
        self.init_val();
        let maxlevel = self.level[self.root];
        self.find_inedges(ic);
        for level in self.levels_down() {
            for p in self.level_blocks(level) {
                self.opt_blk(ic, p, do_stmts)?;
            }
        }
        // Once the statements change, moving branches gains nothing, see
        // optimize.c.
        if do_stmts {
            return Ok(());
        }
        for level in 1..=maxlevel {
            for p in self.level_blocks(level) {
                self.opt_j(ic, self.et(p));
                self.opt_j(ic, self.ef(p));
            }
        }
        self.find_inedges(ic);
        for level in 1..=maxlevel {
            for p in self.level_blocks(level) {
                self.pullup(ic, p, true);
                self.pullup(ic, p, false);
            }
        }
        Ok(())
    }

    /// Lists the edges into each block, optimize.c, find_inedges.
    fn find_inedges(&mut self, ic: &Icode) {
        for &b in &self.blocks {
            self.in_edges[b] = None;
        }
        for level in (1..=self.level[self.root]).rev() {
            for b in self.level_blocks(level) {
                for e in [self.et(b), self.ef(b)] {
                    // link_inedge
                    if let Some(child) = self.edge_succ(ic, e) {
                        self.edge_next[e] = self.in_edges[child];
                        self.in_edges[child] = Some(e);
                    }
                }
            }
        }
    }

    /// Merges the blocks that are equal, optimize.c, intern_blocks,
    /// mark_code and make_marks.
    fn intern_blocks(&mut self, ic: &mut Icode) {
        let n = self.n_blocks();
        loop {
            let mut done = true;
            for &b in &self.blocks {
                self.link[b] = None;
            }
            ic.cur_mark += 1;
            let mut stack = vec![self.root];
            while let Some(p) = stack.pop() {
                if mark(ic, p) && class(ic.blocks[p].code) != BPF_RET {
                    stack.extend(ic.blocks[p].jt);
                    stack.extend(ic.blocks[p].jf);
                }
            }
            let marked = |ic: &Icode, b: usize| ic.blocks[b].mark == ic.cur_mark;
            for i in (0..n.saturating_sub(1)).rev() {
                let bi = self.blocks[i];
                if !marked(ic, bi) {
                    continue;
                }
                for &bj in &self.blocks[i + 1..] {
                    if marked(ic, bj) && eq_blk(ic, bi, bj) {
                        self.link[bi] = Some(self.link[bj].unwrap_or(bj));
                        break;
                    }
                }
            }
            for &p in &self.blocks {
                let (Some(jt), Some(jf)) = (ic.blocks[p].jt, ic.blocks[p].jf) else {
                    continue;
                };
                if let Some(l) = self.link[jt] {
                    done = false;
                    ic.blocks[p].jt = Some(l);
                }
                if let Some(l) = self.link[jf] {
                    done = false;
                    ic.blocks[p].jf = Some(l);
                }
            }
            if done {
                break;
            }
        }
    }
}

/// optimize.c, eq_slist.
fn eq_slist(ic: &Icode, mut x: Option<usize>, mut y: Option<usize>) -> bool {
    loop {
        x = this_op(ic, x);
        y = this_op(ic, y);
        let (Some(i), Some(j)) = (x, y) else {
            return x.is_none() && y.is_none();
        };
        let (a, b) = (ic.stmts[i], ic.stmts[j]);
        if a.code != b.code || (!u16::try_from(a.code).is_ok_and(opcode_without_k) && a.k != b.k) {
            return false;
        }
        x = a.next;
        y = b.next;
    }
}

/// Whether the opcode is valid and has no use for its operand `k`.
/// optimize.c, pcapint_opcode_without_k.
pub(super) fn opcode_without_k(opcode: u16) -> bool {
    [
        BPF_LD | BPF_W | BPF_LEN,
        BPF_LDX | BPF_W | BPF_LEN,
        BPF_JMP | BPF_JA,
        BPF_JMP | BPF_JEQ | BPF_X,
        BPF_JMP | BPF_JGT | BPF_X,
        BPF_JMP | BPF_JGE | BPF_X,
        BPF_JMP | BPF_JSET | BPF_X,
        BPF_ALU | BPF_ADD | BPF_X,
        BPF_ALU | BPF_SUB | BPF_X,
        BPF_ALU | BPF_MUL | BPF_X,
        BPF_ALU | BPF_DIV | BPF_X,
        BPF_ALU | BPF_OR | BPF_X,
        BPF_ALU | BPF_AND | BPF_X,
        BPF_ALU | BPF_LSH | BPF_X,
        BPF_ALU | BPF_RSH | BPF_X,
        BPF_ALU | BPF_NEG,
        BPF_ALU | BPF_MOD | BPF_X,
        BPF_ALU | BPF_XOR | BPF_X,
        BPF_RET | BPF_A,
        BPF_MISC | BPF_TAX,
        BPF_MISC | BPF_TXA,
    ]
    .contains(&opcode)
}

/// optimize.c, eq_blk.
fn eq_blk(ic: &Icode, b0: usize, b1: usize) -> bool {
    let (x, y) = (&ic.blocks[b0], &ic.blocks[b1]);
    x.code == y.code && x.k == y.k && x.jt == y.jt && x.jf == y.jf && eq_slist(ic, x.stmts, y.stmts)
}

/// True when the program the optimizer gave rejects every packet, the
/// check of pcap_compile.
pub(super) fn rejects_all(ic: &Icode, root: usize) -> bool {
    ic.blocks[root].code == RET_K && ic.blocks[root].k == 0
}
