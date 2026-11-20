// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 1998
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
// ATM support:
//
// Copyright (c) 1997 Yen Yen Lim and North Dakota State University
// All rights reserved.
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
//      This product includes software developed by Yen Yen Lim and
//      North Dakota State University
// 4. The name of the author may not be used to endorse or promote products
//    derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
// INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! The code generator of filter expressions, after gencode.c and gencode.h
//! of libpcap. The generator builds the flow graph of blocks and statements
//! that optimize.c turns into a BPF program. The parts it does not have yet
//! end the compilation with `** Not implemented`.

use super::bpf::*;
use super::dlt::*;
use super::grammar::parse;
use super::optimize::{bpf_optimize, icode_to_fcode, rejects_all};
use super::scanner::set_error;

/// `struct qual`, the qualifiers of a primitive such as `src host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Qual {
    pub addr: u8,
    pub proto: u8,
    pub dir: u8,
}

/// `qerr` of grammar.y.in.
pub const QERR: Qual = Qual {
    addr: Q_UNDEF,
    proto: Q_UNDEF,
    dir: Q_UNDEF,
};

// Address qualifiers.
pub const Q_HOST: u8 = 1;
pub const Q_NET: u8 = 2;
pub const Q_PORT: u8 = 3;
pub const Q_GATEWAY: u8 = 4;
pub const Q_PROTO: u8 = 5;
pub const Q_PROTOCHAIN: u8 = 6;
pub const Q_PORTRANGE: u8 = 7;

// Protocol qualifiers.
pub const Q_LINK: u8 = 1;
pub const Q_IP: u8 = 2;
pub const Q_ARP: u8 = 3;
pub const Q_RARP: u8 = 4;
pub const Q_SCTP: u8 = 5;
pub const Q_TCP: u8 = 6;
pub const Q_UDP: u8 = 7;
pub const Q_ICMP: u8 = 8;
pub const Q_IGMP: u8 = 9;
pub const Q_IGRP: u8 = 10;
pub const Q_ATALK: u8 = 11;
pub const Q_DECNET: u8 = 12;
pub const Q_LAT: u8 = 13;
pub const Q_SCA: u8 = 14;
pub const Q_MOPRC: u8 = 15;
pub const Q_MOPDL: u8 = 16;
pub const Q_IPV6: u8 = 17;
pub const Q_ICMPV6: u8 = 18;
pub const Q_AH: u8 = 19;
pub const Q_ESP: u8 = 20;
pub const Q_PIM: u8 = 21;
pub const Q_VRRP: u8 = 22;
pub const Q_AARP: u8 = 23;
pub const Q_ISO: u8 = 24;
pub const Q_ESIS: u8 = 25;
pub const Q_ISIS: u8 = 26;
pub const Q_CLNP: u8 = 27;
pub const Q_STP: u8 = 28;
pub const Q_IPX: u8 = 29;
pub const Q_NETBEUI: u8 = 30;
pub const Q_ISIS_L1: u8 = 31;
pub const Q_ISIS_L2: u8 = 32;
pub const Q_ISIS_IIH: u8 = 33;
pub const Q_ISIS_SNP: u8 = 34;
pub const Q_ISIS_CSNP: u8 = 35;
pub const Q_ISIS_PSNP: u8 = 36;
pub const Q_ISIS_LSP: u8 = 37;
pub const Q_RADIO: u8 = 38;
pub const Q_CARP: u8 = 39;

// Direction qualifiers.
pub const Q_SRC: u8 = 1;
pub const Q_DST: u8 = 2;
pub const Q_OR: u8 = 3;
pub const Q_AND: u8 = 4;
pub const Q_ADDR1: u8 = 5;
pub const Q_ADDR2: u8 = 6;
pub const Q_ADDR3: u8 = 7;
pub const Q_ADDR4: u8 = 8;
pub const Q_RA: u8 = 9;
pub const Q_TA: u8 = 10;

pub const Q_DEFAULT: u8 = 0;
pub const Q_UNDEF: u8 = 255;

// ATM types.
pub const A_METAC: i32 = 22;
pub const A_BCC: i32 = 23;
pub const A_OAMF4SC: i32 = 24;
pub const A_OAMF4EC: i32 = 25;
pub const A_SC: i32 = 26;
pub const A_ILMIC: i32 = 27;
pub const A_OAM: i32 = 28;
pub const A_OAMF4: i32 = 29;
pub const A_LANE: i32 = 30;
pub const A_LLC: i32 = 31;

// Types of messages of Q.2931.
pub const A_SETUP: i32 = 41;
pub const A_CALLPROCEED: i32 = 42;
pub const A_CONNECT: i32 = 43;
pub const A_CONNECTACK: i32 = 44;
pub const A_RELEASE: i32 = 45;
pub const A_RELEASE_DONE: i32 = 46;

// ATM fields.
pub const A_VPI: i32 = 51;
pub const A_VCI: i32 = 52;
pub const A_PROTOTYPE: i32 = 53;
pub const A_MSGTYPE: i32 = 54;
pub const A_CALLREFTYPE: i32 = 55;

pub const A_CONNECTMSG: i32 = 70;
pub const A_METACONNECT: i32 = 71;

// MTP2 types.
pub const M_FISU: i32 = 22;
pub const M_LSSU: i32 = 23;
pub const M_MSU: i32 = 24;
pub const MH_FISU: i32 = 25;
pub const MH_LSSU: i32 = 26;
pub const MH_MSU: i32 = 27;

// MTP3 fields.
pub const M_SIO: i32 = 1;
pub const M_OPC: i32 = 2;
pub const M_DPC: i32 = 3;
pub const M_SLS: i32 = 4;
pub const MH_SIO: i32 = 5;
pub const MH_OPC: i32 = 6;
pub const MH_DPC: i32 = 7;
pub const MH_SLS: i32 = 8;

/// The functions of gencode.c that the parser calls, with the names and the
/// arguments of gencode.h. A function returns `None` after it has set an
/// error, where libpcap returns NULL.
pub trait Gen {
    /// `struct block *`.
    type Block: Copy;
    /// `struct arth *`.
    type Arth: Copy;

    /// The error of the compilation. The first error set stays, like in
    /// `bpf_set_error`.
    fn error(&mut self) -> &mut Option<String>;
    fn finish_parse(&mut self, p: Self::Block) -> Option<()>;

    fn gen_loadi(&mut self, val: u32) -> Option<Self::Arth>;
    fn gen_load(&mut self, proto: i32, inst: Self::Arth, size: u32) -> Option<Self::Arth>;
    fn gen_loadlen(&mut self) -> Option<Self::Arth>;
    fn gen_neg(&mut self, a: Self::Arth) -> Option<Self::Arth>;
    fn gen_arth(&mut self, code: i32, a0: Self::Arth, a1: Self::Arth) -> Option<Self::Arth>;

    fn gen_and(&mut self, b0: Self::Block, b1: Self::Block);
    fn gen_or(&mut self, b0: Self::Block, b1: Self::Block);
    fn gen_not(&mut self, b: Self::Block);

    fn gen_scode(&mut self, name: &str, q: Qual) -> Option<Self::Block>;
    fn gen_ecode(&mut self, s: &str, q: Qual) -> Option<Self::Block>;
    fn gen_acode(&mut self, s: &str, q: Qual) -> Option<Self::Block>;
    fn gen_mcode(
        &mut self,
        s1: &str,
        s2: Option<&str>,
        masklen: u32,
        q: Qual,
    ) -> Option<Self::Block>;
    fn gen_mcode6(&mut self, s: &str, masklen: u32, q: Qual) -> Option<Self::Block>;
    fn gen_ncode(&mut self, s: Option<&str>, v: u32, q: Qual) -> Option<Self::Block>;
    fn gen_proto_abbrev(&mut self, proto: i32) -> Option<Self::Block>;
    fn gen_relation(
        &mut self,
        code: i32,
        a0: Self::Arth,
        a1: Self::Arth,
        reversed: bool,
    ) -> Option<Self::Block>;
    fn gen_less(&mut self, n: i32) -> Option<Self::Block>;
    fn gen_greater(&mut self, n: i32) -> Option<Self::Block>;
    fn gen_byteop(&mut self, op: i32, idx: i32, val: u32) -> Option<Self::Block>;
    fn gen_broadcast(&mut self, proto: i32) -> Option<Self::Block>;
    fn gen_multicast(&mut self, proto: i32) -> Option<Self::Block>;
    fn gen_ifindex(&mut self, ifindex: i32) -> Option<Self::Block>;
    fn gen_inbound(&mut self, dir: i32) -> Option<Self::Block>;

    fn gen_llc(&mut self) -> Option<Self::Block>;
    fn gen_llc_i(&mut self) -> Option<Self::Block>;
    fn gen_llc_s(&mut self) -> Option<Self::Block>;
    fn gen_llc_u(&mut self) -> Option<Self::Block>;
    fn gen_llc_s_subtype(&mut self, subtype: u32) -> Option<Self::Block>;
    fn gen_llc_u_subtype(&mut self, subtype: u32) -> Option<Self::Block>;

    fn gen_vlan(&mut self, vlan_num: u32, has_vlan_tag: bool) -> Option<Self::Block>;
    fn gen_mpls(&mut self, label_num: u32, has_label_num: bool) -> Option<Self::Block>;
    fn gen_pppoed(&mut self) -> Option<Self::Block>;
    fn gen_pppoes(&mut self, sess_num: u32, has_sess_num: bool) -> Option<Self::Block>;
    fn gen_geneve(&mut self, vni: u32, has_vni: bool) -> Option<Self::Block>;

    fn gen_atmfield_code(
        &mut self,
        atmfield: i32,
        jvalue: u32,
        jtype: i32,
        reverse: bool,
    ) -> Option<Self::Block>;
    fn gen_atmtype_abbrev(&mut self, ty: i32) -> Option<Self::Block>;
    fn gen_atmmulti_abbrev(&mut self, ty: i32) -> Option<Self::Block>;
    fn gen_mtp2type_abbrev(&mut self, ty: i32) -> Option<Self::Block>;
    fn gen_mtp3field_code(
        &mut self,
        mtp3field: i32,
        jvalue: u32,
        jtype: i32,
        reverse: bool,
    ) -> Option<Self::Block>;

    fn gen_pf_ifname(&mut self, ifname: &str) -> Option<Self::Block>;
    fn gen_pf_rnr(&mut self, rnr: i32) -> Option<Self::Block>;
    fn gen_pf_srnr(&mut self, srnr: i32) -> Option<Self::Block>;
    fn gen_pf_ruleset(&mut self, ruleset: &str) -> Option<Self::Block>;
    fn gen_pf_reason(&mut self, reason: i32) -> Option<Self::Block>;
    fn gen_pf_action(&mut self, action: i32) -> Option<Self::Block>;

    fn gen_p80211_type(&mut self, ty: u32, mask: u32) -> Option<Self::Block>;
    fn gen_p80211_fcdir(&mut self, fcdir: u32) -> Option<Self::Block>;
}

// The code generation itself, after gencode.c. The C code keeps blocks and
// statements in chunks and links them by pointers. Here they live in the
// vectors of `Icode` and link by indices. A function of gencode.c that calls
// `bpf_error` returns `Err(Abort)` with the error set, where the C code jumps
// back to the entry point with `longjmp`.

/// The error of a generator is set, `bpf_error` of gencode.c.
#[derive(Debug)]
pub(super) struct Abort;

type R<T> = Result<T, Abort>;

/// `OFFSET_NOT_SET`, the offset of a header that the link-layer type does
/// not have.
const OFFSET_NOT_SET: u32 = 0xffff_ffff;

/// The direction bits of the second byte of the frame control field,
/// ieee80211.h.
const IEEE80211_FC1_DIR_MASK: u32 = 0x03;

/// A BPF opcode as the C code keeps it, in an `int`.
const fn op(code: u16) -> i32 {
    code as i32
}

/// `JMP` of gencode.c.
const fn jmp(code: u16) -> i32 {
    op(code | BPF_JMP | BPF_K)
}

/// `struct stmt` together with `struct slist`. The jumps of a statement
/// point to statements of the same block.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Stmt {
    pub code: i32,
    pub jt: Option<usize>,
    pub jf: Option<usize>,
    pub k: u32,
    pub next: Option<usize>,
}

/// `struct block`, with the fields that code generation and conversion use.
#[derive(Debug, Clone, Default)]
pub(super) struct Block {
    pub code: i32,
    pub k: u32,
    pub stmts: Option<usize>,
    /// `JT(b)`, the successor of `et`.
    pub jt: Option<usize>,
    /// `JF(b)`, the successor of `ef`.
    pub jf: Option<usize>,
    pub sense: bool,
    pub head: usize,
    pub mark: u32,
    pub longjt: u32,
    pub longjf: u32,
    pub offset: i32,
}

/// `struct icode`, with the blocks and the statements of the program.
#[derive(Debug, Default)]
pub(super) struct Icode {
    pub blocks: Vec<Block>,
    pub stmts: Vec<Stmt>,
    pub root: Option<usize>,
    pub cur_mark: u32,
}

/// `struct arth`, a value of an arithmetic expression in a register.
#[derive(Debug, Clone, Copy)]
struct Arth {
    /// Protocol checks the value needs.
    b: Option<usize>,
    s: usize,
    regno: usize,
}

/// `bpf_abs_offset`, an offset from the beginning of the packet. A
/// variable part lives in a register.
#[derive(Debug, Clone, Copy)]
struct AbsOffset {
    is_variable: bool,
    constant_part: u32,
    reg: Option<usize>,
}

impl AbsOffset {
    const ZERO: AbsOffset = AbsOffset {
        is_variable: false,
        constant_part: 0,
        reg: None,
    };
}

/// The offsets of `compiler_state_t` that `gen_abs_offset_varpart` takes.
#[derive(Debug, Clone, Copy)]
enum AbsWhich {
    LinkHdr,
    PrevLinkHdr,
    LinkPl,
    LinkType,
}

/// `enum e_offrel`, what an offset is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(dead_code, reason = "the generators that use the rest come later")]
enum OffRel {
    Packet,
    LinkHdr,
    PrevLinkHdr,
    Llc,
    PrevMplsHdr,
    LinkType,
    LinkPl,
    LinkPlNoSnap,
    TranIpv4,
    TranIpv6,
}

/// `compiler_state_t`, the state of one compilation.
#[derive(Debug)]
#[expect(dead_code, reason = "the generators that read the rest come later")]
pub struct Compiler {
    pub(super) ic: Icode,
    arths: Vec<Arth>,
    error: Option<String>,
    netmask: u32,
    snaplen: u32,
    no_optimize: bool,
    pcap_fddipad: u32,
    outermostlinktype: u32,
    prevlinktype: u32,
    linktype: u32,
    off_outermostlinkhdr: AbsOffset,
    off_prevlinkhdr: AbsOffset,
    off_linkhdr: AbsOffset,
    off_linkpl: AbsOffset,
    off_linktype: AbsOffset,
    is_atm: bool,
    off_vpi: u32,
    off_vci: u32,
    off_proto: u32,
    off_payload: u32,
    is_geneve: bool,
    is_vlan_vloffset: bool,
    off_nl: u32,
    off_nl_nosnap: u32,
    off_li: u32,
    off_li_hsl: u32,
    off_sio: u32,
    off_opc: u32,
    off_dpc: u32,
    off_sls: u32,
    label_stack_depth: u32,
    vlan_stack_depth: u32,
    regused: [bool; BPF_MEMWORDS as usize],
    curreg: usize,
}

/// Compiles a filter expression for a dead handle with the given link-layer
/// type and snapshot length, and gives the program or the error message.
///
/// gencode.c, pcap_compile.
pub fn compile(
    expr: &[u8],
    linktype: u32,
    snaplen: u32,
    optimize: bool,
    netmask: u32,
) -> Result<Vec<BpfInsn>, String> {
    let mut cs = Compiler::new(netmask, snaplen);
    if snaplen == 0 {
        return Err("snaplen of 0 rejects all packets".to_string());
    }
    if cs.init_linktype(linktype).is_err() || parse(expr, &mut cs).is_none() {
        return Err(cs
            .error
            .unwrap_or_else(|| "can't parse filter expression".to_string()));
    }
    let root = match cs.ic.root {
        Some(root) => root,
        None => cs.gen_retblk(snaplen),
    };
    let mut root = root;
    if optimize && !cs.no_optimize {
        root = bpf_optimize(&mut cs.ic, root)?;
        if rejects_all(&cs.ic, root) {
            return Err("expression rejects all packets".to_string());
        }
    }
    icode_to_fcode(&mut cs.ic, root)
}

impl Compiler {
    fn new(netmask: u32, snaplen: u32) -> Compiler {
        Compiler {
            ic: Icode::default(),
            arths: Vec::new(),
            error: None,
            netmask,
            snaplen,
            no_optimize: false,
            pcap_fddipad: 0,
            outermostlinktype: 0,
            prevlinktype: 0,
            linktype: 0,
            off_outermostlinkhdr: AbsOffset::ZERO,
            off_prevlinkhdr: AbsOffset::ZERO,
            off_linkhdr: AbsOffset::ZERO,
            off_linkpl: AbsOffset::ZERO,
            off_linktype: AbsOffset::ZERO,
            is_atm: false,
            off_vpi: OFFSET_NOT_SET,
            off_vci: OFFSET_NOT_SET,
            off_proto: OFFSET_NOT_SET,
            off_payload: OFFSET_NOT_SET,
            is_geneve: false,
            is_vlan_vloffset: false,
            off_nl: 0,
            off_nl_nosnap: 0,
            off_li: OFFSET_NOT_SET,
            off_li_hsl: OFFSET_NOT_SET,
            off_sio: OFFSET_NOT_SET,
            off_opc: OFFSET_NOT_SET,
            off_dpc: OFFSET_NOT_SET,
            off_sls: OFFSET_NOT_SET,
            label_stack_depth: 0,
            vlan_stack_depth: 0,
            regused: [false; BPF_MEMWORDS as usize],
            curreg: 0,
        }
    }

    /// `bpf_error`. The first error stays.
    fn bpf_error(&mut self, message: impl Into<String>) -> Abort {
        set_error(&mut self.error, message.into());
        Abort
    }

    /// The error for a part of gencode.c that the port does not have yet.
    fn not_ported<T>(&mut self, what: &str) -> R<T> {
        Err(self.bpf_error(format!("** Not implemented: {what}")))
    }

    fn new_block(&mut self, code: i32) -> usize {
        let n = self.ic.blocks.len();
        self.ic.blocks.push(Block {
            code,
            head: n,
            ..Block::default()
        });
        n
    }

    fn new_stmt(&mut self, code: i32) -> usize {
        self.ic.stmts.push(Stmt {
            code,
            ..Stmt::default()
        });
        self.ic.stmts.len() - 1
    }

    fn new_stmt_k(&mut self, code: i32, k: u32) -> usize {
        let s = self.new_stmt(code);
        self.ic.stmts[s].k = k;
        s
    }

    fn gen_retblk(&mut self, v: u32) -> usize {
        let b = self.new_block(op(BPF_RET | BPF_K));
        self.ic.blocks[b].k = v;
        b
    }

    /// Appends the list `s1` to the list `s0`.
    fn sappend(&mut self, s0: usize, s1: usize) {
        let mut s = s0;
        while let Some(next) = self.ic.stmts[s].next {
            s = next;
        }
        self.ic.stmts[s].next = Some(s1);
    }

    /// Points the open branches of the list at `target`. The list goes
    /// through the branches that are not taken.
    fn backpatch(&mut self, list: usize, target: usize) {
        let mut p = Some(list);
        while let Some(b) = p {
            let block = &mut self.ic.blocks[b];
            if !block.sense {
                p = block.jt.replace(target);
            } else {
                p = block.jf.replace(target);
            }
        }
    }

    /// Appends the list `b1` to the end of the list `b0`.
    fn merge(&mut self, b0: usize, b1: usize) {
        let mut p = b0;
        loop {
            let block = &mut self.ic.blocks[p];
            let next = if !block.sense {
                &mut block.jt
            } else {
                &mut block.jf
            };
            match *next {
                Some(n) => p = n,
                None => {
                    *next = Some(b1);
                    return;
                }
            }
        }
    }

    fn and(&mut self, b0: usize, b1: usize) {
        let head1 = self.ic.blocks[b1].head;
        self.backpatch(b0, head1);
        self.not(b0);
        self.not(b1);
        self.merge(b1, b0);
        self.not(b1);
        self.ic.blocks[b1].head = self.ic.blocks[b0].head;
    }

    fn or(&mut self, b0: usize, b1: usize) {
        self.not(b0);
        let head1 = self.ic.blocks[b1].head;
        self.backpatch(b0, head1);
        self.not(b0);
        self.merge(b1, b0);
        self.ic.blocks[b1].head = self.ic.blocks[b0].head;
    }

    fn not(&mut self, b: usize) {
        let block = &mut self.ic.blocks[b];
        block.sense = !block.sense;
    }

    fn finish_parse_internal(&mut self, p: usize) -> R<()> {
        let head = self.ic.blocks[p].head;
        self.insert_compute_vloffsets(head)?;
        if let Some(check) = self.gen_ppi_dlt_check() {
            self.and(check, p);
        }
        let accept = self.gen_retblk(self.snaplen);
        self.backpatch(p, accept);
        self.not(p);
        let reject = self.gen_retblk(0);
        self.backpatch(p, reject);
        self.ic.root = Some(self.ic.blocks[p].head);
        Ok(())
    }

    /// Sets the offsets of the headers for the link-layer type.
    ///
    /// gencode.c, init_linktype.
    fn init_linktype(&mut self, linktype: u32) -> R<()> {
        self.outermostlinktype = linktype;
        self.prevlinktype = linktype;
        self.linktype = linktype;
        self.off_outermostlinkhdr = AbsOffset::ZERO;
        self.off_prevlinkhdr = AbsOffset::ZERO;
        self.off_linkhdr = AbsOffset::ZERO;
        self.off_linkpl = AbsOffset::ZERO;
        self.off_linktype = AbsOffset::ZERO;
        self.is_atm = false;
        self.off_vpi = OFFSET_NOT_SET;
        self.off_vci = OFFSET_NOT_SET;
        self.off_proto = OFFSET_NOT_SET;
        self.off_payload = OFFSET_NOT_SET;
        self.is_geneve = false;
        self.is_vlan_vloffset = false;
        self.off_li = OFFSET_NOT_SET;
        self.off_li_hsl = OFFSET_NOT_SET;
        self.off_sio = OFFSET_NOT_SET;
        self.off_opc = OFFSET_NOT_SET;
        self.off_dpc = OFFSET_NOT_SET;
        self.off_sls = OFFSET_NOT_SET;
        self.label_stack_depth = 0;
        self.vlan_stack_depth = 0;

        const NS: u32 = OFFSET_NOT_SET;
        // The offsets of the link-layer type field, of the link-layer
        // payload, of the network layer in the payload, and of the network
        // layer when there is no SNAP header.
        let (linktype_off, linkpl, nl, nl_nosnap) = match linktype {
            DLT_ARCNET => (2, 6, 0, 0),
            DLT_ARCNET_LINUX => (4, 8, 0, 0),
            DLT_EN10MB => (12, 14, 0, 3),
            DLT_SLIP => (NS, 16, 0, 0),
            DLT_SLIP_BSDOS => (NS, 24, 0, 0),
            DLT_NULL | DLT_LOOP => (0, 4, 0, 0),
            DLT_ENC => (0, 12, 0, 0),
            DLT_PPP | DLT_PPP_PPPD | DLT_C_HDLC | DLT_HDLC | DLT_PPP_SERIAL => (2, 4, 0, 0),
            DLT_PPP_ETHER => (6, 8, 0, 0),
            DLT_PPP_BSDOS => (5, 24, 0, 0),
            DLT_FDDI => (13 + self.pcap_fddipad, 13 + self.pcap_fddipad, 8, 3),
            DLT_IEEE802 => (14, 14, 8, 3),
            DLT_PRISM_HEADER | DLT_IEEE802_11_RADIO_AVS | DLT_IEEE802_11_RADIO | DLT_PPI => {
                self.off_linkhdr.is_variable = true;
                self.off_linkpl.is_variable = true;
                (24, 0, 8, 3)
            }
            DLT_IEEE802_11 => {
                self.off_linkpl.is_variable = true;
                (24, 0, 8, 3)
            }
            DLT_ATM_RFC1483 | DLT_ATM_CLIP => (0, 0, 8, 3),
            DLT_SUNATM => {
                // sunatmpos.h and atmuni31.h.
                self.is_atm = true;
                self.off_vpi = 1;
                self.off_vci = 2;
                self.off_proto = 0;
                self.off_payload = 4;
                (4, 4, 8, 3)
            }
            DLT_RAW | DLT_IPV4 | DLT_IPV6 => (NS, 0, 0, 0),
            DLT_LINUX_SLL => (14, 16, 0, 0),
            DLT_LINUX_SLL2 => (0, 20, 0, 0),
            DLT_LTALK => (NS, 0, 0, 0),
            DLT_IP_OVER_FC => (16, 16, 8, 3),
            DLT_FRELAY => (NS, 0, 0, 0),
            DLT_MFR => (NS, 0, 4, 0),
            DLT_APPLE_IP_OVER_IEEE1394 => (16, 18, 0, 0),
            DLT_SYMANTEC_FIREWALL => (6, 44, 0, 0),
            DLT_PFLOG => {
                self.off_linkpl.is_variable = true;
                (0, 0, 0, 0)
            }
            DLT_JUNIPER_MFR | DLT_JUNIPER_MLFR | DLT_JUNIPER_MLPPP | DLT_JUNIPER_PPP
            | DLT_JUNIPER_CHDLC | DLT_JUNIPER_FRELAY => (4, 4, 0, NS),
            DLT_JUNIPER_ATM1 => (4, 4, 0, 10),
            DLT_JUNIPER_ATM2 => (8, 8, 0, 10),
            DLT_JUNIPER_PPPOE | DLT_JUNIPER_ETHER => (16, 14, 18, 21),
            DLT_JUNIPER_PPPOE_ATM => (4, 6, 0, NS),
            DLT_JUNIPER_GGSN => (6, 12, 0, NS),
            DLT_JUNIPER_ES => (6, NS, NS, NS),
            DLT_JUNIPER_MONITOR => (12, 12, 0, NS),
            DLT_JUNIPER_SERVICES => (12, NS, NS, NS),
            DLT_JUNIPER_VP | DLT_JUNIPER_ST => (18, NS, NS, NS),
            DLT_JUNIPER_ISM => (8, NS, NS, NS),
            DLT_JUNIPER_VS
            | DLT_JUNIPER_SRX_E2E
            | DLT_JUNIPER_FIBRECHANNEL
            | DLT_JUNIPER_ATM_CEMIC => (8, NS, NS, NS),
            DLT_MTP2 => {
                self.set_mtp_offsets(2);
                (NS, NS, NS, NS)
            }
            DLT_MTP2_WITH_PHDR => {
                self.set_mtp_offsets(6);
                (NS, NS, NS, NS)
            }
            DLT_ERF => {
                self.set_mtp_offsets(22);
                (NS, NS, NS, NS)
            }
            DLT_PFSYNC => (NS, 4, 0, 0),
            DLT_IPNET => (1, 24, 0, NS),
            DLT_NETANALYZER => {
                self.off_linkhdr.constant_part = 4;
                (4 + 12, 4 + 14, 0, 3)
            }
            DLT_NETANALYZER_TRANSPARENT => {
                self.off_linkhdr.constant_part = 12;
                (12 + 12, 12 + 14, 0, 3)
            }
            DLT_BACNET_MS_TP
            | DLT_AX25_KISS
            | DLT_EN3MB
            | DLT_AX25
            | DLT_PRONET
            | DLT_CHAOS
            | DLT_REDBACK_SMARTEDGE
            | DLT_HHDLC => (NS, NS, NS, NS),
            _ if HIGH_MATCHING.contains(&linktype) => (NS, NS, NS, NS),
            _ => {
                return Err(self.bpf_error(format!("unknown data link type {linktype}")));
            }
        };
        self.off_linktype.constant_part = linktype_off;
        self.off_linkpl.constant_part = linkpl;
        self.off_nl = nl;
        self.off_nl_nosnap = nl_nosnap;
        self.off_outermostlinkhdr = self.off_linkhdr;
        self.off_prevlinkhdr = self.off_linkhdr;
        Ok(())
    }

    /// The offsets of the MTP2 and MTP3 fields after a header of `base`
    /// bytes, the `DLT_MTP2` family of init_linktype.
    fn set_mtp_offsets(&mut self, base: u32) {
        self.off_li = base;
        self.off_li_hsl = base + 2;
        self.off_sio = base + 1;
        self.off_opc = base + 2;
        self.off_dpc = base + 2;
        self.off_sls = base + 5;
    }

    fn abs_offset(&mut self, which: AbsWhich) -> &mut AbsOffset {
        match which {
            AbsWhich::LinkHdr => &mut self.off_linkhdr,
            AbsWhich::PrevLinkHdr => &mut self.off_prevlinkhdr,
            AbsWhich::LinkPl => &mut self.off_linkpl,
            AbsWhich::LinkType => &mut self.off_linktype,
        }
    }

    /// Loads the variable part of an offset into X, or gives nothing for a
    /// constant offset.
    fn gen_abs_offset_varpart(&mut self, which: AbsWhich) -> R<Option<usize>> {
        let off = *self.abs_offset(which);
        if !off.is_variable {
            return Ok(None);
        }
        let reg = match off.reg {
            Some(reg) => reg,
            None => {
                let reg = self.alloc_reg()?;
                self.abs_offset(which).reg = Some(reg);
                reg
            }
        };
        Ok(Some(self.new_stmt_k(op(BPF_LDX | BPF_MEM), reg as u32)))
    }

    fn gen_load_absoffsetrel(&mut self, which: AbsWhich, offset: u32, size: u16) -> R<usize> {
        let constant = self.abs_offset(which).constant_part;
        let k = constant.wrapping_add(offset);
        Ok(match self.gen_abs_offset_varpart(which)? {
            Some(s) => {
                let s2 = self.new_stmt_k(op(BPF_LD | BPF_IND | size), k);
                self.sappend(s, s2);
                s
            }
            None => self.new_stmt_k(op(BPF_LD | BPF_ABS | size), k),
        })
    }

    /// Loads a value at an offset relative to a header into A.
    fn gen_load_a(&mut self, offrel: OffRel, offset: u32, size: u16) -> R<usize> {
        let nl = self.off_nl;
        match offrel {
            OffRel::Packet => Ok(self.new_stmt_k(op(BPF_LD | BPF_ABS | size), offset)),
            OffRel::LinkHdr => self.gen_load_absoffsetrel(AbsWhich::LinkHdr, offset, size),
            OffRel::PrevLinkHdr => self.gen_load_absoffsetrel(AbsWhich::PrevLinkHdr, offset, size),
            OffRel::Llc => self.gen_load_absoffsetrel(AbsWhich::LinkPl, offset, size),
            OffRel::PrevMplsHdr => {
                let offset = nl.wrapping_sub(4).wrapping_add(offset);
                self.gen_load_absoffsetrel(AbsWhich::LinkPl, offset, size)
            }
            OffRel::LinkPl => {
                self.gen_load_absoffsetrel(AbsWhich::LinkPl, nl.wrapping_add(offset), size)
            }
            OffRel::LinkPlNoSnap => {
                let offset = self.off_nl_nosnap.wrapping_add(offset);
                self.gen_load_absoffsetrel(AbsWhich::LinkPl, offset, size)
            }
            OffRel::LinkType => self.gen_load_absoffsetrel(AbsWhich::LinkType, offset, size),
            OffRel::TranIpv4 => {
                let s = self.gen_loadx_iphdrlen()?;
                let k = self
                    .off_linkpl
                    .constant_part
                    .wrapping_add(nl)
                    .wrapping_add(offset);
                let s2 = self.new_stmt_k(op(BPF_LD | BPF_IND | size), k);
                self.sappend(s, s2);
                Ok(s)
            }
            OffRel::TranIpv6 => {
                let offset = nl.wrapping_add(40).wrapping_add(offset);
                self.gen_load_absoffsetrel(AbsWhich::LinkPl, offset, size)
            }
        }
    }

    /// Loads the length of the IPv4 header into X, plus the variable part of
    /// the offset of the link-layer payload.
    fn gen_loadx_iphdrlen(&mut self) -> R<usize> {
        let k = self.off_linkpl.constant_part.wrapping_add(self.off_nl);
        Ok(match self.gen_abs_offset_varpart(AbsWhich::LinkPl)? {
            Some(s) => {
                let s2 = self.new_stmt_k(op(BPF_LD | BPF_IND | BPF_B), k);
                self.sappend(s, s2);
                let s2 = self.new_stmt_k(op(BPF_ALU | BPF_AND | BPF_K), 0xf);
                self.sappend(s, s2);
                let s2 = self.new_stmt_k(op(BPF_ALU | BPF_LSH | BPF_K), 2);
                self.sappend(s, s2);
                let s2 = self.new_stmt(op(BPF_ALU | BPF_ADD | BPF_X));
                self.sappend(s, s2);
                let s2 = self.new_stmt(op(BPF_MISC | BPF_TAX));
                self.sappend(s, s2);
                s
            }
            None => self.new_stmt_k(op(BPF_LDX | BPF_MSH | BPF_B), k),
        })
    }

    #[expect(clippy::too_many_arguments, reason = "the arguments of gen_ncmp")]
    fn gen_ncmp(
        &mut self,
        offrel: OffRel,
        offset: u32,
        size: u16,
        mask: u32,
        jtype: u16,
        reverse: bool,
        v: u32,
    ) -> R<usize> {
        let s = self.gen_load_a(offrel, offset, size)?;
        if mask != 0xffff_ffff {
            let s2 = self.new_stmt_k(op(BPF_ALU | BPF_AND | BPF_K), mask);
            self.sappend(s, s2);
        }
        let b = self.new_block(jmp(jtype));
        self.ic.blocks[b].stmts = Some(s);
        self.ic.blocks[b].k = v;
        if reverse && (jtype == BPF_JGT || jtype == BPF_JGE) {
            self.not(b);
        }
        Ok(b)
    }

    fn gen_cmp(&mut self, offrel: OffRel, offset: u32, size: u16, v: u32) -> R<usize> {
        self.gen_ncmp(offrel, offset, size, 0xffff_ffff, BPF_JEQ, false, v)
    }

    fn gen_mcmp(&mut self, offrel: OffRel, offset: u32, size: u16, v: u32, mask: u32) -> R<usize> {
        self.gen_ncmp(offrel, offset, size, mask, BPF_JEQ, false, v)
    }

    /// Fails unless the link type has an 802.11 header.
    ///
    /// gencode.c, gen_p80211_type and gen_p80211_fcdir.
    fn check_802_11(&mut self, msg: &str) -> R<()> {
        match self.linktype {
            DLT_IEEE802_11 | DLT_PRISM_HEADER | DLT_IEEE802_11_RADIO_AVS | DLT_IEEE802_11_RADIO => {
                Ok(())
            }
            _ => Err(self.bpf_error(msg.to_string())),
        }
    }

    fn gen_cmp_gt(&mut self, offrel: OffRel, offset: u32, size: u16, v: u32) -> R<usize> {
        self.gen_ncmp(offrel, offset, size, 0xffff_ffff, BPF_JGT, false, v)
    }

    fn gen_cmp_lt(&mut self, offrel: OffRel, offset: u32, size: u16, v: u32) -> R<usize> {
        self.gen_ncmp(offrel, offset, size, 0xffff_ffff, BPF_JGE, true, v)
    }

    /// Computes the variable offsets of the link-layer headers at the start
    /// of the program.
    ///
    /// gencode.c, insert_compute_vloffsets.
    fn insert_compute_vloffsets(&mut self, b: usize) -> R<()> {
        if self.off_linkpl.reg.is_some()
            && self.off_linkhdr.is_variable
            && self.off_linkhdr.reg.is_none()
        {
            self.off_linkhdr.reg = Some(self.alloc_reg()?);
        }
        // The loaders of the radio and the 802.11 headers, and of the
        // pflog header, give nothing while no register needs them.
        let mut s = None;
        // The loader of the prism header has branches inside a list of
        // statements, which the optimizer can't handle, so it turns the
        // optimizer off even when it gives nothing,
        // gen_load_prism_llprefixlen.
        if self.outermostlinktype == DLT_PRISM_HEADER {
            self.no_optimize = true;
        }
        if matches!(
            self.outermostlinktype,
            DLT_PRISM_HEADER
                | DLT_IEEE802_11_RADIO_AVS
                | DLT_IEEE802_11_RADIO
                | DLT_PPI
                | DLT_IEEE802_11
                | DLT_PFLOG
        ) && (self.off_linkhdr.reg.is_some() || self.off_linkpl.reg.is_some())
        {
            return self.not_ported("variable-length link-layer headers");
        }
        if self.is_vlan_vloffset {
            let linkpl = match self.off_linkpl.reg {
                Some(reg) => reg,
                None => self.alloc_reg()?,
            };
            self.off_linkpl.reg = Some(linkpl);
            let linktype = match self.off_linktype.reg {
                Some(reg) => reg,
                None => self.alloc_reg()?,
            };
            self.off_linktype.reg = Some(linktype);
            let first = self.new_stmt_k(op(BPF_LD | BPF_W | BPF_IMM), 0);
            let s2 = self.new_stmt_k(op(BPF_ST), linkpl as u32);
            self.sappend(first, s2);
            let s2 = self.new_stmt_k(op(BPF_ST), linktype as u32);
            self.sappend(first, s2);
            s = Some(first);
        }
        if let Some(s) = s {
            if let Some(stmts) = self.ic.blocks[b].stmts {
                self.sappend(s, stmts);
            }
            self.ic.blocks[b].stmts = Some(s);
        }
        Ok(())
    }

    /// The check that a PPI header has 802.11 after it.
    fn gen_ppi_dlt_check(&mut self) -> Option<usize> {
        if self.linktype != DLT_PPI {
            return None;
        }
        let s = self.new_stmt_k(op(BPF_LD | BPF_W | BPF_ABS), 4);
        let b = self.new_block(jmp(BPF_JEQ));
        self.ic.blocks[b].stmts = Some(s);
        // SWAPLONG of the value, the header is little-endian.
        self.ic.blocks[b].k = DLT_IEEE802_11.swap_bytes();
        Some(b)
    }

    fn gen_proto_abbrev_internal(&mut self, _proto: i32) -> R<usize> {
        self.not_ported("protocol abbreviations")
    }

    fn gen_ipfrag(&mut self) -> R<usize> {
        self.not_ported("gen_ipfrag")
    }

    fn alloc_reg(&mut self) -> R<usize> {
        for _ in 0..BPF_MEMWORDS {
            if self.regused[self.curreg] {
                self.curreg = (self.curreg + 1) % BPF_MEMWORDS as usize;
            } else {
                self.regused[self.curreg] = true;
                return Ok(self.curreg);
            }
        }
        Err(self.bpf_error("too many registers needed to evaluate expression"))
    }

    fn free_reg(&mut self, n: usize) {
        self.regused[n] = false;
    }

    fn xfer_to_x(&mut self, a: usize) -> usize {
        let regno = self.arths[a].regno;
        self.new_stmt_k(op(BPF_LDX | BPF_MEM), regno as u32)
    }

    fn xfer_to_a(&mut self, a: usize) -> usize {
        let regno = self.arths[a].regno;
        self.new_stmt_k(op(BPF_LD | BPF_MEM), regno as u32)
    }

    fn new_arth(&mut self, s: usize, regno: usize) -> usize {
        self.arths.push(Arth { b: None, s, regno });
        self.arths.len() - 1
    }

    /// Adds a protocol check to those of an arithmetic value.
    fn arth_and(&mut self, inst: usize, b: usize) {
        if let Some(old) = self.arths[inst].b {
            self.and(old, b);
        }
        self.arths[inst].b = Some(b);
    }

    fn gen_load_internal(&mut self, proto: i32, inst: usize, size: u32) -> R<usize> {
        let regno = self.alloc_reg()?;
        self.free_reg(self.arths[inst].regno);
        let size = match size {
            1 => BPF_B,
            2 => BPF_H,
            4 => BPF_W,
            _ => return Err(self.bpf_error("data size must be 1, 2, or 4")),
        };
        let load = op(BPF_LD | BPF_IND | size);
        let inst_s = self.arths[inst].s;
        let Ok(proto) = u8::try_from(proto) else {
            return Err(self.bpf_error("unsupported index operation"));
        };
        match proto {
            Q_RADIO => {
                if !matches!(
                    self.linktype,
                    DLT_IEEE802_11_RADIO_AVS | DLT_IEEE802_11_RADIO | DLT_PRISM_HEADER
                ) {
                    return Err(self.bpf_error("radio information not present in capture"));
                }
                let s = self.xfer_to_x(inst);
                let tmp = self.new_stmt(load);
                self.sappend(s, tmp);
                self.sappend(inst_s, s);
            }
            Q_LINK => {
                let s = self.index_into_x(AbsWhich::LinkHdr, inst)?;
                let tmp = self.new_stmt_k(load, self.off_linkhdr.constant_part);
                self.sappend(s, tmp);
                self.sappend(inst_s, s);
            }
            Q_IP | Q_ARP | Q_RARP | Q_ATALK | Q_DECNET | Q_SCA | Q_LAT | Q_MOPRC | Q_MOPDL
            | Q_IPV6 => {
                let s = self.index_into_x(AbsWhich::LinkPl, inst)?;
                let k = self.off_linkpl.constant_part.wrapping_add(self.off_nl);
                let tmp = self.new_stmt_k(load, k);
                self.sappend(s, tmp);
                self.sappend(inst_s, s);
                let b = self.gen_proto_abbrev_internal(i32::from(proto))?;
                self.arth_and(inst, b);
            }
            Q_SCTP | Q_TCP | Q_UDP | Q_ICMP | Q_IGMP | Q_IGRP | Q_PIM | Q_VRRP | Q_CARP => {
                let s = self.gen_loadx_iphdrlen()?;
                let a = self.xfer_to_a(inst);
                self.sappend(s, a);
                let add = self.new_stmt(op(BPF_ALU | BPF_ADD | BPF_X));
                self.sappend(s, add);
                let tax = self.new_stmt(op(BPF_MISC | BPF_TAX));
                self.sappend(s, tax);
                let k = self.off_linkpl.constant_part.wrapping_add(self.off_nl);
                let tmp = self.new_stmt_k(load, k);
                self.sappend(s, tmp);
                self.sappend(inst_s, s);
                let abbrev = self.gen_proto_abbrev_internal(i32::from(proto))?;
                let b = self.gen_ipfrag()?;
                self.and(abbrev, b);
                if let Some(old) = self.arths[inst].b {
                    self.and(old, b);
                }
                let ip = self.gen_proto_abbrev_internal(i32::from(Q_IP))?;
                self.and(ip, b);
                self.arths[inst].b = Some(b);
            }
            Q_ICMPV6 => {
                let b = self.gen_proto_abbrev_internal(i32::from(Q_IPV6))?;
                self.arth_and(inst, b);
                // The next header field of IPv6 is ICMPv6.
                let b = self.gen_cmp(OffRel::LinkPl, 6, BPF_B, 58)?;
                self.arth_and(inst, b);
                let s = self.index_into_x(AbsWhich::LinkPl, inst)?;
                let k = self
                    .off_linkpl
                    .constant_part
                    .wrapping_add(self.off_nl)
                    .wrapping_add(40);
                let tmp = self.new_stmt_k(load, k);
                self.sappend(s, tmp);
                self.sappend(inst_s, s);
            }
            _ => return Err(self.bpf_error("unsupported index operation")),
        }
        self.arths[inst].regno = regno;
        let s = self.new_stmt_k(op(BPF_ST), regno as u32);
        self.sappend(inst_s, s);
        Ok(inst)
    }

    /// Puts the index of `inst` plus the variable part of an offset into X,
    /// the common start of the cases of gen_load_internal.
    fn index_into_x(&mut self, which: AbsWhich, inst: usize) -> R<usize> {
        Ok(match self.gen_abs_offset_varpart(which)? {
            Some(s) => {
                let a = self.xfer_to_a(inst);
                self.sappend(s, a);
                let add = self.new_stmt(op(BPF_ALU | BPF_ADD | BPF_X));
                self.sappend(s, add);
                let tax = self.new_stmt(op(BPF_MISC | BPF_TAX));
                self.sappend(s, tax);
                s
            }
            None => self.xfer_to_x(inst),
        })
    }

    fn gen_relation_internal(&mut self, code: i32, a0: usize, a1: usize, reversed: bool) -> usize {
        let s0 = self.xfer_to_x(a1);
        let s1 = self.xfer_to_a(a0);
        let b = if code == op(BPF_JEQ) {
            let s2 = self.new_stmt(op(BPF_ALU | BPF_SUB | BPF_X));
            self.sappend(s1, s2);
            self.new_block(jmp(BPF_JEQ))
        } else {
            self.new_block(op(BPF_JMP | BPF_X) | code)
        };
        if reversed {
            self.not(b);
        }
        let (arth0, arth1) = (self.arths[a0], self.arths[a1]);
        self.sappend(s0, s1);
        self.sappend(arth1.s, s0);
        self.sappend(arth0.s, arth1.s);
        self.ic.blocks[b].stmts = Some(arth0.s);
        self.free_reg(arth0.regno);
        self.free_reg(arth1.regno);
        // The protocol checks of both values come first.
        let checks = match (arth0.b, arth1.b) {
            (Some(b0), Some(b1)) => {
                self.and(b0, b1);
                Some(b1)
            }
            (b0, b1) => b0.or(b1),
        };
        if let Some(checks) = checks {
            self.and(checks, b);
        }
        b
    }

    fn gen_arth_internal(&mut self, code: i32, a0: usize, a1: usize) -> R<usize> {
        let first = self.ic.stmts[self.arths[a1].s];
        let imm = first.code == op(BPF_LD | BPF_IMM);
        if code == op(BPF_DIV) && imm && first.k == 0 {
            return Err(self.bpf_error("division by zero"));
        } else if code == op(BPF_MOD) && imm && first.k == 0 {
            return Err(self.bpf_error("modulus by zero"));
        } else if (code == op(BPF_LSH) || code == op(BPF_RSH)) && imm && first.k > 31 {
            return Err(self.bpf_error("shift by more than 31 bits"));
        }
        let s0 = self.xfer_to_x(a1);
        let s1 = self.xfer_to_a(a0);
        let s2 = self.new_stmt(op(BPF_ALU | BPF_X) | code);
        self.sappend(s1, s2);
        self.sappend(s0, s1);
        let (arth0, arth1) = (self.arths[a0], self.arths[a1]);
        self.sappend(arth1.s, s0);
        self.sappend(arth0.s, arth1.s);
        self.free_reg(arth0.regno);
        self.free_reg(arth1.regno);
        let regno = self.alloc_reg()?;
        let s0 = self.new_stmt_k(op(BPF_ST), regno as u32);
        self.arths[a0].regno = regno;
        self.sappend(arth0.s, s0);
        Ok(a0)
    }

    fn gen_len(&mut self, jmp_code: u16, n: i32) -> usize {
        let s = self.new_stmt(op(BPF_LD | BPF_LEN));
        let b = self.new_block(jmp(jmp_code));
        self.ic.blocks[b].stmts = Some(s);
        self.ic.blocks[b].k = n as u32;
        b
    }

    fn gen_byteop_internal(&mut self, op_char: i32, idx: i32, val: u32) -> R<usize> {
        let idx = idx as u32;
        let code = match u8::try_from(op_char) {
            Ok(b'=') => return self.gen_cmp(OffRel::LinkHdr, idx, BPF_B, val),
            Ok(b'<') => return self.gen_cmp_lt(OffRel::LinkHdr, idx, BPF_B, val),
            Ok(b'>') => return self.gen_cmp_gt(OffRel::LinkHdr, idx, BPF_B, val),
            Ok(b'|') => BPF_ALU | BPF_OR | BPF_K,
            Ok(b'&') => BPF_ALU | BPF_AND | BPF_K,
            // The parser gives no other operator, and the C code aborts.
            _ => return Err(self.bpf_error(format!("unknown byte operator {op_char}"))),
        };
        // Like in the original, the operation works on A without a load.
        let s = self.new_stmt_k(op(code), val);
        let b = self.new_block(jmp(BPF_JEQ));
        self.ic.blocks[b].stmts = Some(s);
        self.not(b);
        Ok(b)
    }
}

impl Gen for Compiler {
    type Block = usize;
    type Arth = usize;

    fn error(&mut self) -> &mut Option<String> {
        &mut self.error
    }

    fn finish_parse(&mut self, p: usize) -> Option<()> {
        self.finish_parse_internal(p).ok()
    }

    fn gen_loadi(&mut self, val: u32) -> Option<usize> {
        let reg = self.alloc_reg().ok()?;
        let s = self.new_stmt_k(op(BPF_LD | BPF_IMM), val);
        let st = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.ic.stmts[s].next = Some(st);
        Some(self.new_arth(s, reg))
    }

    fn gen_load(&mut self, proto: i32, inst: usize, size: u32) -> Option<usize> {
        self.gen_load_internal(proto, inst, size).ok()
    }

    fn gen_loadlen(&mut self) -> Option<usize> {
        let reg = self.alloc_reg().ok()?;
        let s = self.new_stmt(op(BPF_LD | BPF_LEN));
        let st = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.ic.stmts[s].next = Some(st);
        Some(self.new_arth(s, reg))
    }

    fn gen_neg(&mut self, a: usize) -> Option<usize> {
        let Arth { s: list, regno, .. } = self.arths[a];
        let s = self.xfer_to_a(a);
        self.sappend(list, s);
        let s = self.new_stmt_k(op(BPF_ALU | BPF_NEG), 0);
        self.sappend(list, s);
        let s = self.new_stmt_k(op(BPF_ST), regno as u32);
        self.sappend(list, s);
        Some(a)
    }

    fn gen_arth(&mut self, code: i32, a0: usize, a1: usize) -> Option<usize> {
        self.gen_arth_internal(code, a0, a1).ok()
    }

    fn gen_and(&mut self, b0: usize, b1: usize) {
        self.and(b0, b1);
    }

    fn gen_or(&mut self, b0: usize, b1: usize) {
        self.or(b0, b1);
    }

    fn gen_not(&mut self, b: usize) {
        self.not(b);
    }

    fn gen_scode(&mut self, _name: &str, _q: Qual) -> Option<usize> {
        self.not_ported("gen_scode").ok()
    }

    fn gen_ecode(&mut self, _s: &str, _q: Qual) -> Option<usize> {
        self.not_ported("gen_ecode").ok()
    }

    fn gen_acode(&mut self, _s: &str, _q: Qual) -> Option<usize> {
        self.not_ported("gen_acode").ok()
    }

    fn gen_mcode(
        &mut self,
        _s1: &str,
        _s2: Option<&str>,
        _masklen: u32,
        _q: Qual,
    ) -> Option<usize> {
        self.not_ported("gen_mcode").ok()
    }

    fn gen_mcode6(&mut self, _s: &str, _masklen: u32, _q: Qual) -> Option<usize> {
        self.not_ported("gen_mcode6").ok()
    }

    fn gen_ncode(&mut self, _s: Option<&str>, _v: u32, _q: Qual) -> Option<usize> {
        self.not_ported("gen_ncode").ok()
    }

    fn gen_proto_abbrev(&mut self, proto: i32) -> Option<usize> {
        self.gen_proto_abbrev_internal(proto).ok()
    }

    fn gen_relation(&mut self, code: i32, a0: usize, a1: usize, reversed: bool) -> Option<usize> {
        Some(self.gen_relation_internal(code, a0, a1, reversed))
    }

    fn gen_less(&mut self, n: i32) -> Option<usize> {
        let b = self.gen_len(BPF_JGT, n);
        self.not(b);
        Some(b)
    }

    fn gen_greater(&mut self, n: i32) -> Option<usize> {
        Some(self.gen_len(BPF_JGE, n))
    }

    fn gen_byteop(&mut self, op: i32, idx: i32, val: u32) -> Option<usize> {
        self.gen_byteop_internal(op, idx, val).ok()
    }

    fn gen_broadcast(&mut self, _proto: i32) -> Option<usize> {
        self.not_ported("gen_broadcast").ok()
    }

    fn gen_multicast(&mut self, _proto: i32) -> Option<usize> {
        self.not_ported("gen_multicast").ok()
    }

    fn gen_ifindex(&mut self, _ifindex: i32) -> Option<usize> {
        self.not_ported("gen_ifindex").ok()
    }

    fn gen_inbound(&mut self, _dir: i32) -> Option<usize> {
        self.not_ported("gen_inbound").ok()
    }

    fn gen_llc(&mut self) -> Option<usize> {
        self.not_ported("gen_llc").ok()
    }

    fn gen_llc_i(&mut self) -> Option<usize> {
        self.not_ported("gen_llc_i").ok()
    }

    fn gen_llc_s(&mut self) -> Option<usize> {
        self.not_ported("gen_llc_s").ok()
    }

    fn gen_llc_u(&mut self) -> Option<usize> {
        self.not_ported("gen_llc_u").ok()
    }

    fn gen_llc_s_subtype(&mut self, _subtype: u32) -> Option<usize> {
        self.not_ported("gen_llc_s_subtype").ok()
    }

    fn gen_llc_u_subtype(&mut self, _subtype: u32) -> Option<usize> {
        self.not_ported("gen_llc_u_subtype").ok()
    }

    fn gen_vlan(&mut self, _vlan_num: u32, _has_vlan_tag: bool) -> Option<usize> {
        self.not_ported("gen_vlan").ok()
    }

    fn gen_mpls(&mut self, _label_num: u32, _has_label_num: bool) -> Option<usize> {
        self.not_ported("gen_mpls").ok()
    }

    fn gen_pppoed(&mut self) -> Option<usize> {
        self.not_ported("gen_pppoed").ok()
    }

    fn gen_pppoes(&mut self, _sess_num: u32, _has_sess_num: bool) -> Option<usize> {
        self.not_ported("gen_pppoes").ok()
    }

    fn gen_geneve(&mut self, _vni: u32, _has_vni: bool) -> Option<usize> {
        self.not_ported("gen_geneve").ok()
    }

    fn gen_atmfield_code(
        &mut self,
        _atmfield: i32,
        _jvalue: u32,
        _jtype: i32,
        _reverse: bool,
    ) -> Option<usize> {
        self.not_ported("gen_atmfield_code").ok()
    }

    fn gen_atmtype_abbrev(&mut self, _ty: i32) -> Option<usize> {
        self.not_ported("gen_atmtype_abbrev").ok()
    }

    fn gen_atmmulti_abbrev(&mut self, _ty: i32) -> Option<usize> {
        self.not_ported("gen_atmmulti_abbrev").ok()
    }

    fn gen_mtp2type_abbrev(&mut self, _ty: i32) -> Option<usize> {
        self.not_ported("gen_mtp2type_abbrev").ok()
    }

    fn gen_mtp3field_code(
        &mut self,
        _mtp3field: i32,
        _jvalue: u32,
        _jtype: i32,
        _reverse: bool,
    ) -> Option<usize> {
        self.not_ported("gen_mtp3field_code").ok()
    }

    fn gen_pf_ifname(&mut self, _ifname: &str) -> Option<usize> {
        self.not_ported("gen_pf_ifname").ok()
    }

    fn gen_pf_rnr(&mut self, _rnr: i32) -> Option<usize> {
        self.not_ported("gen_pf_rnr").ok()
    }

    fn gen_pf_srnr(&mut self, _srnr: i32) -> Option<usize> {
        self.not_ported("gen_pf_srnr").ok()
    }

    fn gen_pf_ruleset(&mut self, _ruleset: &str) -> Option<usize> {
        self.not_ported("gen_pf_ruleset").ok()
    }

    fn gen_pf_reason(&mut self, _reason: i32) -> Option<usize> {
        self.not_ported("gen_pf_reason").ok()
    }

    fn gen_pf_action(&mut self, _action: i32) -> Option<usize> {
        self.not_ported("gen_pf_action").ok()
    }

    fn gen_p80211_type(&mut self, ty: u32, mask: u32) -> Option<usize> {
        self.check_802_11("802.11 link-layer types supported only on 802.11")
            .ok()?;
        self.gen_mcmp(OffRel::LinkHdr, 0, BPF_B, ty, mask).ok()
    }

    fn gen_p80211_fcdir(&mut self, fcdir: u32) -> Option<usize> {
        self.check_802_11("frame direction supported only with 802.11 headers")
            .ok()?;
        self.gen_mcmp(OffRel::LinkHdr, 1, BPF_B, fcdir, IEEE80211_FC1_DIR_MASK)
            .ok()
    }
}

/// The names of the values, for the tests that read the sources of
/// libpcap.
#[cfg(test)]
pub(super) const NAMES: &[(&str, i32)] = &[
    ("Q_HOST", Q_HOST as i32),
    ("Q_NET", Q_NET as i32),
    ("Q_PORT", Q_PORT as i32),
    ("Q_GATEWAY", Q_GATEWAY as i32),
    ("Q_PROTO", Q_PROTO as i32),
    ("Q_PROTOCHAIN", Q_PROTOCHAIN as i32),
    ("Q_PORTRANGE", Q_PORTRANGE as i32),
    ("Q_LINK", Q_LINK as i32),
    ("Q_IP", Q_IP as i32),
    ("Q_ARP", Q_ARP as i32),
    ("Q_RARP", Q_RARP as i32),
    ("Q_SCTP", Q_SCTP as i32),
    ("Q_TCP", Q_TCP as i32),
    ("Q_UDP", Q_UDP as i32),
    ("Q_ICMP", Q_ICMP as i32),
    ("Q_IGMP", Q_IGMP as i32),
    ("Q_IGRP", Q_IGRP as i32),
    ("Q_ATALK", Q_ATALK as i32),
    ("Q_DECNET", Q_DECNET as i32),
    ("Q_LAT", Q_LAT as i32),
    ("Q_SCA", Q_SCA as i32),
    ("Q_MOPRC", Q_MOPRC as i32),
    ("Q_MOPDL", Q_MOPDL as i32),
    ("Q_IPV6", Q_IPV6 as i32),
    ("Q_ICMPV6", Q_ICMPV6 as i32),
    ("Q_AH", Q_AH as i32),
    ("Q_ESP", Q_ESP as i32),
    ("Q_PIM", Q_PIM as i32),
    ("Q_VRRP", Q_VRRP as i32),
    ("Q_AARP", Q_AARP as i32),
    ("Q_ISO", Q_ISO as i32),
    ("Q_ESIS", Q_ESIS as i32),
    ("Q_ISIS", Q_ISIS as i32),
    ("Q_CLNP", Q_CLNP as i32),
    ("Q_STP", Q_STP as i32),
    ("Q_IPX", Q_IPX as i32),
    ("Q_NETBEUI", Q_NETBEUI as i32),
    ("Q_ISIS_L1", Q_ISIS_L1 as i32),
    ("Q_ISIS_L2", Q_ISIS_L2 as i32),
    ("Q_ISIS_IIH", Q_ISIS_IIH as i32),
    ("Q_ISIS_SNP", Q_ISIS_SNP as i32),
    ("Q_ISIS_CSNP", Q_ISIS_CSNP as i32),
    ("Q_ISIS_PSNP", Q_ISIS_PSNP as i32),
    ("Q_ISIS_LSP", Q_ISIS_LSP as i32),
    ("Q_RADIO", Q_RADIO as i32),
    ("Q_CARP", Q_CARP as i32),
    ("Q_SRC", Q_SRC as i32),
    ("Q_DST", Q_DST as i32),
    ("Q_OR", Q_OR as i32),
    ("Q_AND", Q_AND as i32),
    ("Q_ADDR1", Q_ADDR1 as i32),
    ("Q_ADDR2", Q_ADDR2 as i32),
    ("Q_ADDR3", Q_ADDR3 as i32),
    ("Q_ADDR4", Q_ADDR4 as i32),
    ("Q_RA", Q_RA as i32),
    ("Q_TA", Q_TA as i32),
    ("Q_DEFAULT", Q_DEFAULT as i32),
    ("Q_UNDEF", Q_UNDEF as i32),
    ("A_METAC", A_METAC),
    ("A_BCC", A_BCC),
    ("A_OAMF4SC", A_OAMF4SC),
    ("A_OAMF4EC", A_OAMF4EC),
    ("A_SC", A_SC),
    ("A_ILMIC", A_ILMIC),
    ("A_OAM", A_OAM),
    ("A_OAMF4", A_OAMF4),
    ("A_LANE", A_LANE),
    ("A_LLC", A_LLC),
    ("A_SETUP", A_SETUP),
    ("A_CALLPROCEED", A_CALLPROCEED),
    ("A_CONNECT", A_CONNECT),
    ("A_CONNECTACK", A_CONNECTACK),
    ("A_RELEASE", A_RELEASE),
    ("A_RELEASE_DONE", A_RELEASE_DONE),
    ("A_VPI", A_VPI),
    ("A_VCI", A_VCI),
    ("A_PROTOTYPE", A_PROTOTYPE),
    ("A_MSGTYPE", A_MSGTYPE),
    ("A_CALLREFTYPE", A_CALLREFTYPE),
    ("A_CONNECTMSG", A_CONNECTMSG),
    ("A_METACONNECT", A_METACONNECT),
    ("M_FISU", M_FISU),
    ("M_LSSU", M_LSSU),
    ("M_MSU", M_MSU),
    ("MH_FISU", MH_FISU),
    ("MH_LSSU", MH_LSSU),
    ("MH_MSU", MH_MSU),
    ("M_SIO", M_SIO),
    ("M_OPC", M_OPC),
    ("M_DPC", M_DPC),
    ("M_SLS", M_SLS),
    ("MH_SIO", MH_SIO),
    ("MH_OPC", MH_OPC),
    ("MH_DPC", MH_DPC),
    ("MH_SLS", MH_SLS),
];

/// Reads `#define NAME VALUE` lines with a decimal or hexadecimal value
/// from headers of libpcap, for the tests.
#[cfg(test)]
pub(super) fn defines(files: &[&str]) -> std::collections::BTreeMap<String, i64> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream-libpcap");
    let mut defines = std::collections::BTreeMap::new();
    for file in files {
        let text = std::fs::read_to_string(root.join(file)).expect("a header of libpcap");
        for line in text.lines() {
            let mut words = line.split_whitespace();
            if let (Some("#define"), Some(name), Some(value)) =
                (words.next(), words.next(), words.next())
            {
                let value = value.trim_end_matches('U');
                let number = match value.strip_prefix("0x") {
                    Some(hex) => i64::from_str_radix(hex, 16),
                    None => value.parse(),
                };
                if let Ok(number) = number {
                    defines.insert(name.to_string(), number);
                }
            }
        }
    }
    defines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compares the values with the defines of gencode.h.
    #[test]
    fn values_match_the_header_of_libpcap() {
        let gencode = defines(&["gencode.h"]);
        for (name, value) in NAMES {
            assert_eq!(gencode.get(*name), Some(&i64::from(*value)), "{name}");
        }
        let ieee80211 = defines(&["ieee80211.h"]);
        assert_eq!(
            ieee80211.get("IEEE80211_FC1_DIR_MASK"),
            Some(&i64::from(IEEE80211_FC1_DIR_MASK))
        );
    }
}
