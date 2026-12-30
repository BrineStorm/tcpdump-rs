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
//! that optimize.c turns into a BPF program.

use std::net::IpAddr;

use super::bpf::*;
use super::dlt::*;
use super::grammar::parse;
use super::headers::*;
use super::nametoaddr::*;
use super::optimize::{bpf_optimize, icode_to_fcode, rejects_all};
use super::scanner::{NotANumber, set_error, stoulen};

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

// ATM fields.
pub const A_VPI: i32 = 51;
pub const A_VCI: i32 = 52;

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

    fn gen_and(&mut self, b0: Self::Block, b1: Self::Block) -> Self::Block;
    fn gen_or(&mut self, b0: Self::Block, b1: Self::Block) -> Self::Block;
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
    fn gen_inbound_outbound(&mut self, dir: i32) -> Option<Self::Block>;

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
    fn gen_vxlan(&mut self, vni: u32, has_vni: bool) -> Option<Self::Block>;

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

/// `PCAP_NETMASK_UNKNOWN` of pcap.h, the netmask of a program compiled
/// without one.
const NETMASK_UNKNOWN: u32 = 0xffff_ffff;

/// The direction bits of the second byte of the frame control field,
/// ieee80211.h.
const IEEE80211_FC1_DIR_MASK: u32 = 0x03;
const IEEE80211_FC1_DIR_DSTODS: u32 = 0x03;

/// The type and the subtype of the first byte of the frame control field,
/// ieee80211.h.
const IEEE80211_FC0_TYPE_MASK: u32 = 0x0c;
const IEEE80211_FC0_TYPE_CTL: u32 = 0x04;
const IEEE80211_FC0_TYPE_DATA: u32 = 0x08;
const IEEE80211_FC0_SUBTYPE_MASK: u32 = 0xf0;
const IEEE80211_FC0_SUBTYPE_CTS: u32 = 0xc0;
const IEEE80211_FC0_SUBTYPE_ACK: u32 = 0xd0;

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

/// The `meaning` of `struct block` in gencode.h.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Meaning {
    #[default]
    Uncertain,
    True,
    False,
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
    /// Whether the block always or never matches, for `and` and `or`.
    pub meaning: Meaning,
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

/// An encapsulation over UDP that `geneve` and `vxlan` look into.
#[derive(Debug, Clone, Copy)]
enum Encap {
    Geneve,
    Vxlan,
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

/// What gencode.c learns from the handle it compiles for, which differs
/// between a savefile and a live capture or a dead handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    /// Whether the handle reads a savefile, `bpf_pcap->rfile`.
    pub savefile: bool,
    /// Whether the savefile has the other byte order, `bpf_pcap->swapped`.
    pub swapped: bool,
    /// AF_INET6 of the system, which DLT_PFLOG has.
    pub af_inet6: Option<u32>,
    /// The value that DLT_NULL, DLT_LOOP and DLT_ENC have for IPv6 in a
    /// live capture. Npcap takes 24 on Windows, where AF_INET6 is 23.
    pub loopback_af_inet6: Option<u32>,
    /// `bpf_codegen_flags`, the Linux extensions of BPF that a live capture
    /// on Linux has, [`BPF_SPECIAL_VLAN_HANDLING`] and
    /// [`BPF_SPECIAL_BASIC_HANDLING`].
    pub bpf_codegen_flags: u32,
    /// Whether the code follows libpcap built for Linux, the
    /// `#if defined(__linux__)` branches of gencode.c.
    pub linux: bool,
}

/// pcap-int.h. The kernel gives the VLAN tag that it took out of a packet.
pub const BPF_SPECIAL_VLAN_HANDLING: u32 = 0x1;
/// pcap-int.h. The kernel gives the type, the interface and the protocol
/// of a packet.
pub const BPF_SPECIAL_BASIC_HANDLING: u32 = 0x2;

impl Handle {
    /// A live capture or a dead handle on this system.
    pub const LIVE: Handle = Handle {
        savefile: false,
        swapped: false,
        af_inet6: HOST_AF_INET6,
        loopback_af_inet6: if cfg!(windows) {
            Some(BSD_AFNUM_INET6_BSD)
        } else {
            HOST_AF_INET6
        },
        bpf_codegen_flags: 0,
        linux: cfg!(any(target_os = "linux", target_os = "android")),
    };

    /// A live capture or a dead handle on Linux, where the expected programs
    /// of the tests come from.
    pub const LINUX: Handle = Handle {
        savefile: false,
        swapped: false,
        af_inet6: Some(10),
        loopback_af_inet6: Some(10),
        bpf_codegen_flags: 0,
        linux: true,
    };

    /// A savefile on this system.
    pub const fn savefile(swapped: bool) -> Handle {
        Handle {
            savefile: true,
            swapped,
            ..Handle::LIVE
        }
    }
}

/// AF_INET6 of the system headers.
const HOST_AF_INET6: Option<u32> = if cfg!(any(target_os = "linux", target_os = "android")) {
    Some(10)
} else if cfg!(target_vendor = "apple") {
    Some(30)
} else if cfg!(any(target_os = "freebsd", target_os = "dragonfly")) {
    Some(28)
} else if cfg!(any(
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "aix"
)) {
    Some(24)
} else if cfg!(windows) {
    Some(23)
} else if cfg!(any(target_os = "solaris", target_os = "illumos")) {
    Some(26)
} else {
    None
};

/// `compiler_state_t`, the state of one compilation.
#[derive(Debug)]
pub struct Compiler<'a> {
    names: &'a dyn Names,
    handle: Handle,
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
    is_encap: bool,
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

/// Compiles a filter expression for `handle` with the given link-layer
/// type and snapshot length, and gives the program or the error message.
/// Names of hosts and networks come from the databases of the system.
///
/// gencode.c, pcap_compile.
pub fn compile(
    expr: &[u8],
    handle: Handle,
    linktype: u32,
    snaplen: u32,
    optimize: bool,
    netmask: u32,
) -> Result<Vec<BpfInsn>, String> {
    compile_with_names(
        expr,
        handle,
        linktype,
        snaplen,
        optimize,
        netmask,
        &SystemNames,
    )
}

/// The same as `compile` with the names of hosts and networks from `names`.
pub fn compile_with_names(
    expr: &[u8],
    handle: Handle,
    linktype: u32,
    snaplen: u32,
    optimize: bool,
    netmask: u32,
    names: &dyn Names,
) -> Result<Vec<BpfInsn>, String> {
    let mut cs = Compiler::new(netmask, snaplen, names, handle);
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

impl<'a> Compiler<'a> {
    fn new(netmask: u32, snaplen: u32, names: &'a dyn Names, handle: Handle) -> Compiler<'a> {
        Compiler {
            names,
            handle,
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
            is_encap: false,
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

    /// `bpf_error`. It replaces an error of the scanner, which the parser
    /// may follow with a reduction before it stops.
    fn bpf_error(&mut self, message: impl Into<String>) -> Abort {
        self.error = None;
        set_error(&mut self.error, message.into());
        Abort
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

    /// gencode.c, gen_and. A check that always or never matches leaves out
    /// the other check.
    fn and(&mut self, b0: usize, b1: usize) -> usize {
        match (self.ic.blocks[b0].meaning, self.ic.blocks[b1].meaning) {
            (Meaning::False, _) => return b0,
            (_, Meaning::False) => return b1,
            (Meaning::True, _) => return b1,
            (_, Meaning::True) => return b0,
            _ => {}
        }
        let head1 = self.ic.blocks[b1].head;
        self.backpatch(b0, head1);
        self.flip(b0);
        self.flip(b1);
        self.merge(b1, b0);
        self.flip(b1);
        self.ic.blocks[b1].head = self.ic.blocks[b0].head;
        b1
    }

    /// gencode.c, gen_or.
    fn or(&mut self, b0: usize, b1: usize) -> usize {
        match (self.ic.blocks[b0].meaning, self.ic.blocks[b1].meaning) {
            (Meaning::False, _) => return b1,
            (_, Meaning::False) => return b0,
            (Meaning::True, _) => return b0,
            (_, Meaning::True) => return b1,
            _ => {}
        }
        self.flip(b0);
        let head1 = self.ic.blocks[b1].head;
        self.backpatch(b0, head1);
        self.flip(b0);
        self.merge(b1, b0);
        self.ic.blocks[b1].head = self.ic.blocks[b0].head;
        b1
    }

    /// Swaps the branches of a block for the merges of `and` and `or`.
    fn flip(&mut self, b: usize) {
        let block = &mut self.ic.blocks[b];
        block.sense = !block.sense;
    }

    /// gencode.c, gen_not.
    fn not(&mut self, b: usize) {
        self.flip(b);
        let block = &mut self.ic.blocks[b];
        block.meaning = match block.meaning {
            Meaning::True => Meaning::False,
            Meaning::False => Meaning::True,
            Meaning::Uncertain => Meaning::Uncertain,
        };
    }

    /// Puts the statements `s` before the statements of the block. The
    /// block may stop being a constant. gencode.c, sprepend_to_block.
    fn sprepend_to_block(&mut self, s: Option<usize>, b: usize) -> usize {
        if let Some(s) = s {
            if let Some(stmts) = self.ic.blocks[b].stmts {
                self.sappend(s, stmts);
            }
            let block = &mut self.ic.blocks[b];
            block.stmts = Some(s);
            block.meaning = Meaning::Uncertain;
        }
        b
    }

    fn finish_parse_internal(&mut self, p: usize) -> R<()> {
        let head = self.ic.blocks[p].head;
        self.insert_compute_vloffsets(head)?;
        let p = match self.gen_ppi_dlt_check() {
            Some(check) => self.and(check, p),
            None => p,
        };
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
        self.is_encap = false;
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
            // The destination, the source and the 4-byte DSA tag, then the
            // EtherType.
            DLT_DSA_TAG_BRCM | DLT_DSA_TAG_DSA => (6 + 6 + 4, 6 + 6 + 4 + 2, 0, 3),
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
        // The negation covers `!=` too, like in libpcap 1.11.
        if reverse {
            self.not(b);
        }
        Ok(b)
    }

    fn gen_cmp(&mut self, offrel: OffRel, offset: u32, size: u16, v: u32) -> R<usize> {
        self.gen_ncmp(offrel, offset, size, 0xffff_ffff, BPF_JEQ, false, v)
    }

    /// gencode.c, gen_mcmp. Under the mask 0 every value is 0.
    fn gen_mcmp(&mut self, offrel: OffRel, offset: u32, size: u16, v: u32, mask: u32) -> R<usize> {
        if mask == 0 {
            return Ok(self.gen_uncond(v == 0));
        }
        self.gen_ncmp(offrel, offset, size, mask, BPF_JEQ, false, v)
    }

    /// Fails on `kw` unless the link type has an 802.11 header.
    ///
    /// gencode.c, gen_p80211_type and gen_p80211_fcdir.
    fn check_802_11(&mut self, kw: &str) -> R<()> {
        match self.linktype {
            DLT_IEEE802_11
            | DLT_PRISM_HEADER
            | DLT_IEEE802_11_RADIO_AVS
            | DLT_IEEE802_11_RADIO
            | DLT_PPI => Ok(()),
            _ => self.fail_kw_on_dlt(kw),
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
        // The length of the radio header first, then the length of the
        // 802.11 header after it.
        let mut s = match self.outermostlinktype {
            DLT_PRISM_HEADER => self.gen_load_prism_llprefixlen(),
            DLT_IEEE802_11_RADIO_AVS => self.gen_load_avs_llprefixlen(),
            DLT_IEEE802_11_RADIO | DLT_PPI => self.gen_load_radiotap_llprefixlen(),
            _ => None,
        };
        match self.outermostlinktype {
            DLT_IEEE802_11
            | DLT_PRISM_HEADER
            | DLT_IEEE802_11_RADIO_AVS
            | DLT_IEEE802_11_RADIO
            | DLT_PPI => {
                let snext = self.ic.blocks[b].stmts;
                s = self.gen_load_802_11_header_len(s, snext);
            }
            DLT_PFLOG => s = self.gen_load_pflog_llprefixlen(),
            _ => {}
        }
        if s.is_none() && self.is_vlan_vloffset {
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
        self.sprepend_to_block(s, b);
        Ok(())
    }

    /// Appends a new statement to the list `s` and gives the statement.
    fn append_stmt(&mut self, s: usize, code: i32, k: u32) -> usize {
        let s2 = self.new_stmt_k(code, k);
        self.sappend(s, s2);
        s2
    }

    /// Loads the length of the pflog header, rounded up to four bytes, into
    /// its register and X. gencode.c, gen_load_pflog_llprefixlen.
    fn gen_load_pflog_llprefixlen(&mut self) -> Option<usize> {
        let reg = self.off_linkpl.reg? as u32;
        let s1 = self.new_stmt_k(op(BPF_LD | BPF_B | BPF_ABS), 0);
        self.append_stmt(s1, op(BPF_ALU | BPF_ADD | BPF_K), 3);
        self.append_stmt(s1, op(BPF_ALU | BPF_AND | BPF_K), 0xffff_fffc);
        self.append_stmt(s1, op(BPF_ST), reg);
        self.append_stmt(s1, op(BPF_MISC | BPF_TAX), 0);
        Some(s1)
    }

    /// Loads the length of the prism header into its register and X. An
    /// AVS header after the prism cookie gives its own length, other
    /// headers are 144 bytes. gencode.c, gen_load_prism_llprefixlen.
    fn gen_load_prism_llprefixlen(&mut self) -> Option<usize> {
        // The branches inside a list of statements are beyond the
        // optimizer, so it stays off even when nothing is loaded.
        self.no_optimize = true;
        let reg = self.off_linkhdr.reg? as u32;
        let s1 = self.new_stmt_k(op(BPF_LD | BPF_W | BPF_ABS), 0);
        self.append_stmt(s1, op(BPF_ALU | BPF_AND | BPF_K), 0xffff_f000);
        let sjeq_avs_cookie = self.append_stmt(s1, jmp(BPF_JEQ), 0x8021_1000);
        let s2 = self.append_stmt(s1, op(BPF_LD | BPF_W | BPF_ABS), 4);
        self.ic.stmts[sjeq_avs_cookie].jt = Some(s2);
        let sjcommon = self.append_stmt(s1, jmp(BPF_JA), 1);
        let s2 = self.append_stmt(s1, op(BPF_LD | BPF_W | BPF_IMM), 144);
        self.ic.stmts[sjeq_avs_cookie].jf = Some(s2);
        let s2 = self.append_stmt(s1, op(BPF_ST), reg);
        self.ic.stmts[sjcommon].jf = Some(s2);
        self.append_stmt(s1, op(BPF_MISC | BPF_TAX), 0);
        Some(s1)
    }

    /// Loads the length of the AVS header into its register and X.
    /// gencode.c, gen_load_avs_llprefixlen.
    fn gen_load_avs_llprefixlen(&mut self) -> Option<usize> {
        let reg = self.off_linkhdr.reg? as u32;
        let s1 = self.new_stmt_k(op(BPF_LD | BPF_W | BPF_ABS), 4);
        self.append_stmt(s1, op(BPF_ST), reg);
        self.append_stmt(s1, op(BPF_MISC | BPF_TAX), 0);
        Some(s1)
    }

    /// Loads the little-endian length of the radiotap or PPI header into
    /// its register and X. gencode.c, gen_load_radiotap_llprefixlen and
    /// gen_load_ppi_llprefixlen, which generate the same code.
    fn gen_load_radiotap_llprefixlen(&mut self) -> Option<usize> {
        let reg = self.off_linkhdr.reg? as u32;
        let s1 = self.new_stmt_k(op(BPF_LD | BPF_B | BPF_ABS), 3);
        self.append_stmt(s1, op(BPF_ALU | BPF_LSH | BPF_K), 8);
        self.append_stmt(s1, op(BPF_MISC | BPF_TAX), 0);
        self.append_stmt(s1, op(BPF_LD | BPF_B | BPF_ABS), 2);
        self.append_stmt(s1, op(BPF_ALU | BPF_OR | BPF_X), 0);
        self.append_stmt(s1, op(BPF_ST), reg);
        self.append_stmt(s1, op(BPF_MISC | BPF_TAX), 0);
        Some(s1)
    }

    /// Adds the length of the 802.11 header to the offset of the radio
    /// header in X, with the QoS field and, for radiotap, the padding of
    /// the data. `snext` is the code after the computation. gencode.c,
    /// gen_load_802_11_header_len.
    fn gen_load_802_11_header_len(
        &mut self,
        s: Option<usize>,
        snext: Option<usize>,
    ) -> Option<usize> {
        let Some(reg) = self.off_linkpl.reg else {
            return s;
        };
        let reg = reg as u32;
        // The branches inside a list of statements are beyond the
        // optimizer.
        self.no_optimize = true;
        // Without a radio header, the 802.11 header starts at a constant
        // offset.
        let s = match s {
            Some(s) => s,
            None => {
                let k = self.off_outermostlinkhdr.constant_part;
                self.new_stmt_k(op(BPF_LDX | BPF_IMM), k)
            }
        };
        self.append_stmt(s, op(BPF_MISC | BPF_TXA), 0);
        self.append_stmt(s, op(BPF_ALU | BPF_ADD | BPF_K), 24);
        self.append_stmt(s, op(BPF_ST), reg);
        self.append_stmt(s, op(BPF_LD | BPF_IND | BPF_B), 0);
        // Only data frames with the QoS bit have the QoS field.
        let sjset_data_frame_1 = self.append_stmt(s, jmp(BPF_JSET), 0x08);
        let sjset_data_frame_2 = self.append_stmt(s, jmp(BPF_JSET), 0x04);
        self.ic.stmts[sjset_data_frame_1].jt = Some(sjset_data_frame_2);
        self.ic.stmts[sjset_data_frame_1].jf = snext;
        self.ic.stmts[sjset_data_frame_2].jt = snext;
        let sjset_qos = self.append_stmt(s, jmp(BPF_JSET), 0x80);
        self.ic.stmts[sjset_data_frame_2].jf = Some(sjset_qos);
        let s2 = self.append_stmt(s, op(BPF_LD | BPF_MEM), reg);
        self.ic.stmts[sjset_qos].jt = Some(s2);
        self.append_stmt(s, op(BPF_ALU | BPF_ADD | BPF_IMM), 2);
        self.append_stmt(s, op(BPF_ST), reg);
        if self.linktype != DLT_IEEE802_11_RADIO {
            self.ic.stmts[sjset_qos].jf = snext;
            return Some(s);
        }
        // With the flags field present and the datapad flag set, the
        // payload starts on a four-byte boundary. The flags field follows
        // the TSFT field when that one is present, and nothing is known
        // with more presence words.
        let s2 = self.append_stmt(s, op(BPF_LD | BPF_ABS | BPF_W), 4);
        self.ic.stmts[sjset_qos].jf = Some(s2);
        // SWAPLONG of the bits, the presence word is little-endian.
        let sjset_flags_present = self.append_stmt(s, jmp(BPF_JSET), 0x0200_0000);
        self.ic.stmts[sjset_flags_present].jf = snext;
        let sjset_ext_present = self.append_stmt(s, jmp(BPF_JSET), 0x0000_0080);
        self.ic.stmts[sjset_flags_present].jt = Some(sjset_ext_present);
        self.ic.stmts[sjset_ext_present].jt = snext;
        let sjset_tsft_present = self.append_stmt(s, jmp(BPF_JSET), 0x0100_0000);
        self.ic.stmts[sjset_ext_present].jf = Some(sjset_tsft_present);
        let s2 = self.append_stmt(s, op(BPF_LD | BPF_ABS | BPF_B), 16);
        self.ic.stmts[sjset_tsft_present].jt = Some(s2);
        let sjset_tsft_datapad = self.append_stmt(s, jmp(BPF_JSET), 0x20);
        let s2 = self.append_stmt(s, op(BPF_LD | BPF_ABS | BPF_B), 8);
        self.ic.stmts[sjset_tsft_present].jf = Some(s2);
        let sjset_notsft_datapad = self.append_stmt(s, jmp(BPF_JSET), 0x20);
        let s_roundup = self.append_stmt(s, op(BPF_LD | BPF_MEM), reg);
        self.append_stmt(s, op(BPF_ALU | BPF_ADD | BPF_IMM), 3);
        self.append_stmt(s, op(BPF_ALU | BPF_AND | BPF_IMM), !3);
        self.append_stmt(s, op(BPF_ST), reg);
        for datapad in [sjset_tsft_datapad, sjset_notsft_datapad] {
            self.ic.stmts[datapad].jt = Some(s_roundup);
            self.ic.stmts[datapad].jf = snext;
        }
        Some(s)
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

    /// gencode.c, gen_proto_abbrev_internal.
    fn gen_proto_abbrev_internal(&mut self, proto: i32) -> R<usize> {
        let Ok(proto) = u8::try_from(proto) else {
            return Err(self.bpf_error(format!(
                "'{}' cannot be used as an abbreviation",
                pqkw_int(proto)
            )));
        };
        // The IS-IS PDU types that each abbreviation stands for, joined by
        // `or` in this order.
        let isis: &[u32] = match proto {
            Q_ISIS_L1 => &[
                ISIS_L1_LAN_IIH,
                ISIS_PTP_IIH,
                ISIS_L1_LSP,
                ISIS_L1_CSNP,
                ISIS_L1_PSNP,
            ],
            Q_ISIS_L2 => &[
                ISIS_L2_LAN_IIH,
                ISIS_PTP_IIH,
                ISIS_L2_LSP,
                ISIS_L2_CSNP,
                ISIS_L2_PSNP,
            ],
            Q_ISIS_IIH => &[ISIS_L1_LAN_IIH, ISIS_L2_LAN_IIH, ISIS_PTP_IIH],
            Q_ISIS_LSP => &[ISIS_L1_LSP, ISIS_L2_LSP],
            Q_ISIS_SNP => &[ISIS_L1_CSNP, ISIS_L2_CSNP, ISIS_L1_PSNP, ISIS_L2_PSNP],
            Q_ISIS_CSNP => &[ISIS_L1_CSNP, ISIS_L2_CSNP],
            Q_ISIS_PSNP => &[ISIS_L1_PSNP, ISIS_L2_PSNP],
            _ => &[],
        };
        if let [first, second, rest @ ..] = isis {
            let b0 = self.gen_proto(*first, Q_ISIS)?;
            let b1 = self.gen_proto(*second, Q_ISIS)?;
            let mut b1 = self.or(b0, b1);
            for pdu in rest {
                let b0 = self.gen_proto(*pdu, Q_ISIS)?;
                b1 = self.or(b0, b1);
            }
            return Ok(b1);
        }
        match proto {
            // Protocols over IPv4 or IPv6.
            Q_SCTP | Q_TCP | Q_UDP | Q_AH | Q_ESP | Q_PIM => {
                let v = self.pq_to_ipproto(proto)?;
                self.gen_proto(v, Q_DEFAULT)
            }
            // Protocols over IPv4 only.
            Q_ICMP | Q_IGMP | Q_IGRP | Q_VRRP | Q_CARP => {
                let v = self.pq_to_ipproto(proto)?;
                self.gen_proto(v, Q_IP)
            }
            // Protocols over IPv6 only.
            Q_ICMPV6 => {
                let v = self.pq_to_ipproto(proto)?;
                self.gen_proto(v, Q_IPV6)
            }
            Q_IP => self.gen_linktype(ETHERTYPE_IP),
            Q_ARP => self.gen_linktype(ETHERTYPE_ARP),
            Q_RARP => self.gen_linktype(ETHERTYPE_REVARP),
            Q_ATALK => self.gen_linktype(ETHERTYPE_ATALK),
            Q_AARP => self.gen_linktype(ETHERTYPE_AARP),
            Q_DECNET => self.gen_linktype(ETHERTYPE_DN),
            Q_SCA => self.gen_linktype(ETHERTYPE_SCA),
            Q_LAT => self.gen_linktype(ETHERTYPE_LAT),
            Q_MOPDL => self.gen_linktype(ETHERTYPE_MOPDL),
            Q_MOPRC => self.gen_linktype(ETHERTYPE_MOPRC),
            Q_IPV6 => self.gen_linktype(ETHERTYPE_IPV6),
            Q_ISO => self.gen_linktype(LLCSAP_ISONS),
            Q_ESIS => self.gen_proto(ISO9542_ESIS, Q_ISO),
            Q_ISIS => self.gen_proto(ISO10589_ISIS, Q_ISO),
            Q_CLNP => self.gen_proto(ISO8473_CLNP, Q_ISO),
            Q_STP => self.gen_linktype(LLCSAP_8021D),
            Q_IPX => self.gen_linktype(LLCSAP_IPX),
            Q_NETBEUI => self.gen_linktype(LLCSAP_NETBEUI),
            _ => Err(self.bpf_error(format!(
                "'{}' cannot be used as an abbreviation",
                pqkw(proto)
            ))),
        }
    }

    /// Matches IPv4 packets that are not later fragments. gencode.c,
    /// gen_ipfrag.
    fn gen_ipfrag(&mut self) -> R<usize> {
        let s = self.gen_load_a(OffRel::LinkPl, 6, BPF_H)?;
        let b = self.new_block(jmp(BPF_JSET));
        self.ic.blocks[b].k = 0x1fff;
        self.ic.blocks[b].stmts = Some(s);
        self.not(b);
        Ok(b)
    }

    /// gencode.c, gen_proto.
    fn gen_proto(&mut self, v: u32, proto: u8) -> R<usize> {
        match proto {
            Q_DEFAULT => {
                let b0 = self.gen_proto(v, Q_IP)?;
                let b1 = self.gen_proto(v, Q_IPV6)?;
                Ok(self.or(b0, b1))
            }
            Q_LINK => self.gen_linktype(v),
            Q_IP => {
                self.assert_maxval("protocol number", v, 255)?;
                // Always the ethertype. IEEE 802 networks and ATM send IP
                // in SNAP, RFC 1042, RFC 1188 and RFC 1483.
                let b0 = self.gen_linktype(ETHERTYPE_IP)?;
                let b1 = self.gen_cmp(OffRel::LinkPl, 9, BPF_B, v)?;
                Ok(self.and(b0, b1))
            }
            Q_IPV6 => {
                self.assert_maxval("protocol number", v, 255)?;
                // The next header of the IPv6 header, or of a fragment
                // header right after it.
                let b0 = self.gen_linktype(ETHERTYPE_IPV6)?;
                let b2 = self.gen_cmp(OffRel::LinkPl, 6, BPF_B, IPPROTO_FRAGMENT)?;
                let b1 = self.gen_cmp(OffRel::LinkPl, 40, BPF_B, v)?;
                let b1 = self.and(b2, b1);
                let b2 = self.gen_cmp(OffRel::LinkPl, 6, BPF_B, v)?;
                let b1 = self.or(b2, b1);
                Ok(self.and(b0, b1))
            }
            Q_ISO => {
                self.assert_maxval("ISO protocol", v, 255)?;
                match self.linktype {
                    // The NLPID after a frame control of UI, with a
                    // two-byte Frame Relay header. gencode.c,
                    // gen_frelay_nlpid.
                    DLT_FRELAY => self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, (0x03 << 8) | v),
                    // Cisco HDLC uses 0xfefe as the ethertype of OSI.
                    DLT_C_HDLC | DLT_HDLC => {
                        let b0 = self.gen_linktype(LLCSAP_ISONS << 8 | LLCSAP_ISONS)?;
                        let b1 = self.gen_cmp(OffRel::LinkPlNoSnap, 1, BPF_B, v)?;
                        Ok(self.and(b0, b1))
                    }
                    _ => {
                        let b0 = self.gen_linktype(LLCSAP_ISONS)?;
                        let b1 = self.gen_cmp(OffRel::LinkPlNoSnap, 0, BPF_B, v)?;
                        Ok(self.and(b0, b1))
                    }
                }
            }
            Q_ISIS => {
                self.assert_maxval("IS-IS PDU type", v, ISIS_PDU_TYPE_MAX)?;
                let b0 = self.gen_proto(ISO10589_ISIS, Q_ISO)?;
                // The PDU type, four bytes into the IS-IS header. Cisco
                // HDLC has one more byte before the header.
                let offset = match self.linktype {
                    DLT_C_HDLC | DLT_HDLC => 5,
                    _ => 4,
                };
                let b1 =
                    self.gen_mcmp(OffRel::LinkPlNoSnap, offset, BPF_B, v, ISIS_PDU_TYPE_MAX)?;
                Ok(self.and(b0, b1))
            }
            _ => self.invalid_qual(&pqkw(proto), "proto"),
        }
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
        let b = match self.arths[inst].b {
            Some(old) => self.and(old, b),
            None => b,
        };
        self.arths[inst].b = Some(b);
    }

    /// The index register is freed only after the load uses it, so the
    /// variable part of an offset cannot take that register.
    fn gen_load_internal(&mut self, proto: i32, inst: usize, size: u32) -> R<usize> {
        let size = match size {
            1 => BPF_B,
            2 => BPF_H,
            4 => BPF_W,
            _ => return Err(self.bpf_error("data size must be 1, 2, or 4")),
        };
        let load = op(BPF_LD | BPF_IND | size);
        let inst_s = self.arths[inst].s;
        let Ok(proto) = u8::try_from(proto) else {
            let message = format!("'{}' does not support the index operation", pqkw_int(proto));
            return Err(self.bpf_error(message));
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
                // An IPv4 packet with the protocol, the first or only
                // fragment. The abbreviation of the protocol would also
                // match IPv6.
                let b = self.gen_proto_abbrev_internal(i32::from(Q_IP))?;
                let ipproto = self.pq_to_ipproto(proto)?;
                let b1 = self.gen_cmp(OffRel::LinkPl, 9, BPF_B, ipproto)?;
                let b = self.and(b, b1);
                let b1 = self.gen_ipfrag()?;
                let b = self.and(b, b1);
                self.arth_and(inst, b);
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
            _ => {
                let message = format!("'{}' does not support the index operation", pqkw(proto));
                return Err(self.bpf_error(message));
            }
        }
        self.free_reg(self.arths[inst].regno);
        let regno = self.alloc_reg()?;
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

    /// Compares A with X in one jump, `jeq x` included.
    fn gen_relation_internal(&mut self, code: i32, a0: usize, a1: usize, reversed: bool) -> usize {
        let s0 = self.xfer_to_x(a1);
        let s1 = self.xfer_to_a(a0);
        let (arth0, arth1) = (self.arths[a0], self.arths[a1]);
        self.sappend(s0, s1);
        self.sappend(arth1.s, s0);
        self.sappend(arth0.s, arth1.s);
        let mut b = self.new_block(op(BPF_JMP | BPF_X) | code);
        self.ic.blocks[b].stmts = Some(arth0.s);
        if reversed {
            self.not(b);
        }
        self.free_reg(arth0.regno);
        self.free_reg(arth1.regno);
        // The protocol checks of the second value come first, then those of
        // the first value.
        if let Some(b0) = arth0.b {
            b = self.and(b0, b);
        }
        if let Some(b1) = arth1.b {
            b = self.and(b1, b);
        }
        b
    }

    /// Whether the value is a constant from gen_loadi, that is `ld #k` and
    /// `st M[r]` and nothing else. gencode.c, is_loadi.
    fn is_loadi(&self, a: usize) -> bool {
        let first = self.ic.stmts[self.arths[a].s];
        first.code == op(BPF_LD | BPF_IMM)
            && first.next.is_some_and(|n| {
                self.ic.stmts[n].code == op(BPF_ST) && self.ic.stmts[n].next.is_none()
            })
    }

    /// A divisor or a shift is checked only when it is a plain constant, so
    /// `len / (0 + 1)` compiles.
    fn gen_arth_internal(&mut self, code: i32, a0: usize, a1: usize) -> R<usize> {
        let first = self.ic.stmts[self.arths[a1].s];
        let imm = self.is_loadi(a1);
        if code == op(BPF_DIV) && imm && first.k == 0 {
            return Err(self.bpf_error("division by zero"));
        } else if code == op(BPF_MOD) && imm && first.k == 0 {
            return Err(self.bpf_error("modulo by zero"));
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
        self.assert_maxval("byte argument", val, 255)?;
        let idx = idx as u32;
        let code = match u8::try_from(op_char) {
            Ok(b'=') => return self.gen_cmp(OffRel::LinkHdr, idx, BPF_B, val),
            Ok(b'<') => return self.gen_cmp_lt(OffRel::LinkHdr, idx, BPF_B, val),
            Ok(b'>') => return self.gen_cmp_gt(OffRel::LinkHdr, idx, BPF_B, val),
            Ok(b'|') => BPF_ALU | BPF_OR | BPF_K,
            Ok(b'&') => BPF_ALU | BPF_AND | BPF_K,
            // The parser gives no other operator.
            _ => return self.func_var_int("gen_byteop", "op", op_char),
        };
        // Load the byte first, so the operation works on it.
        let s = self.new_stmt_k(op(code), val);
        let s0 = self.gen_load_a(OffRel::LinkHdr, idx, BPF_B)?;
        self.sappend(s0, s);
        let b = self.new_block(jmp(BPF_JEQ));
        self.ic.blocks[b].stmts = Some(s0);
        self.not(b);
        Ok(b)
    }

    /// A block that always or never matches. gencode.c, gen_uncond.
    fn gen_uncond(&mut self, rsense: bool) -> usize {
        let s = self.new_stmt_k(op(BPF_LD | BPF_IMM), u32::from(!rsense));
        let b = self.new_block(jmp(BPF_JEQ));
        self.ic.blocks[b].stmts = Some(s);
        self.ic.blocks[b].meaning = if rsense {
            Meaning::True
        } else {
            Meaning::False
        };
        b
    }

    fn gen_true(&mut self) -> usize {
        self.gen_uncond(true)
    }

    fn gen_false(&mut self) -> usize {
        self.gen_uncond(false)
    }

    /// Compares bytes with a string, four, then two, then one at a time
    /// from the end. gencode.c, gen_bcmp.
    fn gen_bcmp(&mut self, offrel: OffRel, offset: u32, v: &[u8]) -> R<usize> {
        let mut b: Option<usize> = None;
        let mut size = v.len();
        while size >= 4 {
            let word = v.get(size - 4..size).unwrap_or_default();
            let value = word.iter().fold(0u32, |acc, &x| acc << 8 | u32::from(x));
            let tmp = self.gen_cmp(offrel, offset + size as u32 - 4, BPF_W, value)?;
            let tmp = match b {
                Some(b) => self.and(b, tmp),
                None => tmp,
            };
            b = Some(tmp);
            size -= 4;
        }
        while size >= 2 {
            let half = v.get(size - 2..size).unwrap_or_default();
            let value = half.iter().fold(0u32, |acc, &x| acc << 8 | u32::from(x));
            let tmp = self.gen_cmp(offrel, offset + size as u32 - 2, BPF_H, value)?;
            let tmp = match b {
                Some(b) => self.and(b, tmp),
                None => tmp,
            };
            b = Some(tmp);
            size -= 2;
        }
        if size > 0 {
            let first = v.first().copied().unwrap_or_default();
            let tmp = self.gen_cmp(offrel, offset, BPF_B, u32::from(first))?;
            let tmp = match b {
                Some(b) => self.and(b, tmp),
                None => tmp,
            };
            b = Some(tmp);
        }
        match b {
            Some(b) => Ok(b),
            None => self.func_var_int("gen_bcmp", "size", 0),
        }
    }

    /// Checks an 802.2 SNAP header. gencode.c, gen_snap.
    fn gen_snap(&mut self, orgcode: u32, ptype: u32) -> R<usize> {
        let [_, o1, o2, o3] = orgcode.to_be_bytes();
        let [.., p1, p2] = ptype.to_be_bytes();
        let snapblock = [
            LLCSAP_SNAP as u8,
            LLCSAP_SNAP as u8,
            0x03,
            o1,
            o2,
            o3,
            p1,
            p2,
        ];
        self.gen_bcmp(OffRel::Llc, 0, &snapblock)
    }

    /// gencode.c, gen_ether_linktype.
    fn gen_ether_linktype(&mut self, ll_proto: u32) -> R<usize> {
        match ll_proto {
            LLCSAP_ISONS | LLCSAP_IP | LLCSAP_NETBEUI => {
                // An 802.3 frame with the same SAP twice.
                let b0 = self.gen_cmp_gt(OffRel::LinkType, 0, BPF_H, ETHERMTU)?;
                self.not(b0);
                let b1 = self.gen_cmp(OffRel::Llc, 0, BPF_H, ll_proto << 8 | ll_proto)?;
                Ok(self.and(b0, b1))
            }
            LLCSAP_IPX => {
                // IPX in 802.2, in raw 802.3 or in SNAP, or as an Ethernet
                // type.
                let b0 = self.gen_cmp(OffRel::Llc, 0, BPF_B, LLCSAP_IPX)?;
                let b1 = self.gen_cmp(OffRel::Llc, 0, BPF_H, 0xffff)?;
                let b1 = self.or(b0, b1);
                let b0 = self.gen_snap(0x000000, ETHERTYPE_IPX)?;
                let b1 = self.or(b0, b1);
                let b0 = self.gen_cmp_gt(OffRel::LinkType, 0, BPF_H, ETHERMTU)?;
                self.not(b0);
                let b1 = self.and(b0, b1);
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, ETHERTYPE_IPX)?;
                Ok(self.or(b0, b1))
            }
            ETHERTYPE_ATALK | ETHERTYPE_AARP => {
                let b0 = self.gen_cmp_gt(OffRel::LinkType, 0, BPF_H, ETHERMTU)?;
                self.not(b0);
                let b1 = if ll_proto == ETHERTYPE_ATALK {
                    self.gen_snap(0x080007, ETHERTYPE_ATALK)?
                } else {
                    self.gen_snap(0x000000, ETHERTYPE_AARP)?
                };
                let b1 = self.and(b0, b1);
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, ll_proto)?;
                Ok(self.or(b0, b1))
            }
            _ if ll_proto <= ETHERMTU => {
                self.assert_maxval("LLC DSAP", ll_proto, 255)?;
                // An LLC SAP value in an 802.3 frame.
                let b0 = self.gen_cmp_gt(OffRel::LinkType, 0, BPF_H, ETHERMTU)?;
                self.not(b0);
                let b1 = self.gen_cmp(OffRel::LinkType, 2, BPF_B, ll_proto)?;
                Ok(self.and(b0, b1))
            }
            _ => {
                self.assert_maxval("EtherType", ll_proto, 65535)?;
                self.gen_cmp(OffRel::LinkType, 0, BPF_H, ll_proto)
            }
        }
    }

    /// gencode.c, gen_endian_linktype.
    fn gen_endian_linktype(
        &mut self,
        offset: u32,
        size: u16,
        ll_proto: u32,
        swapped: bool,
    ) -> R<usize> {
        let v = if swapped {
            ll_proto.swap_bytes()
        } else {
            ll_proto
        };
        self.gen_cmp(OffRel::LinkHdr, offset, size, v)
    }

    /// The address family of a live capture. gencode.c,
    /// gen_bsd_af_linktype_live.
    fn gen_bsd_af_linktype_live(
        &mut self,
        offset: u32,
        size: u16,
        ll_proto: u32,
        af_inet6: Option<u32>,
    ) -> R<usize> {
        match (ll_proto, af_inet6) {
            (ETHERTYPE_IP, _) => self.gen_endian_linktype(offset, size, AF_INET, false),
            (ETHERTYPE_IPV6, Some(af)) => self.gen_endian_linktype(offset, size, af, false),
            _ => Ok(self.gen_false()),
        }
    }

    /// The address family of a savefile, which may come from any system,
    /// so IPv6 checks every value of AF_INET6. gencode.c,
    /// gen_bsd_af_linktype_offline.
    fn gen_bsd_af_linktype_offline(
        &mut self,
        offset: u32,
        size: u16,
        ll_proto: u32,
        swapped: bool,
    ) -> R<usize> {
        match ll_proto {
            ETHERTYPE_IP => self.gen_endian_linktype(offset, size, BSD_AFNUM_INET, swapped),
            ETHERTYPE_IPV6 => {
                let b0 = self.gen_endian_linktype(offset, size, BSD_AFNUM_INET6_BSD, swapped)?;
                let b1 =
                    self.gen_endian_linktype(offset, size, BSD_AFNUM_INET6_FREEBSD, swapped)?;
                let b1 = self.or(b0, b1);
                let b0 = self.gen_endian_linktype(offset, size, BSD_AFNUM_INET6_DARWIN, swapped)?;
                Ok(self.or(b0, b1))
            }
            _ => Ok(self.gen_false()),
        }
    }

    /// gencode.c, gen_pflog_linktype.
    fn gen_pflog_linktype(&mut self, ll_proto: u32) -> R<usize> {
        if self.handle.savefile {
            self.gen_bsd_af_linktype_offline(PFLOGHDR_AF, BPF_B, ll_proto, false)
        } else {
            let af = self.handle.af_inet6;
            self.gen_bsd_af_linktype_live(PFLOGHDR_AF, BPF_B, ll_proto, af)
        }
    }

    /// The address family in the header of DLT_NULL, DLT_ENC and DLT_LOOP.
    /// gencode.c, gen_loopback_linktype and gen_loopback_linktype_live.
    fn gen_loopback_linktype(&mut self, ll_proto: u32) -> R<usize> {
        if !self.handle.savefile {
            let af = match ll_proto {
                ETHERTYPE_IP => AF_INET,
                ETHERTYPE_IPV6 => match self.handle.loopback_af_inet6 {
                    Some(af) => af,
                    None => return Ok(self.gen_false()),
                },
                _ => return Ok(self.gen_false()),
            };
            // DLT_NULL and DLT_ENC have the value in the byte order of the
            // host, and the BPF machine loads words in network order.
            let v = match self.linktype {
                DLT_NULL | DLT_ENC => af.to_be(),
                _ => af,
            };
            return self.gen_cmp(OffRel::LinkHdr, 0, BPF_W, v);
        }
        // DLT_NULL and DLT_ENC have the value in the byte order of the host
        // that captured, which may differ from the order of the file, so
        // both orders are checked, the order of the file first.
        match self.linktype {
            DLT_NULL | DLT_ENC => {
                let swapped = self.handle.swapped;
                let b0 = self.gen_bsd_af_linktype_offline(0, BPF_W, ll_proto, swapped)?;
                let b1 = self.gen_bsd_af_linktype_offline(0, BPF_W, ll_proto, !swapped)?;
                Ok(self.or(b0, b1))
            }
            _ => self.gen_bsd_af_linktype_offline(0, BPF_W, ll_proto, false),
        }
    }

    /// gencode.c, gen_ipnet_linktype.
    fn gen_ipnet_linktype(&mut self, ll_proto: u32) -> R<usize> {
        match ll_proto {
            ETHERTYPE_IP => self.gen_cmp(OffRel::LinkType, 0, BPF_B, IPH_AF_INET),
            ETHERTYPE_IPV6 => self.gen_cmp(OffRel::LinkType, 0, BPF_B, IPH_AF_INET6),
            _ => Ok(self.gen_false()),
        }
    }

    /// gencode.c, gen_linux_sll_linktype.
    fn gen_linux_sll_linktype(&mut self, ll_proto: u32) -> R<usize> {
        match ll_proto {
            LLCSAP_ISONS | LLCSAP_IP | LLCSAP_NETBEUI => {
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, LINUX_SLL_P_802_2)?;
                let b1 = self.gen_cmp(OffRel::Llc, 0, BPF_H, ll_proto << 8 | ll_proto)?;
                Ok(self.and(b0, b1))
            }
            LLCSAP_IPX => {
                let b0 = self.gen_cmp(OffRel::Llc, 0, BPF_B, LLCSAP_IPX)?;
                let b1 = self.gen_snap(0x000000, ETHERTYPE_IPX)?;
                let b1 = self.or(b0, b1);
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, LINUX_SLL_P_802_2)?;
                let b1 = self.and(b0, b1);
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, LINUX_SLL_P_802_3)?;
                let b1 = self.or(b0, b1);
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, ETHERTYPE_IPX)?;
                Ok(self.or(b0, b1))
            }
            ETHERTYPE_ATALK | ETHERTYPE_AARP => {
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, LINUX_SLL_P_802_2)?;
                let b1 = if ll_proto == ETHERTYPE_ATALK {
                    self.gen_snap(0x080007, ETHERTYPE_ATALK)?
                } else {
                    self.gen_snap(0x000000, ETHERTYPE_AARP)?
                };
                let b1 = self.and(b0, b1);
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, ll_proto)?;
                Ok(self.or(b0, b1))
            }
            _ if ll_proto <= ETHERMTU => {
                self.assert_maxval("LLC DSAP", ll_proto, 255)?;
                let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, LINUX_SLL_P_802_2)?;
                let offset = self.off_linkpl.constant_part;
                let b1 = self.gen_cmp(OffRel::LinkHdr, offset, BPF_B, ll_proto)?;
                Ok(self.and(b0, b1))
            }
            _ => {
                self.assert_maxval("EtherType", ll_proto, 65535)?;
                self.gen_cmp(OffRel::LinkType, 0, BPF_H, ll_proto)
            }
        }
    }

    /// Rejects the frames that the outer link layer marks as having no
    /// inner one. gencode.c, gen_prevlinkhdr_check.
    fn gen_prevlinkhdr_check(&mut self) -> R<Option<usize>> {
        if self.is_encap {
            return self.gen_encap_ll_check().map(Some);
        }
        if self.prevlinktype == DLT_SUNATM {
            // LANE frames start with 0xff00.
            let b0 = self.gen_cmp(OffRel::PrevLinkHdr, SUNATM_PKT_BEGIN_POS, BPF_H, 0xff00)?;
            self.not(b0);
            return Ok(Some(b0));
        }
        Ok(None)
    }

    /// Matches when a Geneve or VXLAN packet has an Ethernet frame inside,
    /// that is when the link-layer header and its payload start apart.
    /// gencode.c, gen_encap_ll_check.
    fn gen_encap_ll_check(&mut self) -> R<usize> {
        let linkhdr = self.off_linkhdr.reg.map_or(u32::MAX, |r| r as u32);
        let linkpl = self.off_linkpl.reg.map_or(u32::MAX, |r| r as u32);
        let s = self.new_stmt_k(op(BPF_LD | BPF_MEM), linkhdr);
        let s1 = self.new_stmt_k(op(BPF_LDX | BPF_MEM), linkpl);
        self.sappend(s, s1);
        let b0 = self.new_block(jmp(BPF_JEQ | BPF_X));
        self.ic.blocks[b0].stmts = Some(s);
        self.ic.blocks[b0].k = 0;
        self.not(b0);
        Ok(b0)
    }

    /// A field of the MTP3 header of SS7. gencode.c,
    /// gen_mtp3field_code_internal.
    fn gen_mtp3field_code_internal(
        &mut self,
        mtp3field: i32,
        jvalue: u32,
        jtype: u16,
        reverse: bool,
    ) -> R<usize> {
        const MTP2_SIO_MAXVAL: u32 = 0xff;
        const MTP3_PC_MAXVAL: u32 = 0x3fff;
        const MTP3_SLS_MAXVAL: u32 = 0xf;
        let kw = ss7kw(mtp3field);
        self.assert_ss7(&kw)?;
        let (off, max) = match mtp3field {
            M_SIO | MH_SIO => (self.off_sio, MTP2_SIO_MAXVAL),
            M_OPC | MH_OPC => (self.off_opc, MTP3_PC_MAXVAL),
            M_DPC | MH_DPC => (self.off_dpc, MTP3_PC_MAXVAL),
            M_SLS | MH_SLS => (self.off_sls, MTP3_SLS_MAXVAL),
            _ => {
                return self.func_var_int("gen_mtp3field_code_internal", "mtp3field", mtp3field);
            }
        };
        // The fields of MTP2_HSL are 3 bytes further.
        let off = if matches!(mtp3field, MH_SIO | MH_OPC | MH_DPC | MH_SLS) {
            off.wrapping_add(3)
        } else {
            off
        };
        self.assert_maxval(&kw, jvalue, max)?;
        // The point codes lie in the header in little-endian bit fields.
        let (size, mask, jvalue) = match mtp3field {
            M_SIO | MH_SIO => (BPF_B, u32::MAX, jvalue),
            M_OPC | MH_OPC => (BPF_W, (max << 14).swap_bytes(), (jvalue << 14).swap_bytes()),
            M_DPC | MH_DPC => (
                BPF_H,
                u32::from((max as u16).swap_bytes()),
                u32::from((jvalue as u16).swap_bytes()),
            ),
            _ => (BPF_B, max << 4, jvalue << 4),
        };
        self.gen_ncmp(OffRel::Packet, off, size, mask, jtype, reverse, jvalue)
    }

    /// gencode.c, gen_atmfield_code_internal.
    fn gen_atmfield_code_internal(
        &mut self,
        atmfield: i32,
        jvalue: u32,
        jtype: u16,
        reverse: bool,
    ) -> R<usize> {
        self.assert_atm(&atmkw(atmfield))?;
        let (name, offset, size, max) = match atmfield {
            A_VPI => ("VPI", self.off_vpi, BPF_B, u32::from(u8::MAX)),
            A_VCI => ("VCI", self.off_vci, BPF_H, u32::from(u16::MAX)),
            _ => return self.func_var_int("gen_atmfield_code_internal", "atmfield", atmfield),
        };
        self.assert_maxval(name, jvalue, max)?;
        self.gen_ncmp(
            OffRel::LinkHdr,
            offset,
            size,
            0xffff_ffff,
            jtype,
            reverse,
            jvalue,
        )
    }

    /// The protocol type of a SunATM header. gencode.c, gen_atm_prototype.
    fn gen_atm_prototype(&mut self, v: u32) -> R<usize> {
        self.gen_mcmp(OffRel::LinkHdr, self.off_proto, BPF_B, v, 0x0f)
    }

    /// The type of a Q.2931 message. gencode.c, gen_msg_abbrev.
    fn gen_msg_abbrev(&mut self, ty: u32) -> R<usize> {
        let offset = self.off_payload.wrapping_add(MSG_TYPE_POS);
        self.gen_cmp(OffRel::LinkHdr, offset, BPF_B, ty)
    }

    /// Matches 802.11 data frames with one comparison of the type under its
    /// mask. gencode.c, gen_linktype and gen_llc.
    fn gen_check_802_11_data_frame(&mut self) -> R<usize> {
        self.gen_mcmp(
            OffRel::LinkHdr,
            0,
            BPF_B,
            IEEE80211_FC0_TYPE_DATA,
            IEEE80211_FC0_TYPE_MASK,
        )
    }

    /// gencode.c, gen_llc_linktype.
    fn gen_llc_linktype(&mut self, ll_proto: u32) -> R<usize> {
        match ll_proto {
            LLCSAP_IP | LLCSAP_ISONS | LLCSAP_NETBEUI => {
                self.gen_cmp(OffRel::Llc, 0, BPF_H, ll_proto << 8 | ll_proto)
            }
            LLCSAP_IPX => self.gen_cmp(OffRel::Llc, 0, BPF_B, LLCSAP_IPX),
            ETHERTYPE_ATALK => self.gen_snap(0x080007, ETHERTYPE_ATALK),
            _ if ll_proto <= ETHERMTU => {
                self.assert_maxval("LLC DSAP", ll_proto, 255)?;
                self.gen_cmp(OffRel::Llc, 0, BPF_B, ll_proto)
            }
            // The type field of a SNAP header with any organization code.
            _ => {
                self.assert_maxval("EtherType", ll_proto, 65535)?;
                self.gen_cmp(OffRel::Llc, 6, BPF_H, ll_proto)
            }
        }
    }

    /// gencode.c, ethertype_to_ppptype.
    fn ethertype_to_ppptype(&mut self, ll_proto: u32) -> R<u32> {
        Ok(match ll_proto {
            ETHERTYPE_IP => PPP_IP,
            ETHERTYPE_IPV6 => PPP_IPV6,
            ETHERTYPE_DN => PPP_DECNET,
            ETHERTYPE_ATALK => PPP_APPLE,
            ETHERTYPE_NS => PPP_NS,
            LLCSAP_ISONS => PPP_OSI,
            // The bridge protocol data units of Spanning Tree.
            LLCSAP_8021D => PPP_BRPDU,
            LLCSAP_IPX => PPP_IPX,
            _ => {
                self.assert_maxval("PPP protocol", ll_proto, 65535)?;
                ll_proto
            }
        })
    }

    /// gencode.c, gen_mpls_linktype.
    fn gen_mpls_linktype(&mut self, ll_proto: u32) -> R<usize> {
        let version = match ll_proto {
            ETHERTYPE_IP => 0x40,
            ETHERTYPE_IPV6 => 0x60,
            _ => return Err(self.bpf_error("unsupported protocol over mpls")),
        };
        // The bottom-of-stack bit of the last label, then the IP version.
        let b0 = self.gen_just_after_mpls_stack()?;
        let b1 = self.gen_mcmp(OffRel::LinkPl, 0, BPF_B, version, 0xf0)?;
        Ok(self.and(b0, b1))
    }

    /// The bottom-of-stack bit of the last MPLS label is set.
    /// gencode.c, gen_just_after_mpls_stack.
    fn gen_just_after_mpls_stack(&mut self) -> R<usize> {
        self.gen_byte_jset(OffRel::PrevMplsHdr, 2, 0x01)
    }

    /// Matches a protocol of the network layer, named by an Ethernet type
    /// or an LLC SAP value. gencode.c, gen_linktype.
    fn gen_linktype(&mut self, ll_proto: u32) -> R<usize> {
        if self.label_stack_depth > 0 {
            return self.gen_mpls_linktype(ll_proto);
        }
        match self.linktype {
            DLT_EN10MB
            | DLT_NETANALYZER
            | DLT_NETANALYZER_TRANSPARENT
            | DLT_DSA_TAG_BRCM
            | DLT_DSA_TAG_DSA => {
                let b0 = if self.is_encap {
                    None
                } else {
                    self.gen_prevlinkhdr_check()?
                };
                let b1 = self.gen_ether_linktype(ll_proto)?;
                let b1 = match b0 {
                    Some(b0) => self.and(b0, b1),
                    None => b1,
                };
                Ok(b1)
            }
            DLT_C_HDLC | DLT_HDLC => {
                self.assert_maxval("HDLC protocol", ll_proto, 65535)?;
                let ll_proto = if ll_proto == LLCSAP_ISONS {
                    ll_proto << 8 | LLCSAP_ISONS
                } else {
                    ll_proto
                };
                self.gen_cmp(OffRel::LinkType, 0, BPF_H, ll_proto)
            }
            DLT_IEEE802_11
            | DLT_PRISM_HEADER
            | DLT_IEEE802_11_RADIO_AVS
            | DLT_IEEE802_11_RADIO
            | DLT_PPI => {
                let b0 = self.gen_check_802_11_data_frame()?;
                let b1 = self.gen_llc_linktype(ll_proto)?;
                Ok(self.and(b0, b1))
            }
            DLT_FDDI | DLT_IEEE802 | DLT_ATM_RFC1483 | DLT_ATM_CLIP | DLT_IP_OVER_FC => {
                self.gen_llc_linktype(ll_proto)
            }
            DLT_SUNATM => {
                let b0 = self.gen_atm_prototype(PT_LLC)?;
                let b1 = self.gen_llc_linktype(ll_proto)?;
                Ok(self.and(b0, b1))
            }
            DLT_LINUX_SLL => self.gen_linux_sll_linktype(ll_proto),
            DLT_SLIP | DLT_SLIP_BSDOS | DLT_RAW => match ll_proto {
                // The version field of the IP header.
                ETHERTYPE_IP => self.gen_mcmp(OffRel::LinkHdr, 0, BPF_B, 0x40, 0xf0),
                ETHERTYPE_IPV6 => self.gen_mcmp(OffRel::LinkHdr, 0, BPF_B, 0x60, 0xf0),
                _ => Ok(self.gen_false()),
            },
            DLT_IPV4 => Ok(self.gen_uncond(ll_proto == ETHERTYPE_IP)),
            DLT_IPV6 => Ok(self.gen_uncond(ll_proto == ETHERTYPE_IPV6)),
            DLT_PPP | DLT_PPP_PPPD | DLT_PPP_SERIAL | DLT_PPP_ETHER => {
                let ppptype = self.ethertype_to_ppptype(ll_proto)?;
                self.gen_cmp(OffRel::LinkType, 0, BPF_H, ppptype)
            }
            DLT_PPP_BSDOS => {
                if ll_proto == ETHERTYPE_IP {
                    // IP, also with compressed TCP headers.
                    let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, PPP_IP)?;
                    let b1 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, PPP_VJC)?;
                    let b1 = self.or(b0, b1);
                    let b0 = self.gen_cmp(OffRel::LinkType, 0, BPF_H, PPP_VJNC)?;
                    Ok(self.or(b1, b0))
                } else {
                    let ppptype = self.ethertype_to_ppptype(ll_proto)?;
                    self.gen_cmp(OffRel::LinkType, 0, BPF_H, ppptype)
                }
            }
            DLT_NULL | DLT_LOOP | DLT_ENC => self.gen_loopback_linktype(ll_proto),
            DLT_PFLOG => self.gen_pflog_linktype(ll_proto),
            DLT_ARCNET | DLT_ARCNET_LINUX => match ll_proto {
                ETHERTYPE_IPV6 => self.gen_cmp(OffRel::LinkType, 0, BPF_B, ARCTYPE_INET6),
                // Only the system codes of RFC 1201, whose header the
                // offsets of the payload follow.
                ETHERTYPE_IP => self.gen_cmp(OffRel::LinkType, 0, BPF_B, ARCTYPE_IP),
                ETHERTYPE_ARP => self.gen_cmp(OffRel::LinkType, 0, BPF_B, ARCTYPE_ARP),
                ETHERTYPE_REVARP => self.gen_cmp(OffRel::LinkType, 0, BPF_B, ARCTYPE_REVARP),
                ETHERTYPE_ATALK => self.gen_cmp(OffRel::LinkType, 0, BPF_B, ARCTYPE_ATALK),
                _ => Ok(self.gen_false()),
            },
            DLT_LTALK => Ok(self.gen_uncond(ll_proto == ETHERTYPE_ATALK)),
            DLT_FRELAY => match ll_proto {
                // The control field and the NLPID after the Q.922 address.
                ETHERTYPE_IP => self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, 0x03 << 8 | 0xcc),
                ETHERTYPE_IPV6 => self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, 0x03 << 8 | 0x8e),
                LLCSAP_ISONS => {
                    let b0 = self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, 0x03 << 8 | ISO8473_CLNP)?;
                    let b1 = self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, 0x03 << 8 | ISO9542_ESIS)?;
                    let b2 = self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, 0x03 << 8 | ISO10589_ISIS)?;
                    let b2 = self.or(b1, b2);
                    Ok(self.or(b0, b2))
                }
                _ => Ok(self.gen_false()),
            },
            // Not implemented in gencode.c either.
            DLT_MFR => self.linktype_not_implemented(),
            DLT_JUNIPER_MFR
            | DLT_JUNIPER_MLFR
            | DLT_JUNIPER_MLPPP
            | DLT_JUNIPER_ATM1
            | DLT_JUNIPER_ATM2
            | DLT_JUNIPER_PPPOE
            | DLT_JUNIPER_PPPOE_ATM
            | DLT_JUNIPER_GGSN
            | DLT_JUNIPER_ES
            | DLT_JUNIPER_MONITOR
            | DLT_JUNIPER_SERVICES
            | DLT_JUNIPER_ETHER
            | DLT_JUNIPER_PPP
            | DLT_JUNIPER_FRELAY
            | DLT_JUNIPER_CHDLC
            | DLT_JUNIPER_VP
            | DLT_JUNIPER_ST
            | DLT_JUNIPER_ISM
            | DLT_JUNIPER_VS
            | DLT_JUNIPER_SRX_E2E
            | DLT_JUNIPER_FIBRECHANNEL
            | DLT_JUNIPER_ATM_CEMIC => {
                // Only the magic number "MGC" of the Juniper header.
                self.gen_mcmp(OffRel::LinkHdr, 0, BPF_W, 0x4d47_4300, 0xffff_ff00)
            }
            DLT_IPNET => self.gen_ipnet_linktype(ll_proto),
            _ => {
                if self.off_linktype.constant_part != OFFSET_NOT_SET {
                    self.assert_maxval("EtherType", ll_proto, 65535)?;
                    return self.gen_cmp(OffRel::LinkType, 0, BPF_H, ll_proto);
                }
                self.linktype_not_implemented()
            }
        }
    }

    /// The end of gen_linktype in gencode.c for link-layer types without a
    /// protocol field.
    fn linktype_not_implemented(&mut self) -> R<usize> {
        let dlt = pcapint_datalink_val_to_string(self.linktype);
        let message = format!("link-layer protocol filtering not implemented for {dlt}");
        Err(self.bpf_error(message))
    }

    /// An IPv4 host or network at the offsets of the network header.
    /// gencode.c, gen_hostop.
    fn gen_hostop(
        &mut self,
        addr: u32,
        mask: u32,
        dir: u8,
        src_off: u32,
        dst_off: u32,
    ) -> R<usize> {
        let offset = match dir {
            Q_SRC => src_off,
            Q_DST => dst_off,
            Q_AND | Q_DEFAULT | Q_OR => {
                let b0 = self.gen_hostop(addr, mask, Q_SRC, src_off, dst_off)?;
                let b1 = self.gen_hostop(addr, mask, Q_DST, src_off, dst_off)?;
                return Ok(if dir == Q_AND {
                    self.and(b0, b1)
                } else {
                    self.or(b0, b1)
                });
            }
            _ => return self.func_var_str("gen_hostop", "dir", &dqkw(dir)),
        };
        self.gen_mcmp(OffRel::LinkPl, offset, BPF_W, addr, mask)
    }

    /// An IPv6 host or network in the IPv6 header. gencode.c, gen_hostop6.
    fn gen_hostop6(&mut self, addr: [u32; 4], mask: [u32; 4], dir: u8) -> R<usize> {
        let offset = match dir {
            Q_SRC => 8,
            Q_DST => 24,
            Q_AND | Q_DEFAULT | Q_OR => {
                let b0 = self.gen_hostop6(addr, mask, Q_SRC)?;
                let b1 = self.gen_hostop6(addr, mask, Q_DST)?;
                return Ok(if dir == Q_AND {
                    self.and(b0, b1)
                } else {
                    self.or(b0, b1)
                });
            }
            _ => return self.func_var_str("gen_hostop6", "dir", &dqkw(dir)),
        };
        // The C code compares the last word first.
        let mut b1 = self.gen_true();
        for (i, (a, m)) in (0u32..4).zip(addr.into_iter().zip(mask)).rev() {
            let b0 = self.gen_mcmp(OffRel::LinkPl, offset + 4 * i, BPF_W, a, m)?;
            b1 = self.and(b0, b1);
        }
        Ok(b1)
    }

    /// A MAC-48 address in the link-layer header. gencode.c, gen_ecode.
    fn gen_ecode_internal(&mut self, s: &str, q: Qual) -> R<usize> {
        const CONTEXT: &str = "link host XX:XX:XX:XX:XX:XX";
        if !matches!(q.addr, Q_HOST | Q_DEFAULT) || q.proto != Q_LINK {
            return Err(self.bpf_error("Ethernet address used in non-ether expression"));
        }
        if !self.is_mac48_linktype() {
            return self.fail_kw_on_dlt(CONTEXT);
        }
        // The scanner gives only addresses that parse.
        let Some(e) = atomac48(s) else {
            return Err(self.bpf_error(format!("invalid MAC-48 address '{s}'")));
        };
        self.gen_mac48host(e, q.dir, CONTEXT)
    }

    /// The link-layer types with MAC-48 addresses. gencode.c,
    /// is_mac48_linktype.
    fn is_mac48_linktype(&self) -> bool {
        matches!(
            self.linktype,
            DLT_EN10MB
                | DLT_FDDI
                | DLT_IEEE802
                | DLT_IEEE802_11
                | DLT_IEEE802_11_RADIO
                | DLT_IEEE802_11_RADIO_AVS
                | DLT_IP_OVER_FC
                | DLT_NETANALYZER
                | DLT_NETANALYZER_TRANSPARENT
                | DLT_DSA_TAG_BRCM
                | DLT_DSA_TAG_DSA
                | DLT_PPI
                | DLT_PRISM_HEADER
        )
    }

    /// A MAC-48 address in the link-layer header. `keyword` names the
    /// filter in the error of a link-layer type without such addresses.
    /// gencode.c, gen_mac48host.
    fn gen_mac48host(&mut self, e: [u8; 6], dir: u8, keyword: &str) -> R<usize> {
        let mut b1 = None;
        // The 802.11 types check the direction themselves.
        let (src, dst) = match self.linktype {
            DLT_EN10MB
            | DLT_NETANALYZER
            | DLT_NETANALYZER_TRANSPARENT
            | DLT_DSA_TAG_BRCM
            | DLT_DSA_TAG_DSA => {
                b1 = self.gen_prevlinkhdr_check()?;
                (6, 0)
            }
            DLT_FDDI => (6 + 1 + self.pcap_fddipad, 1 + self.pcap_fddipad),
            DLT_IEEE802 => (8, 2),
            DLT_IEEE802_11
            | DLT_PRISM_HEADER
            | DLT_IEEE802_11_RADIO_AVS
            | DLT_IEEE802_11_RADIO
            | DLT_PPI => return self.gen_wlanhostop(e, dir),
            // RFC 2625 gives IEEE MAC-48 addresses.
            DLT_IP_OVER_FC => (10, 2),
            _ => return self.fail_kw_on_dlt(keyword),
        };
        self.assert_nonwlan_dqual(dir)?;
        let b0 = self.gen_mac_hostop(&e, dir, src, dst, "gen_mac48host")?;
        Ok(match b1 {
            Some(b1) => self.and(b1, b0),
            None => b0,
        })
    }

    /// A MAC-48 address given by a name. gencode.c, gen_mac48host_byname.
    fn gen_mac48host_byname(&mut self, name: &str, dir: u8, context: &str) -> R<usize> {
        if !self.is_mac48_linktype() {
            return self.fail_kw_on_dlt(context);
        }
        let Some(e) = self.names.ether_hostton(name) else {
            return Err(self.bpf_error(format!("unknown Ethernet-like host '{name}'")));
        };
        self.gen_mac48host(e, dir, context)
    }

    /// A MAC-8 address in the link-layer header of ARCnet or BACnet MS/TP.
    /// gencode.c, gen_mac8host.
    fn gen_mac8host(&mut self, mac8: u8, dir: u8, context: &str) -> R<usize> {
        let (src, dst) = match self.linktype {
            // ARCnet has the source before the destination, RFC 1201.
            DLT_ARCNET | DLT_ARCNET_LINUX => (0, 1),
            // MS/TP has the destination first, like Ethernet.
            DLT_BACNET_MS_TP => (4, 3),
            _ => return self.fail_kw_on_dlt(context),
        };
        self.gen_mac_hostop(&[mac8], dir, src, dst, "gen_mac8host")
    }

    /// An address at fixed source and destination offsets of the
    /// link-layer header. The direction switch of gen_mac48host and
    /// gen_mac8host in gencode.c, with `func` for its error.
    fn gen_mac_hostop(&mut self, e: &[u8], dir: u8, src: u32, dst: u32, func: &str) -> R<usize> {
        match dir {
            Q_SRC => self.gen_bcmp(OffRel::LinkHdr, src, e),
            Q_DST => self.gen_bcmp(OffRel::LinkHdr, dst, e),
            Q_AND | Q_DEFAULT | Q_OR => {
                let b0 = self.gen_bcmp(OffRel::LinkHdr, src, e)?;
                let b1 = self.gen_bcmp(OffRel::LinkHdr, dst, e)?;
                Ok(if dir == Q_AND {
                    self.and(b0, b1)
                } else {
                    self.or(b0, b1)
                })
            }
            // The callers reject an 802.11 direction before.
            _ => self.func_var_str(func, "dir", &dqkw(dir)),
        }
    }

    /// The address at `offset` of the link-layer header is the address of
    /// `m`, or has the group bit set. gencode.c, gen_bcmp and
    /// gen_mac_multicast.
    fn gen_mac_match(&mut self, m: MacMatch, offset: u32) -> R<usize> {
        match m {
            MacMatch::Host(e) => self.gen_bcmp(OffRel::LinkHdr, offset, &e),
            MacMatch::Group => self.gen_linkhdr_jset(offset, 1),
        }
    }

    /// Broadcast packets of the link layer or of IPv4. gencode.c,
    /// gen_broadcast.
    fn gen_broadcast_internal(&mut self, proto: i32) -> R<usize> {
        const EBROADCAST: [u8; 6] = [0xff; 6];
        match u8::try_from(proto) {
            Ok(Q_DEFAULT | Q_LINK) => match self.linktype {
                // The ARCnet broadcast is the destination address 0.
                DLT_ARCNET | DLT_ARCNET_LINUX => self.gen_mac8host(0, Q_DST, "broadcast"),
                // The MS/TP broadcast is the destination address 0xff.
                DLT_BACNET_MS_TP => self.gen_mac8host(0xff, Q_DST, "broadcast"),
                _ => self.gen_mac48host(EBROADCAST, Q_DST, "broadcast"),
            },
            Ok(Q_IP) => {
                if self.netmask == NETMASK_UNKNOWN {
                    let message = "netmask not known, so 'ip broadcast' not supported";
                    return Err(self.bpf_error(message));
                }
                // The host part is all zeros or all ones.
                let b0 = self.gen_linktype(ETHERTYPE_IP)?;
                let hostmask = !self.netmask;
                let b1 = self.gen_mcmp(OffRel::LinkPl, 16, BPF_W, 0, hostmask)?;
                let b2 = self.gen_mcmp(OffRel::LinkPl, 16, BPF_W, hostmask, hostmask)?;
                let b2 = self.or(b1, b2);
                Ok(self.and(b0, b2))
            }
            _ => self.invalid_qual(&pqkw_int(proto), "broadcast"),
        }
    }

    /// Multicast packets of the link layer, of IPv4 or of IPv6. gencode.c,
    /// gen_multicast.
    fn gen_multicast_internal(&mut self, proto: i32) -> R<usize> {
        match u8::try_from(proto) {
            Ok(Q_DEFAULT | Q_LINK) => match self.linktype {
                // The ARCnet multicast is the broadcast.
                DLT_ARCNET | DLT_ARCNET_LINUX => self.gen_mac8host(0, Q_DST, "multicast"),
                DLT_EN10MB
                | DLT_NETANALYZER
                | DLT_NETANALYZER_TRANSPARENT
                | DLT_DSA_TAG_BRCM
                | DLT_DSA_TAG_DSA => {
                    let b1 = self.gen_prevlinkhdr_check()?;
                    let b0 = self.gen_linkhdr_jset(0, 1)?;
                    let b0 = match b1 {
                        Some(b1) => self.and(b1, b0),
                        None => b0,
                    };
                    Ok(b0)
                }
                DLT_FDDI => self.gen_linkhdr_jset(1, 1),
                DLT_IEEE802 => self.gen_linkhdr_jset(2, 1),
                DLT_IEEE802_11
                | DLT_PRISM_HEADER
                | DLT_IEEE802_11_RADIO_AVS
                | DLT_IEEE802_11_RADIO
                | DLT_PPI => {
                    // The destination, as gen_wlanhostop finds it.
                    let b0 = self.gen_wlan_dir_addr(MacMatch::Group, 16, 4)?;
                    self.gen_wlan_frame_type(MacMatch::Group, b0, 4)
                }
                DLT_IP_OVER_FC => self.gen_linkhdr_jset(2, 1),
                _ => self.fail_kw_on_dlt("multicast"),
            },
            Ok(Q_IP) => {
                let b0 = self.gen_linktype(ETHERTYPE_IP)?;
                let b1 = self.gen_mcmp(OffRel::LinkPl, 16, BPF_B, 0xe0, 0xf0)?;
                Ok(self.and(b0, b1))
            }
            Ok(Q_IPV6) => {
                let b0 = self.gen_linktype(ETHERTYPE_IPV6)?;
                let b1 = self.gen_cmp(OffRel::LinkPl, 24, BPF_B, 255)?;
                Ok(self.and(b0, b1))
            }
            _ => self.invalid_qual(&pqkw_int(proto), "multicast"),
        }
    }

    /// A constant as an arithmetic value. gencode.c, gen_loadi_internal.
    fn gen_loadi_internal(&mut self, val: u32) -> R<usize> {
        let reg = self.alloc_reg()?;
        let s = self.new_stmt_k(op(BPF_LD | BPF_IMM), val);
        let st = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.ic.stmts[s].next = Some(st);
        Ok(self.new_arth(s, reg))
    }

    /// Packets of an interface. gencode.c, gen_ifindex.
    fn gen_ifindex_internal(&mut self, ifindex: i32) -> R<usize> {
        if self.linktype == DLT_LINUX_SLL2 {
            return self.gen_cmp(OffRel::LinkHdr, 4, BPF_W, ifindex as u32);
        }
        self.require_basic_bpf_extensions("ifindex")?;
        self.gen_cmp(
            OffRel::LinkHdr,
            SKF_AD_OFF + SKF_AD_IFINDEX,
            BPF_W,
            ifindex as u32,
        )
    }

    /// Packets sent by the host when `outbound` is set, received ones
    /// otherwise. gencode.c, gen_inbound_outbound.
    fn gen_inbound_outbound_internal(&mut self, outbound: bool) -> R<usize> {
        const IPNET_OUTBOUND: u32 = 1;
        const IPNET_INBOUND: u32 = 2;
        const LINUX_SLL_OUTGOING: u32 = 4;
        // linux/if_packet.h.
        const PACKET_OUTGOING: u32 = 4;
        const PF_IN: u32 = 1;
        const PF_OUT: u32 = 2;
        const PPP_PPPD_IN: u32 = 0x00;
        const PPP_PPPD_OUT: u32 = 0x01;
        const SLIPDIR_IN: u32 = 0;
        const SLIPDIR_OUT: u32 = 1;
        match self.linktype {
            DLT_SLIP => {
                let v = if outbound { SLIPDIR_OUT } else { SLIPDIR_IN };
                self.gen_cmp(OffRel::LinkHdr, 0, BPF_B, v)
            }
            DLT_IPNET => {
                let v = if outbound {
                    IPNET_OUTBOUND
                } else {
                    IPNET_INBOUND
                };
                self.gen_cmp(OffRel::LinkHdr, 2, BPF_H, v)
            }
            DLT_LINUX_SLL => {
                let b0 = self.gen_cmp(OffRel::LinkHdr, 0, BPF_H, LINUX_SLL_OUTGOING)?;
                if !outbound {
                    self.not(b0);
                }
                Ok(b0)
            }
            DLT_LINUX_SLL2 => {
                let b0 = self.gen_cmp(OffRel::LinkHdr, 10, BPF_B, LINUX_SLL_OUTGOING)?;
                if !outbound {
                    self.not(b0);
                }
                Ok(b0)
            }
            DLT_PFLOG => {
                let v = if outbound { PF_OUT } else { PF_IN };
                self.gen_cmp(OffRel::LinkHdr, PFLOG_DIR, BPF_B, v)
            }
            DLT_PPP_PPPD => {
                let v = if outbound { PPP_PPPD_OUT } else { PPP_PPPD_IN };
                self.gen_cmp(OffRel::LinkHdr, 0, BPF_B, v)
            }
            // The direction is the low bit of the flags of the Juniper
            // header, set for packets received.
            DLT_JUNIPER_MFR
            | DLT_JUNIPER_MLFR
            | DLT_JUNIPER_MLPPP
            | DLT_JUNIPER_ATM1
            | DLT_JUNIPER_ATM2
            | DLT_JUNIPER_PPPOE
            | DLT_JUNIPER_PPPOE_ATM
            | DLT_JUNIPER_GGSN
            | DLT_JUNIPER_ES
            | DLT_JUNIPER_MONITOR
            | DLT_JUNIPER_SERVICES
            | DLT_JUNIPER_ETHER
            | DLT_JUNIPER_PPP
            | DLT_JUNIPER_FRELAY
            | DLT_JUNIPER_CHDLC
            | DLT_JUNIPER_VP
            | DLT_JUNIPER_ST
            | DLT_JUNIPER_ISM
            | DLT_JUNIPER_VS
            | DLT_JUNIPER_SRX_E2E
            | DLT_JUNIPER_FIBRECHANNEL
            | DLT_JUNIPER_ATM_CEMIC => {
                let v = if outbound { 0 } else { 1 };
                self.gen_mcmp(OffRel::LinkHdr, 3, BPF_B, v, 0x01)
            }
            // The three high bits of the tag are 0 from the switch to the
            // CPU and 1 the other way.
            DLT_DSA_TAG_BRCM => {
                let v = if outbound { 0x20 } else { 0x00 };
                self.gen_mcmp(OffRel::LinkHdr, 6 + 6, BPF_B, v, 0xe0)
            }
            // The two high bits of the tag are the mode. From_CPU is
            // outbound, To_CPU and To_Sniffer are inbound, and Forward goes
            // either way.
            DLT_DSA_TAG_DSA => {
                let (v, mask) = if outbound { (0x40, 0xc0) } else { (0x00, 0x40) };
                self.gen_mcmp(OffRel::LinkHdr, 6 + 6, BPF_B, v, mask)
            }
            _ => {
                self.require_basic_bpf_extensions(if outbound { "outbound" } else { "inbound" })?;
                let b0 = self.gen_cmp(
                    OffRel::LinkHdr,
                    SKF_AD_OFF + SKF_AD_PKTTYPE,
                    BPF_H,
                    PACKET_OUTGOING,
                )?;
                if !outbound {
                    self.not(b0);
                }
                Ok(b0)
            }
        }
    }

    /// A packet with an 802.2 LLC header. gencode.c, gen_llc_internal.
    fn gen_llc_internal(&mut self) -> R<usize> {
        match self.linktype {
            DLT_EN10MB | DLT_DSA_TAG_BRCM | DLT_DSA_TAG_DSA => {
                // A length field, and not the 0xFFFF of Novell 802.3.
                let b0 = self.gen_cmp_gt(OffRel::LinkType, 0, BPF_H, ETHERMTU)?;
                self.not(b0);
                let b1 = self.gen_cmp(OffRel::Llc, 0, BPF_H, 0xffff)?;
                self.not(b1);
                Ok(self.and(b0, b1))
            }
            DLT_SUNATM => self.gen_atmtype_llc(),
            DLT_IEEE802 | DLT_FDDI | DLT_ATM_RFC1483 => Ok(self.gen_uncond(true)),
            DLT_IEEE802_11
            | DLT_PRISM_HEADER
            | DLT_IEEE802_11_RADIO
            | DLT_IEEE802_11_RADIO_AVS
            | DLT_PPI => self.gen_check_802_11_data_frame(),
            _ => self.fail_kw_on_dlt("llc"),
        }
    }

    /// An LLC packet with an I-format control field, whose low bit is
    /// clear. gencode.c, gen_llc_i.
    fn gen_llc_i_internal(&mut self) -> R<usize> {
        let b0 = self.gen_llc_internal()?;
        let s = self.gen_load_a(OffRel::Llc, 2, BPF_B)?;
        let b1 = self.new_block(jmp(BPF_JSET));
        self.ic.blocks[b1].k = 0x01;
        self.ic.blocks[b1].stmts = Some(s);
        self.not(b1);
        Ok(self.and(b0, b1))
    }

    /// An LLC packet whose control field is `v` under `mask`. gencode.c,
    /// gen_llc_s, gen_llc_u, gen_llc_s_subtype and gen_llc_u_subtype,
    /// which differ only in the value and the mask.
    fn gen_llc_control(&mut self, v: u32, mask: u32) -> R<usize> {
        let b0 = self.gen_llc_internal()?;
        let b1 = self.gen_mcmp(OffRel::Llc, 2, BPF_B, v, mask)?;
        Ok(self.and(b0, b1))
    }

    /// An IPv4 or IPv6 packet with the protocol `v` in its chain of
    /// headers. The program walks the IPv6 extension headers and the AH
    /// headers in a loop, which the optimizer cannot handle, so the
    /// filter is left unoptimized. gencode.c, gen_protochain.
    ///
    /// `protochain` frees its register, and an AH header adds its length
    /// to X, so a chain of AH headers is skipped.
    fn gen_protochain(&mut self, v: u32, proto: u8) -> R<usize> {
        match proto {
            Q_IP | Q_IPV6 => self.assert_maxval("protocol number", v, 255)?,
            Q_DEFAULT => {
                let b0 = self.gen_protochain(v, Q_IP)?;
                let b = self.gen_protochain(v, Q_IPV6)?;
                return Ok(self.or(b0, b));
            }
            _ => return self.invalid_qual(&pqkw(proto), "protochain"),
        }
        if self.off_linkpl.is_variable {
            return Err(self.bpf_error("'protochain' not supported with variable length headers"));
        }
        self.no_optimize = true;
        let nl = self.off_linkpl.constant_part.wrapping_add(self.off_nl);
        // The statements in order. In the C code `s[0]` is an unused
        // statement, so the indexes here are one lower.
        let mut s = Vec::new();
        let b0 = self.gen_linktype(if proto == Q_IP {
            ETHERTYPE_IP
        } else {
            ETHERTYPE_IPV6
        })?;
        // A link-layer type without the protocol needs no loop.
        if self.ic.blocks[b0].meaning == Meaning::False {
            return Ok(b0);
        }
        if proto == Q_IP {
            // A is the protocol and X the length of the IPv4 header.
            s.push(self.new_stmt_k(op(BPF_LD | BPF_ABS | BPF_B), nl.wrapping_add(9)));
            s.push(self.new_stmt_k(op(BPF_LDX | BPF_MSH | BPF_B), nl));
        } else {
            // A is the next header and X the length of the IPv6 header.
            s.push(self.new_stmt_k(op(BPF_LD | BPF_ABS | BPF_B), nl.wrapping_add(6)));
            s.push(self.new_stmt_k(op(BPF_LDX | BPF_IMM), 40));
        }
        // The loop starts here, with A the next protocol and X its offset.
        let again = s.len() as u32;
        let fix5 = self.new_stmt_k(jmp(BPF_JEQ), v);
        s.push(fix5);
        let fix2 = self.new_stmt_k(jmp(BPF_JEQ), IPPROTO_NONE);
        s.push(fix2);
        self.ic.stmts[fix5].jf = Some(fix2);
        let reg2 = self.alloc_reg()?;
        let reg = reg2 as u32;
        let mut fix3 = None;
        if proto == Q_IPV6 {
            let mut checks = Vec::new();
            let mut prev = fix2;
            for next in [
                IPPROTO_HOPOPTS,
                IPPROTO_DSTOPTS,
                IPPROTO_ROUTING,
                IPPROTO_FRAGMENT,
            ] {
                let check = self.new_stmt_k(jmp(BPF_JEQ), next);
                self.ic.stmts[prev].jf = Some(check);
                s.push(check);
                checks.push(check);
                prev = check;
            }
            fix3 = Some(prev);
            // Skips an extension header, whose second byte is its length
            // in 8-byte units after the first 8 bytes.
            let v6advance = self.new_stmt_k(op(BPF_LD | BPF_IND | BPF_B), nl);
            s.push(v6advance);
            for (code, k) in [
                (op(BPF_ST), reg),
                (op(BPF_LD | BPF_IND | BPF_B), nl.wrapping_add(1)),
                (op(BPF_ALU | BPF_ADD | BPF_K), 1),
                (op(BPF_ALU | BPF_MUL | BPF_K), 8),
                (op(BPF_ALU | BPF_ADD | BPF_X), 0),
                (op(BPF_MISC | BPF_TAX), 0),
                (op(BPF_LD | BPF_MEM), reg),
            ] {
                s.push(self.new_stmt_k(code, k));
            }
            let back = again.wrapping_sub(s.len() as u32).wrapping_sub(1);
            s.push(self.new_stmt_k(op(BPF_JMP | BPF_JA), back));
            for check in checks {
                self.ic.stmts[check].jt = Some(v6advance);
            }
        }
        // Skips an AH header, whose second byte is its length in 4-byte
        // units after the first 8 bytes.
        let ahcheck = self.new_stmt_k(jmp(BPF_JEQ), IPPROTO_AH);
        self.ic.stmts[fix3.unwrap_or(fix2)].jf = Some(ahcheck);
        s.push(ahcheck);
        let ahadvance = self.new_stmt_k(op(BPF_LD | BPF_IND | BPF_B), nl);
        self.ic.stmts[ahcheck].jt = Some(ahadvance);
        s.push(ahadvance);
        for (code, k) in [
            (op(BPF_ST), reg),
            (op(BPF_LD | BPF_IND | BPF_B), nl.wrapping_add(1)),
            (op(BPF_ALU | BPF_ADD | BPF_K), 2),
            (op(BPF_ALU | BPF_MUL | BPF_K), 4),
            (op(BPF_ALU | BPF_ADD | BPF_X), 0),
            (op(BPF_MISC | BPF_TAX), 0),
            (op(BPF_LD | BPF_MEM), reg),
        ] {
            s.push(self.new_stmt_k(code, k));
        }
        let back = again.wrapping_sub(s.len() as u32).wrapping_sub(1);
        s.push(self.new_stmt_k(op(BPF_JMP | BPF_JA), back));
        let end = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), 0);
        self.ic.stmts[fix2].jt = Some(end);
        self.ic.stmts[ahcheck].jf = Some(end);
        self.ic.stmts[fix5].jt = Some(end);
        s.push(end);
        for pair in s.windows(2) {
            if let [a, b] = *pair {
                self.ic.stmts[a].next = Some(b);
            }
        }
        let b = self.new_block(jmp(BPF_JEQ));
        self.ic.blocks[b].stmts = s.first().copied();
        self.ic.blocks[b].k = v;
        self.free_reg(reg2);
        Ok(self.and(b0, b))
    }

    /// A Geneve packet over UDP, with the VNI `vni` when given. The rest
    /// of the filter looks at the encapsulated frame. gencode.c,
    /// gen_geneve.
    fn gen_geneve_internal(&mut self, vni: Option<u32>) -> R<usize> {
        let b0 = self.gen_encap4(Encap::Geneve, vni)?;
        let b1 = self.gen_encap6(Encap::Geneve, vni)?;
        let b0 = self.or(b0, b1);
        let s = self.gen_geneve_offsets()?;
        let t = self.gen_true();
        let offsets = self.sprepend_to_block(Some(s), t);
        self.is_encap = true;
        Ok(self.and(b0, offsets))
    }

    /// A VXLAN packet over UDP, with the VNI `vni` when given. The rest of
    /// the filter looks at the encapsulated Ethernet frame. gencode.c,
    /// gen_vxlan.
    fn gen_vxlan_internal(&mut self, vni: Option<u32>) -> R<usize> {
        // The optimizer does not run on a filter with these blocks.
        self.no_optimize = true;
        let b0 = self.gen_encap4(Encap::Vxlan, vni)?;
        let b1 = self.gen_encap6(Encap::Vxlan, vni)?;
        let b0 = self.or(b0, b1);
        let s = self.gen_vxlan_offsets()?;
        let t = self.gen_true();
        let offsets = self.sprepend_to_block(Some(s), t);
        self.is_encap = true;
        Ok(self.and(b0, offsets))
    }

    /// The UDP port of the encapsulation, its flags and the VNI, with the
    /// transport header over IPv4 or IPv6. gencode.c, gen_geneve_check and
    /// gen_vxlan_check.
    fn gen_encap_check(&mut self, encap: Encap, v6: bool, vni: Option<u32>) -> R<usize> {
        let offrel = if v6 {
            OffRel::TranIpv6
        } else {
            OffRel::TranIpv4
        };
        let (port, name) = match encap {
            Encap::Geneve => (GENEVE_PORT, "Geneve VNI"),
            Encap::Vxlan => (VXLAN_PORT, "VXLAN VNI"),
        };
        let b0 = self.gen_port(port, port, Some(IPPROTO_UDP), Q_DST, "port", v6)?;
        // The first byte of the header, after the 8 bytes of the UDP
        // header, has the version of Geneve in its top two bits. In VXLAN
        // only the flag of a valid VNI is set.
        let b1 = match encap {
            Encap::Geneve => self.gen_mcmp(offrel, 8, BPF_B, 0, 0xc0)?,
            Encap::Vxlan => self.gen_cmp(offrel, 8, BPF_B, 0x08)?,
        };
        let b1 = self.and(b0, b1);
        let mut b0 = b1;
        if let Some(vni) = vni {
            self.assert_maxval(name, vni, 0xff_ffff)?;
            let b1 = self.gen_mcmp(offrel, 12, BPF_W, vni << 8, 0xffff_ff00)?;
            let b1 = self.and(b0, b1);
            b0 = b1;
        }
        Ok(b0)
    }

    /// The encapsulation over IPv4, leaving the length of the IPv4 header
    /// in A. gencode.c, gen_geneve4 and gen_vxlan4.
    fn gen_encap4(&mut self, encap: Encap, vni: Option<u32>) -> R<usize> {
        let b0 = self.gen_encap_check(encap, false, vni)?;
        let s = self.gen_loadx_iphdrlen()?;
        let s1 = self.new_stmt(op(BPF_MISC | BPF_TXA));
        self.sappend(s, s1);
        // X equals A, so the block always matches.
        let b1 = self.new_block(jmp(BPF_JEQ | BPF_X));
        self.ic.blocks[b1].stmts = Some(s);
        self.ic.blocks[b1].k = 0;
        Ok(self.and(b0, b1))
    }

    /// The encapsulation over IPv6, leaving the offset of the IPv6 payload
    /// in A. gencode.c, gen_geneve6 and gen_vxlan6.
    fn gen_encap6(&mut self, encap: Encap, vni: Option<u32>) -> R<usize> {
        let b0 = self.gen_encap_check(encap, true, vni)?;
        let s = match self.gen_abs_offset_varpart(AbsWhich::LinkPl)? {
            Some(s) => {
                let s1 = self.new_stmt_k(op(BPF_LD | BPF_IMM), 40);
                self.sappend(s, s1);
                let s1 = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_X), 0);
                self.sappend(s, s1);
                s
            }
            None => self.new_stmt_k(op(BPF_LD | BPF_IMM), 40),
        };
        let s1 = self.new_stmt(op(BPF_MISC | BPF_TAX));
        self.sappend(s, s1);
        let b1 = self.new_block(jmp(BPF_JEQ | BPF_X));
        self.ic.blocks[b1].stmts = Some(s);
        self.ic.blocks[b1].k = 0;
        Ok(self.and(b0, b1))
    }

    /// Computes the offsets of the encapsulated frame from A, the length
    /// of the IP header, into registers. Only an Ethernet frame inside
    /// has a link-layer header, otherwise it starts at the payload.
    /// gencode.c, gen_geneve_offsets.
    fn gen_geneve_offsets(&mut self) -> R<usize> {
        let nl = self.off_linkpl.constant_part.wrapping_add(self.off_nl);
        // X is the offset of the Geneve header.
        let s = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), nl.wrapping_add(8));
        let s1 = self.new_stmt(op(BPF_MISC | BPF_TAX));
        self.sappend(s, s1);
        // The protocol type follows the first 2 bytes.
        let s1 = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), 2);
        self.sappend(s, s1);
        let reg = self.alloc_reg()?;
        self.off_linktype = AbsOffset {
            is_variable: true,
            constant_part: 0,
            reg: Some(reg),
        };
        let s1 = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.sappend(s, s1);
        // The options length is in 4-byte units in the low 6 bits of the
        // first byte, after the 8 bytes of the fixed header.
        for (code, k) in [
            (op(BPF_LD | BPF_IND | BPF_B), 0),
            (op(BPF_ALU | BPF_AND | BPF_K), 0x3f),
            (op(BPF_ALU | BPF_MUL | BPF_K), 4),
            (op(BPF_ALU | BPF_ADD | BPF_K), 8),
            (op(BPF_ALU | BPF_ADD | BPF_X), 0),
        ] {
            let s1 = self.new_stmt_k(code, k);
            self.sappend(s, s1);
        }
        // A is now the offset of the encapsulated frame.
        let reg = self.alloc_reg()?;
        let linkhdr = AbsOffset {
            is_variable: true,
            constant_part: 0,
            reg: Some(reg),
        };
        self.push_linkhdr(DLT_EN10MB, linkhdr);
        let s1 = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.sappend(s, s1);
        self.no_optimize = true;
        let s1 = self.new_stmt_k(op(BPF_LD | BPF_IND | BPF_H), 2);
        self.sappend(s, s1);
        let s1 = self.new_stmt_k(op(BPF_LDX | BPF_MEM), reg as u32);
        self.sappend(s, s1);
        // An Ethernet frame moves the type 12 bytes and the payload 14
        // bytes further.
        let s_proto = self.new_stmt_k(jmp(BPF_JEQ), ETHERTYPE_TEB);
        self.sappend(s, s_proto);
        let s1 = self.new_stmt(op(BPF_MISC | BPF_TXA));
        self.sappend(s, s1);
        self.ic.stmts[s_proto].jt = Some(s1);
        let linktype = self.off_linktype.reg.map_or(u32::MAX, |r| r as u32);
        for (code, k) in [
            (op(BPF_ALU | BPF_ADD | BPF_K), 12),
            (op(BPF_ST), linktype),
            (op(BPF_ALU | BPF_ADD | BPF_K), 2),
            (op(BPF_MISC | BPF_TAX), 0),
        ] {
            let s1 = self.new_stmt_k(code, k);
            self.sappend(s, s1);
        }
        let reg = self.alloc_reg()?;
        self.off_linkpl = AbsOffset {
            is_variable: true,
            constant_part: 0,
            reg: Some(reg),
        };
        let s1 = self.new_stmt_k(op(BPF_STX), reg as u32);
        self.sappend(s, s1);
        self.ic.stmts[s_proto].jf = Some(s1);
        self.off_nl = 0;
        Ok(s)
    }

    /// Computes the offsets of the encapsulated Ethernet frame from A, the
    /// length of the IP header, into registers. gencode.c,
    /// gen_vxlan_offsets.
    fn gen_vxlan_offsets(&mut self) -> R<usize> {
        let nl = self.off_linkpl.constant_part.wrapping_add(self.off_nl);
        // The UDP header, then the 8 bytes of the VXLAN header.
        let s = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), nl.wrapping_add(8));
        let s1 = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), 8);
        self.sappend(s, s1);
        let reg = self.alloc_reg()?;
        let linkhdr = AbsOffset {
            is_variable: true,
            constant_part: 0,
            reg: Some(reg),
        };
        self.push_linkhdr(DLT_EN10MB, linkhdr);
        let s1 = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.sappend(s, s1);
        // The type of the Ethernet frame is 12 bytes further.
        let s1 = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), 12);
        self.sappend(s, s1);
        let reg = self.alloc_reg()?;
        self.off_linktype = AbsOffset {
            is_variable: true,
            constant_part: 0,
            reg: Some(reg),
        };
        let s1 = self.new_stmt_k(op(BPF_ST), reg as u32);
        self.sappend(s, s1);
        // The payload follows the type.
        let s1 = self.new_stmt_k(op(BPF_ALU | BPF_ADD | BPF_K), 2);
        self.sappend(s, s1);
        let s1 = self.new_stmt(op(BPF_MISC | BPF_TAX));
        self.sappend(s, s1);
        let reg = self.alloc_reg()?;
        self.off_linkpl = AbsOffset {
            is_variable: true,
            constant_part: 0,
            reg: Some(reg),
        };
        let s1 = self.new_stmt_k(op(BPF_STX), reg as u32);
        self.sappend(s, s1);
        self.off_nl = 0;
        Ok(s)
    }

    /// Moves the link-layer header to an encapsulated one of type
    /// `linktype`. gencode.c, PUSH_LINKHDR.
    fn push_linkhdr(&mut self, linktype: u32, linkhdr: AbsOffset) {
        self.prevlinktype = self.linktype;
        self.off_prevlinkhdr = self.off_linkhdr;
        self.linktype = linktype;
        self.off_linkhdr = linkhdr;
        self.is_encap = false;
    }

    /// A cell on VPI 0 and the VCI `vci`. gencode.c, the cases of
    /// gen_atmtype_abbrev, gen_atmtype_metac and gen_atmtype_sc.
    fn gen_atm_vc(&mut self, vci: u32) -> R<usize> {
        let b0 = self.gen_atmfield_code_internal(A_VPI, 0, BPF_JEQ, false)?;
        let b1 = self.gen_atmfield_code_internal(A_VCI, vci, BPF_JEQ, false)?;
        Ok(self.and(b0, b1))
    }

    /// gencode.c, gen_atmtype_abbrev.
    fn gen_atmtype_abbrev_internal(&mut self, ty: i32) -> R<usize> {
        self.assert_atm(&atmkw(ty))?;
        // The VCIs of the signalling channels.
        let vci = match ty {
            A_METAC => 1,
            A_BCC => 2,
            A_OAMF4SC => 3,
            A_OAMF4EC => 4,
            A_SC => 5,
            A_ILMIC => 16,
            A_LANE => {
                let b1 = self.gen_atm_prototype(PT_LANE)?;
                // The rest of the filter looks at the Ethernet header after
                // the 2 bytes of the LANE header.
                let linkhdr = AbsOffset {
                    is_variable: false,
                    constant_part: self.off_payload + 2,
                    reg: None,
                };
                self.push_linkhdr(DLT_EN10MB, linkhdr);
                self.off_linktype.constant_part = self.off_linkhdr.constant_part + 12;
                self.off_linkpl.constant_part = self.off_linkhdr.constant_part + 14;
                self.off_nl = 0;
                self.off_nl_nosnap = 3;
                return Ok(b1);
            }
            _ => return self.func_var_int("gen_atmtype_abbrev", "type", ty),
        };
        self.gen_atm_vc(vci)
    }

    /// gencode.c, gen_atmmulti_abbrev.
    fn gen_atmmulti_abbrev_internal(&mut self, ty: i32) -> R<usize> {
        self.assert_atm(&atmkw(ty))?;
        match ty {
            A_OAM | A_OAMF4 => {
                let b0 = self.gen_atmfield_code_internal(A_VCI, 3, BPF_JEQ, false)?;
                let b1 = self.gen_atmfield_code_internal(A_VCI, 4, BPF_JEQ, false)?;
                let b1 = self.or(b0, b1);
                let b0 = self.gen_atmfield_code_internal(A_VPI, 0, BPF_JEQ, false)?;
                Ok(self.and(b0, b1))
            }
            A_CONNECTMSG | A_METACONNECT => {
                const CONNECTMSG: [u32; 6] = [
                    SETUP,
                    CALL_PROCEED,
                    CONNECT,
                    CONNECT_ACK,
                    RELEASE,
                    RELEASE_DONE,
                ];
                const METACONNECT: [u32; 5] = [SETUP, CALL_PROCEED, CONNECT, RELEASE, RELEASE_DONE];
                let (msgs, vci): (&[u32], _) = if ty == A_CONNECTMSG {
                    (&CONNECTMSG, 5)
                } else {
                    (&METACONNECT, 1)
                };
                // Each new message is ORed onto the ones before it.
                let mut b1 = self.gen_msg_abbrev(SETUP)?;
                for &msg in &msgs[1..] {
                    let b0 = self.gen_msg_abbrev(msg)?;
                    b1 = if msg == CALL_PROCEED {
                        self.or(b1, b0)
                    } else {
                        self.or(b0, b1)
                    };
                }
                // gen_atmtype_abbrev for A_SC or A_METAC.
                let b0 = self.gen_atm_vc(vci)?;
                Ok(self.and(b0, b1))
            }
            _ => self.func_var_int("gen_atmmulti_abbrev", "type", ty),
        }
    }

    /// An MTP2 signal unit of a type given by its length indicator, the
    /// low 6 bits of a byte, or the low 9 bits of a halfword on high-speed
    /// links. gencode.c, gen_mtp2type_abbrev.
    fn gen_mtp2type_abbrev_internal(&mut self, ty: i32) -> R<usize> {
        self.assert_ss7(&ss7kw(ty))?;
        if !matches!(ty, M_FISU | M_LSSU | M_MSU | MH_FISU | MH_LSSU | MH_MSU) {
            return self.func_var_int("gen_mtp2type_abbrev", "type", ty);
        }
        let (offset, size, mask, lssu_max) = if matches!(ty, M_FISU | M_LSSU | M_MSU) {
            (self.off_li, BPF_B, 0x3f, 2)
        } else {
            (self.off_li_hsl, BPF_H, 0xff80, 0x0100)
        };
        match ty {
            M_FISU | MH_FISU => {
                self.gen_ncmp(OffRel::Packet, offset, size, mask, BPF_JEQ, false, 0)
            }
            M_LSSU | MH_LSSU => {
                let b0 =
                    self.gen_ncmp(OffRel::Packet, offset, size, mask, BPF_JGT, true, lssu_max)?;
                let b1 = self.gen_ncmp(OffRel::Packet, offset, size, mask, BPF_JGT, false, 0)?;
                Ok(self.and(b1, b0))
            }
            _ => self.gen_ncmp(OffRel::Packet, offset, size, mask, BPF_JGT, false, lssu_max),
        }
    }

    /// An LLC packet on SunATM. The rest of the filter looks at the
    /// link-layer type before the ATM header. gencode.c, gen_atmtype_llc.
    fn gen_atmtype_llc(&mut self) -> R<usize> {
        let b0 = self.gen_atm_prototype(PT_LLC)?;
        self.linktype = self.prevlinktype;
        Ok(b0)
    }

    /// An 802.1Q or 802.1ad packet, with the VLAN `vlan` when given. Each
    /// `vlan` moves the rest of the filter past one more tag. gencode.c,
    /// gen_vlan.
    ///
    /// The tags that the Linux kernel takes out of a packet are checked
    /// only on a live capture with BPF_SPECIAL_VLAN_HANDLING, which
    /// savefiles do not have.
    fn gen_vlan_internal(&mut self, vlan: Option<u32>) -> R<usize> {
        if self.label_stack_depth > 0 {
            return Err(self.bpf_error("no VLAN match after MPLS"));
        }
        match self.linktype {
            DLT_EN10MB
            | DLT_NETANALYZER
            | DLT_NETANALYZER_TRANSPARENT
            | DLT_DSA_TAG_BRCM
            | DLT_DSA_TAG_DSA
            | DLT_IEEE802_11
            | DLT_PRISM_HEADER
            | DLT_IEEE802_11_RADIO_AVS
            | DLT_IEEE802_11_RADIO => {}
            _ => return self.fail_kw_on_dlt("vlan"),
        }
        // Only the outermost tag of Ethernet can be one that the kernel
        // took out.
        let b0 = if self.linktype == DLT_EN10MB
            && self.vlan_stack_depth == 0
            && !self.off_linkhdr.is_variable
            && self.off_linkhdr.constant_part == self.off_outermostlinkhdr.constant_part
            && self.handle.bpf_codegen_flags & BPF_SPECIAL_VLAN_HANDLING != 0
        {
            self.gen_vlan_bpf_extensions(vlan)?
        } else {
            self.gen_vlan_no_bpf_extensions(vlan)?
        };
        self.vlan_stack_depth += 1;
        Ok(b0)
    }

    /// A tag of 802.1Q, 802.1ad or QinQ. gencode.c, gen_vlan_tpid_test.
    fn gen_vlan_tpid_test(&mut self) -> R<usize> {
        let b0 = self.gen_linktype(ETHERTYPE_8021Q)?;
        let b1 = self.gen_linktype(ETHERTYPE_8021AD)?;
        let b1 = self.or(b0, b1);
        let b2 = self.gen_linktype(ETHERTYPE_8021QINQ)?;
        Ok(self.or(b1, b2))
    }

    /// The VLAN of the tag. gencode.c, gen_vlan_vid_test.
    fn gen_vlan_vid_test(&mut self, vlan: u32) -> R<usize> {
        self.assert_maxval("VLAN tag", vlan, 0x0fff)?;
        self.gen_mcmp(OffRel::LinkPl, 0, BPF_H, vlan, 0x0fff)
    }

    /// A tag in the packet. gencode.c, gen_vlan_no_bpf_extensions.
    fn gen_vlan_no_bpf_extensions(&mut self, vlan: Option<u32>) -> R<usize> {
        let mut b0 = self.gen_vlan_tpid_test()?;
        if let Some(vlan) = vlan {
            let b1 = self.gen_vlan_vid_test(vlan)?;
            b0 = self.and(b0, b1);
        }
        self.off_linkpl.constant_part += 4;
        self.off_linktype.constant_part += 4;
        Ok(b0)
    }

    /// A tag that the kernel took out of the packet, or one left in it.
    /// The rest of the filter moves past the tag only when it is in the
    /// packet. gencode.c, gen_vlan_bpf_extensions.
    fn gen_vlan_bpf_extensions(&mut self, vlan: Option<u32>) -> R<usize> {
        let s = self.new_stmt_k(
            op(BPF_LD | BPF_B | BPF_ABS),
            SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT,
        );
        let b0 = self.new_block(jmp(BPF_JEQ));
        self.ic.blocks[b0].stmts = Some(s);
        self.ic.blocks[b0].k = 1;
        let b_tpid = self.gen_vlan_tpid_test()?;
        let b_vid = match vlan {
            Some(vlan) => Some(self.gen_vlan_vid_test(vlan)?),
            None => None,
        };
        self.gen_vlan_patch_tpid_test(b_tpid)?;
        let mut b0 = self.or(b0, b_tpid);
        if let Some(b_vid) = b_vid {
            self.gen_vlan_patch_vid_test(b_vid);
            b0 = self.and(b0, b_vid);
        }
        Ok(b0)
    }

    /// Adds 4 to the variable part of the offset of the link-layer payload
    /// or of the type. gencode.c, gen_vlan_vloffset_add.
    fn gen_vlan_vloffset_add(&mut self, linktype: bool, list: &mut Option<usize>) -> R<()> {
        let mut off = if linktype {
            self.off_linktype
        } else {
            self.off_linkpl
        };
        off.is_variable = true;
        let reg = match off.reg {
            Some(reg) => reg,
            None => self.alloc_reg()?,
        };
        off.reg = Some(reg);
        if linktype {
            self.off_linktype = off;
        } else {
            self.off_linkpl = off;
        }
        for (code, k) in [
            (op(BPF_LD | BPF_MEM), reg as u32),
            (op(BPF_ALU | BPF_ADD | BPF_K), 4),
            (op(BPF_ST), reg as u32),
        ] {
            let s = self.new_stmt_k(code, k);
            match *list {
                Some(head) => self.sappend(head, s),
                None => *list = Some(s),
            }
        }
        Ok(())
    }

    /// Moves the offsets past a tag in the packet before the test of its
    /// type. `b_tpid` is a chain of blocks joined by `or`, and the first of
    /// them gets the statements. gencode.c, gen_vlan_patch_tpid_test.
    fn gen_vlan_patch_tpid_test(&mut self, b_tpid: usize) -> R<()> {
        let mut list = None;
        self.is_vlan_vloffset = true;
        self.gen_vlan_vloffset_add(false, &mut list)?;
        self.gen_vlan_vloffset_add(true, &mut list)?;
        let head = self.ic.blocks[b_tpid].head;
        self.sprepend_to_block(list, head);
        Ok(())
    }

    /// Tests the VLAN of a tag that the kernel took out, and goes to the
    /// test in the packet otherwise. gencode.c, gen_vlan_patch_vid_test.
    fn gen_vlan_patch_vid_test(&mut self, b_vid: usize) {
        let s = self.new_stmt_k(
            op(BPF_LD | BPF_B | BPF_ABS),
            SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT,
        );
        let sjeq = self.append_stmt(s, jmp(BPF_JEQ), 1);
        self.ic.stmts[sjeq].jf = self.ic.blocks[b_vid].stmts;
        let s2 = self.append_stmt(
            s,
            op(BPF_LD | BPF_H | BPF_ABS),
            SKF_AD_OFF + SKF_AD_VLAN_TAG,
        );
        self.ic.stmts[sjeq].jt = Some(s2);
        // The jump goes to one statement before the end of the block's
        // statements, on the mask that the test of the tag in the packet
        // has too.
        let mut cnt: u32 = 0;
        let mut p = self.ic.blocks[b_vid].stmts;
        while let Some(i) = p {
            cnt += 1;
            p = self.ic.stmts[i].next;
        }
        self.append_stmt(s, jmp(BPF_JA), cnt.wrapping_sub(1));
        self.sprepend_to_block(Some(s), b_vid);
    }

    /// An MPLS packet, with the label `label` when given. Each `mpls`
    /// moves the network layer past one more label. gencode.c,
    /// gen_mpls_internal.
    fn gen_mpls_internal(&mut self, label: Option<u32>) -> R<usize> {
        let mut b0 = if self.label_stack_depth > 0 {
            // The bottom-of-stack bit of the previous label is clear.
            let b0 = self.gen_just_after_mpls_stack()?;
            self.not(b0);
            b0
        } else {
            match self.linktype {
                DLT_C_HDLC
                | DLT_HDLC
                | DLT_EN10MB
                | DLT_NETANALYZER
                | DLT_NETANALYZER_TRANSPARENT
                | DLT_DSA_TAG_BRCM
                | DLT_DSA_TAG_DSA => self.gen_linktype(ETHERTYPE_MPLS)?,
                DLT_PPP => self.gen_linktype(PPP_MPLS_UCAST)?,
                _ => return self.fail_kw_on_dlt("mpls"),
            }
        };
        if let Some(label) = label {
            self.assert_maxval("MPLS label", label, 0xfffff)?;
            let b1 = self.gen_mcmp(OffRel::LinkPl, 0, BPF_W, label << 12, 0xffff_f000)?;
            let b1 = self.and(b0, b1);
            b0 = b1;
        }
        self.off_nl_nosnap = self.off_nl_nosnap.wrapping_add(4);
        self.off_nl = self.off_nl.wrapping_add(4);
        self.label_stack_depth += 1;
        Ok(b0)
    }

    /// A PPPoE session packet, with the session `sess` when given. The
    /// rest of the filter looks at the PPP header after the PPPoE header.
    /// gencode.c, gen_pppoes.
    fn gen_pppoes_internal(&mut self, sess: Option<u32>) -> R<usize> {
        let mut b0 = self.gen_linktype(ETHERTYPE_PPPOES)?;
        if let Some(sess) = sess {
            self.assert_maxval("PPPoE session number", sess, 0xffff)?;
            // The session number is the halfword after the version, the
            // type and the code.
            let b1 = self.gen_cmp(OffRel::LinkPl, 2, BPF_H, sess)?;
            let b1 = self.and(b0, b1);
            b0 = b1;
        }
        // The PPP header follows the 6 bytes of the PPPoE header.
        let linkhdr = AbsOffset {
            is_variable: self.off_linkpl.is_variable,
            constant_part: self
                .off_linkpl
                .constant_part
                .wrapping_add(self.off_nl)
                .wrapping_add(6),
            reg: self.off_linkpl.reg,
        };
        self.push_linkhdr(DLT_PPP, linkhdr);
        self.off_linktype = self.off_linkhdr;
        self.off_linkpl.constant_part = self.off_linkhdr.constant_part.wrapping_add(2);
        self.off_nl = 0;
        self.off_nl_nosnap = 0;
        Ok(b0)
    }

    /// A number field of the pflog header. gencode.c, gen_pf_rnr,
    /// gen_pf_srnr, gen_pf_reason and gen_pf_action, which differ only in
    /// the field.
    fn gen_pf_field(&mut self, what: &str, offset: u32, size: u16, v: i32) -> R<usize> {
        self.assert_pflog(what)?;
        self.gen_cmp(OffRel::LinkHdr, offset, size, v as u32)
    }

    /// The start of a name field of the pflog header, the interface or
    /// the ruleset. gencode.c, gen_pf_ifname and gen_pf_ruleset.
    fn gen_pf_name(&mut self, name: &str, what: &str, offset: u32) -> R<usize> {
        self.assert_pflog(what)?;
        if name.len() >= PFLOG_NAME_SIZE {
            let message = if what == "ifname" {
                format!(
                    "ifname interface names can only be {} characters",
                    PFLOG_NAME_SIZE - 1
                )
            } else {
                format!(
                    "ruleset names can only be {} characters",
                    PFLOG_NAME_SIZE - 1
                )
            };
            return Err(self.bpf_error(message));
        }
        self.gen_bcmp(OffRel::LinkHdr, offset, name.as_bytes())
    }

    /// A MAC-8 address, `$XX`. gencode.c, gen_acode.
    fn gen_acode_internal(&mut self, s: &str, q: Qual) -> R<usize> {
        // An 802.11 direction never applies to a MAC-8 address.
        self.assert_nonwlan_dqual(q.dir)?;
        if !matches!(q.addr, Q_HOST | Q_DEFAULT) {
            return self.invalid_qual(&tqkw(q.addr), "$XX");
        }
        if q.proto != Q_LINK {
            let message = "'link' is the only valid proto qualifier for 'host $XX'";
            return Err(self.bpf_error(message));
        }
        // The scanner gives only addresses that parse.
        let Some(addr) = atoan(s) else {
            return Err(self.bpf_error(format!("invalid MAC-8 address '{s}'")));
        };
        self.gen_mac8host(addr, q.dir, "link host $XX")
    }

    /// A check of the bits `k` in the byte at `offset` of the link-layer
    /// header, as gen_wlanhostop builds it.
    fn gen_linkhdr_jset(&mut self, offset: u32, k: u32) -> R<usize> {
        self.gen_byte_jset(OffRel::LinkHdr, offset, k)
    }

    /// A check of the bits `k` in the byte at `offset`. gencode.c, gen_set.
    fn gen_byte_jset(&mut self, offrel: OffRel, offset: u32, k: u32) -> R<usize> {
        let s = self.gen_load_a(offrel, offset, BPF_B)?;
        let b = self.new_block(jmp(BPF_JSET));
        self.ic.blocks[b].k = k;
        self.ic.blocks[b].stmts = Some(s);
        Ok(b)
    }

    /// Matches frames that are neither control frames nor CTS and ACK
    /// frames, the frames with a second address. gencode.c,
    /// gen_wlanhostop, the cases Q_ADDR2 and Q_TA.
    fn gen_wlan_has_addr2(&mut self) -> R<usize> {
        let b0 = self.gen_mcmp(
            OffRel::LinkHdr,
            0,
            BPF_B,
            IEEE80211_FC0_TYPE_CTL,
            IEEE80211_FC0_TYPE_MASK,
        )?;
        self.not(b0);
        let b1 = self.gen_mcmp(
            OffRel::LinkHdr,
            0,
            BPF_B,
            IEEE80211_FC0_SUBTYPE_CTS,
            IEEE80211_FC0_SUBTYPE_MASK,
        )?;
        self.not(b1);
        let b2 = self.gen_mcmp(
            OffRel::LinkHdr,
            0,
            BPF_B,
            IEEE80211_FC0_SUBTYPE_ACK,
            IEEE80211_FC0_SUBTYPE_MASK,
        )?;
        self.not(b2);
        let b2 = self.and(b1, b2);
        Ok(self.or(b0, b2))
    }

    /// The first part of the source or the destination of gen_wlanhostop.
    /// With the first direction bit set the address is at `with_bit`, else
    /// at `without_bit`.
    fn gen_wlan_dir_addr(&mut self, m: MacMatch, with_bit: u32, without_bit: u32) -> R<usize> {
        let b1 = self.gen_linkhdr_jset(1, 0x01)?;
        let b0 = self.gen_mac_match(m, with_bit)?;
        let b0 = self.and(b1, b0);
        let b2 = self.gen_linkhdr_jset(1, 0x01)?;
        self.not(b2);
        let b1 = self.gen_mac_match(m, without_bit)?;
        let b1 = self.and(b2, b1);
        Ok(self.or(b1, b0))
    }

    /// A MAC address in an 802.11 header, where the place of the source and
    /// the destination depends on the type of the frame and on the
    /// direction bits. gencode.c, gen_wlanhostop.
    fn gen_wlanhostop(&mut self, e: [u8; 6], dir: u8) -> R<usize> {
        match dir {
            Q_SRC => {
                let b0 = self.gen_wlan_dir_addr(MacMatch::Host(e), 24, 16)?;
                let b1 = self.gen_linkhdr_jset(1, 0x02)?;
                let b0 = self.and(b1, b0);
                let b2 = self.gen_linkhdr_jset(1, 0x02)?;
                self.not(b2);
                let b1 = self.gen_bcmp(OffRel::LinkHdr, 10, &e)?;
                let b1 = self.and(b2, b1);
                let b0 = self.or(b1, b0);
                self.gen_wlan_frame_type(MacMatch::Host(e), b0, 10)
            }
            Q_DST => {
                let b0 = self.gen_wlan_dir_addr(MacMatch::Host(e), 16, 4)?;
                self.gen_wlan_frame_type(MacMatch::Host(e), b0, 4)
            }
            Q_AND | Q_DEFAULT | Q_OR => {
                let b0 = self.gen_wlanhostop(e, Q_SRC)?;
                let b1 = self.gen_wlanhostop(e, Q_DST)?;
                Ok(if dir == Q_AND {
                    self.and(b0, b1)
                } else {
                    self.or(b0, b1)
                })
            }
            Q_ADDR1 => self.gen_bcmp(OffRel::LinkHdr, 4, &e),
            Q_ADDR2 => {
                let b2 = self.gen_wlan_has_addr2()?;
                let b1 = self.gen_bcmp(OffRel::LinkHdr, 10, &e)?;
                Ok(self.and(b2, b1))
            }
            Q_ADDR3 => {
                let b0 = self.gen_mcmp(
                    OffRel::LinkHdr,
                    0,
                    BPF_B,
                    IEEE80211_FC0_TYPE_CTL,
                    IEEE80211_FC0_TYPE_MASK,
                )?;
                self.not(b0);
                let b1 = self.gen_bcmp(OffRel::LinkHdr, 16, &e)?;
                Ok(self.and(b0, b1))
            }
            Q_ADDR4 => {
                let b0 = self.gen_mcmp(
                    OffRel::LinkHdr,
                    1,
                    BPF_B,
                    IEEE80211_FC1_DIR_DSTODS,
                    IEEE80211_FC1_DIR_MASK,
                )?;
                let b1 = self.gen_bcmp(OffRel::LinkHdr, 24, &e)?;
                Ok(self.and(b0, b1))
            }
            Q_RA => {
                let b1 = self.gen_linkhdr_jset(0, 0x08)?;
                let b0 = self.gen_bcmp(OffRel::LinkHdr, 4, &e)?;
                Ok(self.and(b1, b0))
            }
            Q_TA => {
                let b2 = self.gen_wlan_has_addr2()?;
                let b1 = self.gen_linkhdr_jset(0, 0x08)?;
                let b2 = self.and(b1, b2);
                let b1 = self.gen_bcmp(OffRel::LinkHdr, 10, &e)?;
                Ok(self.and(b2, b1))
            }
            _ => self.func_var_int("gen_wlanhostop", "dir", dir.into()),
        }
    }

    /// The end of the source and the destination of gen_wlanhostop. Data
    /// frames have the address as found in `b0`, other frames that are not
    /// control frames have it at `other`.
    fn gen_wlan_frame_type(&mut self, m: MacMatch, b0: usize, other: u32) -> R<usize> {
        let b1 = self.gen_linkhdr_jset(0, 0x08)?;
        let b0 = self.and(b1, b0);
        let b2 = self.gen_linkhdr_jset(0, 0x08)?;
        self.not(b2);
        let b1 = self.gen_mac_match(m, other)?;
        let b1 = self.and(b2, b1);
        let b0 = self.or(b1, b0);
        let b1 = self.gen_linkhdr_jset(0, 0x04)?;
        self.not(b1);
        Ok(self.and(b1, b0))
    }

    /// A port, or a range of ports when `first` and `last` differ, at `off`
    /// in the transport header. gencode.c, gen_portatom, gen_portatom6,
    /// gen_portrangeatom and gen_portrangeatom6.
    fn gen_portatom(&mut self, tran: OffRel, off: u32, first: u32, last: u32) -> R<usize> {
        if first == last {
            return self.gen_cmp(tran, off, BPF_H, first);
        }
        // gen_cmp_ge and gen_cmp_le.
        let b1 = self.gen_ncmp(
            tran,
            off,
            BPF_H,
            0xffff_ffff,
            BPF_JGE,
            false,
            first.min(last),
        )?;
        let b2 = self.gen_ncmp(
            tran,
            off,
            BPF_H,
            0xffff_ffff,
            BPF_JGT,
            true,
            first.max(last),
        )?;
        Ok(self.and(b1, b2))
    }

    /// The ports of TCP, UDP or SCTP, or of any of the three without a
    /// protocol, over IPv4 or IPv6. `what` names the keyword for the error
    /// on an 802.11 direction. gencode.c, gen_port, gen_port6,
    /// gen_portrange, gen_portrange6, gen_port_common and gen_port6_common.
    fn gen_port(
        &mut self,
        first: u32,
        last: u32,
        ip_proto: Option<u32>,
        dir: u8,
        what: &str,
        v6: bool,
    ) -> R<usize> {
        let tran = if v6 {
            OffRel::TranIpv6
        } else {
            OffRel::TranIpv4
        };
        let b1 = match dir {
            Q_SRC => self.gen_portatom(tran, 0, first, last)?,
            Q_DST => self.gen_portatom(tran, 2, first, last)?,
            Q_AND | Q_DEFAULT | Q_OR => {
                let tmp = self.gen_portatom(tran, 0, first, last)?;
                let b1 = self.gen_portatom(tran, 2, first, last)?;
                if dir == Q_AND {
                    self.and(tmp, b1)
                } else {
                    self.or(tmp, b1)
                }
            }
            _ => return self.invalid_qual(&dqkw(dir), what),
        };
        // The protocol field of IPv4 or the next header of IPv6. The three
        // protocols have the ports at the same offsets, so the ports are
        // checked once.
        let proto_off = if v6 { 6 } else { 9 };
        let tmp = match ip_proto {
            Some(p) => self.gen_cmp(OffRel::LinkPl, proto_off, BPF_B, p)?,
            None => {
                let tmp = self.gen_cmp(OffRel::LinkPl, proto_off, BPF_B, IPPROTO_SCTP)?;
                let b = self.gen_cmp(OffRel::LinkPl, proto_off, BPF_B, IPPROTO_UDP)?;
                let tmp = self.or(b, tmp);
                let b = self.gen_cmp(OffRel::LinkPl, proto_off, BPF_B, IPPROTO_TCP)?;
                self.or(b, tmp)
            }
        };
        let b1 = if v6 {
            self.and(tmp, b1)
        } else {
            // Only the first fragment has the ports.
            let b0 = self.gen_ipfrag()?;
            let b0 = self.and(tmp, b0);
            self.and(b0, b1)
        };
        let b0 = self.gen_linktype(if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IP })?;
        Ok(self.and(b0, b1))
    }

    /// The ports over IPv4 or over IPv6.
    fn gen_port_both(
        &mut self,
        first: u32,
        last: u32,
        ip_proto: Option<u32>,
        dir: u8,
        what: &str,
    ) -> R<usize> {
        let b = self.gen_port(first, last, ip_proto, dir, what, false)?;
        let b6 = self.gen_port(first, last, ip_proto, dir, what, true)?;
        Ok(self.or(b6, b))
    }

    /// A DECnet host in the routing header. gencode.c, gen_dnhostop.
    fn gen_dnhostop(&mut self, addr: u16, dir: u8) -> R<usize> {
        let (offset_sh, offset_lh) = match dir {
            Q_DST => (1, 7),
            Q_SRC => (3, 15),
            Q_AND | Q_DEFAULT | Q_OR => {
                let b0 = self.gen_dnhostop(addr, Q_SRC)?;
                let b1 = self.gen_dnhostop(addr, Q_DST)?;
                return Ok(if dir == Q_AND {
                    self.and(b0, b1)
                } else {
                    self.or(b0, b1)
                });
            }
            _ => return self.func_var_str("gen_dnhostop", "dir", &dqkw(dir)),
        };
        // The address is little-endian in the packet.
        let addr = u32::from(addr.swap_bytes());
        // Long header with padding, then without, then short header with
        // padding and without. The destination of a short header follows
        // the length and the flags close enough for one 32-bit load.
        let tmp = self.gen_mcmp(OffRel::LinkPl, 2, BPF_H, 0x8106, 0xff07)?;
        let b1 = self.gen_cmp(OffRel::LinkPl, 2 + 1 + offset_lh, BPF_H, addr)?;
        let b1 = self.and(tmp, b1);
        let tmp = self.gen_mcmp(OffRel::LinkPl, 2, BPF_B, 0x06, 0x07)?;
        let b2 = self.gen_cmp(OffRel::LinkPl, 2 + offset_lh, BPF_H, addr)?;
        let b2 = self.and(tmp, b2);
        let b1 = self.or(b2, b1);
        let b2 = if dir == Q_DST {
            self.gen_mcmp(OffRel::LinkPl, 2, BPF_W, 0x8102_0000 | addr, 0xff07_ffff)?
        } else {
            let tmp = self.gen_mcmp(OffRel::LinkPl, 2, BPF_H, 0x8102, 0xff07)?;
            let b2 = self.gen_cmp(OffRel::LinkPl, 2 + 1 + offset_sh, BPF_H, addr)?;
            self.and(tmp, b2)
        };
        let b1 = self.or(b2, b1);
        let b2 = if dir == Q_DST {
            self.gen_mcmp(
                OffRel::LinkPl,
                2,
                BPF_W,
                0x0200_0000 | addr << 8,
                0x07ff_ff00,
            )?
        } else {
            let tmp = self.gen_mcmp(OffRel::LinkPl, 2, BPF_B, 0x02, 0x07)?;
            let b2 = self.gen_cmp(OffRel::LinkPl, 2 + offset_sh, BPF_H, addr)?;
            self.and(tmp, b2)
        };
        Ok(self.or(b2, b1))
    }

    /// `decnet host area.node`. gencode.c, gen_dnhost.
    fn gen_dnhost(&mut self, s: Option<&str>, v: u32, q: Qual) -> R<usize> {
        self.assert_nonwlan_dqual(q.dir)?;
        if q.addr != Q_DEFAULT && q.addr != Q_HOST {
            return self.invalid_qual("decnet", &tqkw(q.addr));
        }
        let Some(s) = s else {
            return Err(self.bpf_error(format!("invalid DECnet address '{v}'")));
        };
        let Some(addr) = atodn(s) else {
            return Err(self.bpf_error(format!("invalid DECnet address '{s}'")));
        };
        let b0 = self.gen_linktype(ETHERTYPE_DN)?;
        let b1 = self.gen_dnhostop(addr, q.dir)?;
        Ok(self.and(b0, b1))
    }

    /// IPv4 hosts or networks, any of them, or none of them with `not`.
    /// `context` names the primitive in the error for a wrong protocol.
    /// gencode.c, gen_host.
    fn gen_host(
        &mut self,
        hosts: &[(u32, u32)],
        proto: u8,
        dir: u8,
        not: bool,
        context: &str,
    ) -> R<usize> {
        // The check of gen_hostop may be left out below.
        self.assert_nonwlan_dqual(dir)?;
        let (ll_proto, src_off, dst_off) = match proto {
            Q_DEFAULT => {
                let b0 = self.gen_host(hosts, Q_IP, dir, not, context)?;
                // Under MPLS only IP can follow the labels.
                if self.label_stack_depth == 0 {
                    let b1 = self.gen_host(hosts, Q_ARP, dir, not, context)?;
                    let b1 = self.or(b0, b1);
                    let b0 = self.gen_host(hosts, Q_RARP, dir, not, context)?;
                    return Ok(self.or(b1, b0));
                }
                return Ok(b0);
            }
            Q_IP => (ETHERTYPE_IP, 12, 16),
            Q_RARP => (ETHERTYPE_REVARP, 14, 24),
            Q_ARP => (ETHERTYPE_ARP, 14, 24),
            _ => return self.invalid_qual(&pqkw(proto), context),
        };
        let b0 = self.gen_linktype(ll_proto)?;
        // A link-layer type without ARP leaves the hosts out, and on PFLOG
        // they would add the computation of the variable header for nothing.
        if self.ic.blocks[b0].meaning == Meaning::False {
            return Ok(b0);
        }
        let mut b1 = self.gen_false();
        for &(addr, mask) in hosts {
            let host = self.gen_hostop(addr, mask, dir, src_off, dst_off)?;
            b1 = self.or(b1, host);
        }
        if not {
            self.not(b1);
        }
        Ok(self.and(b0, b1))
    }

    /// IPv6 hosts or networks, any of them, or none of them with `not`.
    /// gencode.c, gen_host6.
    fn gen_host6(
        &mut self,
        hosts: &[([u32; 4], [u32; 4])],
        proto: u8,
        dir: u8,
        not: bool,
        context: &str,
    ) -> R<usize> {
        self.assert_nonwlan_dqual(dir)?;
        if proto != Q_DEFAULT && proto != Q_IPV6 {
            return self.invalid_qual(&pqkw(proto), context);
        }
        let linkproto = self.gen_linktype(ETHERTYPE_IPV6)?;
        let mut host = self.gen_false();
        for &(addr, mask) in hosts {
            let b = self.gen_hostop6(addr, mask, dir)?;
            host = self.or(host, b);
        }
        if not {
            self.not(host);
        }
        Ok(self.and(linkproto, host))
    }

    /// The hosts of a name, its IPv4 addresses in order and then its IPv6
    /// addresses in order. gencode.c, gen_host46_byname.
    fn gen_host46_byname(
        &mut self,
        name: &str,
        proto4: u8,
        proto6: u8,
        dir: u8,
        not: bool,
    ) -> R<usize> {
        const CONTEXT: &str = "host <Internet hostname>";
        const MAX_PER_AF: usize = 100;
        let Some(addrs) = self.names.addrinfo(name) else {
            return Err(self.bpf_error(format!("unknown host '{name}'")));
        };
        let mut ret = None;
        if proto4 != Q_IPV6 {
            let mut hosts: Vec<_> = addrs
                .iter()
                .filter_map(|a| match a {
                    IpAddr::V4(a) => Some(u32::from(*a)),
                    IpAddr::V6(_) => None,
                })
                .collect();
            if hosts.len() > MAX_PER_AF {
                let message = format!("More than {MAX_PER_AF} IPv4 addresses per name");
                return Err(self.bpf_error(message));
            }
            hosts.sort_unstable();
            if !hosts.is_empty() {
                let hosts: Vec<_> = hosts.into_iter().map(|a| (a, u32::MAX)).collect();
                ret = Some(self.gen_host(&hosts, proto4, dir, not, CONTEXT)?);
            }
        }
        if !matches!(proto6, Q_ARP | Q_IP | Q_RARP) {
            let mut hosts: Vec<_> = addrs
                .iter()
                .filter_map(|a| match a {
                    IpAddr::V6(a) => Some(u128::from(*a)),
                    IpAddr::V4(_) => None,
                })
                .collect();
            if hosts.len() > MAX_PER_AF {
                let message = format!("More than {MAX_PER_AF} IPv6 addresses per name");
                return Err(self.bpf_error(message));
            }
            hosts.sort_unstable();
            if !hosts.is_empty() {
                let hosts: Vec<_> = hosts
                    .into_iter()
                    .map(|a| (ipv6_words(a), [u32::MAX; 4]))
                    .collect();
                let hosts6 = self.gen_host6(&hosts, proto6, dir, not, CONTEXT)?;
                ret = Some(match ret {
                    Some(ret) => self.or(ret, hosts6),
                    None => hosts6,
                });
            }
        }
        match ret {
            Some(ret) => Ok(ret),
            None => {
                let family = if proto4 == Q_DEFAULT {
                    ""
                } else {
                    " for specified address family"
                };
                Err(self.bpf_error(format!("unknown host '{name}'{family}")))
            }
        }
    }

    /// A packet that goes through the host `name` as a router, with its
    /// MAC address and none of its IPv4 addresses. gencode.c, gen_gateway.
    fn gen_gateway(&mut self, name: &str, proto: u8) -> R<usize> {
        if !matches!(proto, Q_DEFAULT | Q_IP | Q_ARP | Q_RARP) {
            return self.invalid_qual(&pqkw(proto), "gateway");
        }
        if self.label_stack_depth > 0 {
            return Err(self.bpf_error("'gateway' cannot be used within MPLS"));
        }
        if self.is_encap {
            return Err(self.bpf_error("'gateway' cannot be used within VXLAN or Geneve"));
        }
        let b0 = self.gen_mac48host_byname(name, Q_OR, "gateway")?;
        // The IPv6 addresses of the name are left out, `gateway` is
        // documented for IPv4 only.
        let b1 = self.gen_host46_byname(name, proto, Q_IP, Q_OR, true)?;
        Ok(self.and(b0, b1))
    }

    /// gencode.c, gen_ncode.
    fn gen_ncode_internal(&mut self, s: Option<&str>, v: u32, q: Qual) -> R<usize> {
        if q.proto == Q_DECNET {
            return self.gen_dnhost(s, v, q);
        }
        let proto = q.proto;
        let dir = q.dir;
        let (v, vlen, idstr) = match s {
            None => (v, 32, v.to_string()),
            Some(s) => match atoin(s) {
                Some((v, vlen)) => (v, vlen, s.to_string()),
                None => return Err(self.bpf_error(format!("invalid IPv4 address '{s}'"))),
            },
        };
        match q.addr {
            Q_DEFAULT | Q_HOST | Q_NET => {
                if proto == Q_LINK {
                    let message = format!("illegal link-layer address '{idstr}'");
                    return Err(self.bpf_error(message));
                }
                let (mut v, mut mask) = (v, 0xffff_ffffu32);
                if s.is_none() && q.addr == Q_NET {
                    // A network number without dots, such as 10 or 172.16
                    // given as one number. It gives its own mask.
                    while v != 0 && v & 0xff00_0000 == 0 {
                        v <<= 8;
                        mask <<= 8;
                    }
                } else {
                    // The C code shifts a 32-bit value by 32 - vlen, and the
                    // hosts of the tests take the count modulo 32.
                    let shift = 32u32.wrapping_sub(vlen);
                    v = v.wrapping_shl(shift);
                    mask = mask.wrapping_shl(shift);
                }
                let context = if q.addr == Q_NET {
                    "net <IPv4 address>"
                } else {
                    "host <IPv4 address>"
                };
                self.gen_host(&[(v, mask)], proto, dir, false, context)
            }
            // `portrange N` is the same as `port N`.
            Q_PORT | Q_PORTRANGE => {
                let ip_proto = self.port_pq_to_ipproto(proto, &tqkw(q.addr))?;
                self.assert_maxval("port number", v, 65535)?;
                self.gen_port_both(v, v, ip_proto, dir, &tqkw(q.addr))
            }
            Q_PROTO => self.gen_proto(v, proto),
            Q_PROTOCHAIN => self.gen_protochain(v, proto),
            Q_UNDEF => Err(self.bpf_error("syntax error in filter expression")),
            _ => self.invalid_qual(&tqkw(q.addr), &idstr),
        }
    }

    /// gencode.c, assert_pflog.
    fn assert_pflog(&mut self, kw: &str) -> R<()> {
        if self.linktype != DLT_PFLOG {
            return Err(self.bpf_error(format!("'{kw}' supported only on PFLOG linktype")));
        }
        Ok(())
    }

    /// gencode.c, assert_atm. init_linktype sets all the offsets of
    /// SunATM or none, the C code checks them anyway.
    fn assert_atm(&mut self, kw: &str) -> R<()> {
        let offsets = [self.off_vpi, self.off_vci, self.off_proto, self.off_payload];
        if self.linktype != DLT_SUNATM || !self.is_atm || offsets.contains(&OFFSET_NOT_SET) {
            return Err(self.bpf_error(format!("'{kw}' supported only on SUNATM")));
        }
        Ok(())
    }

    /// gencode.c, assert_ss7.
    fn assert_ss7(&mut self, kw: &str) -> R<()> {
        let offsets = [self.off_sio, self.off_opc, self.off_dpc, self.off_sls];
        if matches!(self.linktype, DLT_MTP2 | DLT_ERF | DLT_MTP2_WITH_PHDR)
            && !offsets.contains(&OFFSET_NOT_SET)
        {
            return Ok(());
        }
        Err(self.bpf_error(format!("'{kw}' supported only on SS7")))
    }

    /// Checks a direction that only 802.11 addresses can have. gencode.c,
    /// assert_nonwlan_dqual.
    fn assert_nonwlan_dqual(&mut self, dir: u8) -> R<()> {
        match dir {
            Q_SRC | Q_DST | Q_AND | Q_DEFAULT | Q_OR => Ok(()),
            _ => {
                let message = format!("'{}' is valid for 802.11 syntax only", dqkw(dir));
                Err(self.bpf_error(message))
            }
        }
    }

    /// gencode.c, fail_kw_on_dlt.
    fn fail_kw_on_dlt<T>(&mut self, kw: &str) -> R<T> {
        let dlt = pcapint_datalink_val_to_string(self.linktype);
        Err(self.bpf_error(format!("'{kw}' not supported on {dlt}")))
    }

    /// The error of a keyword that needs the Linux extensions of BPF, which
    /// only a live capture on Linux has. gencode.c,
    /// require_basic_bpf_extensions.
    fn require_basic_bpf_extensions(&mut self, kw: &str) -> R<()> {
        // gencode.c, gen_ifindex and gen_inbound_outbound: other systems
        // fail with fail_kw_on_dlt.
        if !self.handle.linux {
            return self.fail_kw_on_dlt(kw);
        }
        if self.handle.bpf_codegen_flags & BPF_SPECIAL_BASIC_HANDLING != 0 {
            return Ok(());
        }
        let dlt = pcapint_datalink_val_to_string(self.linktype);
        Err(self.bpf_error(format!("not a live capture, '{kw}' not supported on {dlt}")))
    }

    /// gencode.c, ERRSTR_INVALID_QUAL.
    fn invalid_qual<T>(&mut self, qual: &str, what: &str) -> R<T> {
        Err(self.bpf_error(format!("'{qual}' is not a valid qualifier for '{what}'")))
    }

    /// The error of a check that the C code expects to be unreachable.
    /// gencode.c, ERRSTR_FUNC_VAR_INT.
    fn func_var_int<T>(&mut self, func: &str, var: &str, value: i32) -> R<T> {
        Err(self.bpf_error(format!("internal error in {func}(): {var} == {value}")))
    }

    /// The same for a string. gencode.c, ERRSTR_FUNC_VAR_STR.
    fn func_var_str<T>(&mut self, func: &str, var: &str, value: &str) -> R<T> {
        Err(self.bpf_error(format!("internal error in {func}(): {var} == '{value}'")))
    }

    /// gencode.c, assert_maxval.
    fn assert_maxval(&mut self, name: &str, val: u32, maxval: u32) -> R<()> {
        if val > maxval {
            let message = format!("{name} {val} greater than maximum {maxval}");
            return Err(self.bpf_error(message));
        }
        Ok(())
    }

    /// The IP protocol of a protocol qualifier. gencode.c, pq_to_ipproto.
    fn pq_to_ipproto(&mut self, proto: u8) -> R<u32> {
        Ok(match proto {
            Q_AH => IPPROTO_AH,
            Q_CARP => IPPROTO_CARP,
            Q_ESP => IPPROTO_ESP,
            Q_ICMP => IPPROTO_ICMP,
            Q_ICMPV6 => IPPROTO_ICMPV6,
            Q_IGMP => IPPROTO_IGMP,
            Q_IGRP => IPPROTO_IGRP,
            Q_PIM => IPPROTO_PIM,
            Q_SCTP => IPPROTO_SCTP,
            Q_TCP => IPPROTO_TCP,
            Q_UDP => IPPROTO_UDP,
            Q_VRRP => IPPROTO_VRRP,
            _ => {
                let message = format!("Proto qualifier '{}' has no IP protocol", pqkw(proto));
                return Err(self.bpf_error(message));
            }
        })
    }

    /// The IP protocol of a `port` or `portrange` qualifier, None for any.
    /// gencode.c, port_pq_to_ipproto.
    fn port_pq_to_ipproto(&mut self, proto: u8, kw: &str) -> R<Option<u32>> {
        match proto {
            Q_UDP => Ok(Some(IPPROTO_UDP)),
            Q_TCP => Ok(Some(IPPROTO_TCP)),
            Q_SCTP => Ok(Some(IPPROTO_SCTP)),
            Q_DEFAULT => Ok(None),
            _ => self.invalid_qual(&pqkw(proto), kw),
        }
    }

    /// The number of a protocol name for the qualifier. The callers check
    /// the qualifiers after. gencode.c, lookup_proto.
    fn lookup_proto(&mut self, name: &str, q: Qual) -> R<u32> {
        let v = match q.proto {
            Q_DEFAULT | Q_IP | Q_IPV6 => nametoproto(name),
            Q_LINK => nametoeproto(name).or_else(|| nametollc(name)),
            Q_ISO => match name {
                "esis" => Some(ISO9542_ESIS),
                "isis" => Some(ISO10589_ISIS),
                "clnp" => Some(ISO8473_CLNP),
                _ => None,
            },
            // `isis proto` takes only numbers.
            _ => None,
        };
        if let Some(v) = v {
            return Ok(v);
        }
        let message = if q.proto == Q_DEFAULT {
            format!("unknown '{}' value '{name}'", tqkw(q.addr))
        } else {
            format!(
                "unknown '{} {}' value '{name}'",
                pqkw(q.proto),
                tqkw(q.addr)
            )
        };
        Err(self.bpf_error(message))
    }

    /// One port of a port range, a number or a service name. gencode.c,
    /// stringtoport.
    fn stringtoport(&mut self, s: &str) -> R<(u32, Option<u32>)> {
        match stoulen(s.as_bytes()) {
            Ok(v) => Ok((v, None)),
            Err(NotANumber::Overflow(message)) => Err(self.bpf_error(message)),
            Err(_) => match nametoport(s) {
                Some(found) => Ok(found),
                None => Err(self.bpf_error(format!("'{s}' is not a valid port"))),
            },
        }
    }

    /// The two ports of `first-last` and their protocol, None when the
    /// ports have different protocols. gencode.c, stringtoportrange.
    fn stringtoportrange(&mut self, s: &str) -> R<(u32, u32, Option<u32>)> {
        let Some((first, second)) = s.split_once('-') else {
            return Err(self.bpf_error(format!("port range '{s}' contains no hyphen")));
        };
        if second.contains('-') {
            return Err(self.bpf_error(format!("port range '{s}' contains more than one hyphen")));
        }
        if first.is_empty() {
            return Err(self.bpf_error(format!("port range '{s}' has no starting port")));
        }
        let (port1, proto1) = self.stringtoport(first)?;
        if second.is_empty() {
            return Err(self.bpf_error(format!("port range '{s}' has no ending port")));
        }
        let (port2, proto2) = self.stringtoport(second)?;
        let proto = if proto1 == proto2 { proto2 } else { None };
        Ok((port1, port2, proto))
    }

    /// The protocol of named ports under a `tcp`, `udp` or `sctp`
    /// qualifier, which must agree with the services file. gencode.c,
    /// gen_scode.
    fn named_port_proto(
        &mut self,
        proto: u8,
        found: Option<u32>,
        what: &str,
        name: &str,
    ) -> R<Option<u32>> {
        let wanted = match proto {
            Q_UDP => IPPROTO_UDP,
            Q_TCP => IPPROTO_TCP,
            Q_SCTP => IPPROTO_SCTP,
            _ => return Ok(found),
        };
        let found_name = match found {
            Some(IPPROTO_TCP) if wanted != IPPROTO_TCP => "tcp",
            Some(IPPROTO_UDP) if wanted != IPPROTO_UDP => "udp",
            Some(IPPROTO_SCTP) if wanted != IPPROTO_SCTP => "sctp",
            _ => return Ok(Some(wanted)),
        };
        Err(self.bpf_error(format!("{what} '{name}' is {found_name}")))
    }

    /// gencode.c, gen_scode.
    fn gen_scode_internal(&mut self, name: &str, q: Qual) -> R<usize> {
        let proto = q.proto;
        let dir = q.dir;
        if proto == Q_DECNET {
            // DECnet has no names of hosts.
            let addr = if q.addr == Q_DEFAULT { Q_HOST } else { q.addr };
            return self.invalid_qual("decnet", &tqkw(addr));
        }
        match q.addr {
            Q_NET => {
                let mut addr = self.names.nametonetaddr(name);
                if addr == 0 {
                    return Err(self.bpf_error(format!("unknown network '{name}'")));
                }
                // A network number of fewer bytes moves to the top.
                let mut mask = 0xffff_ffff_u32;
                while addr != 0 && addr & 0xff00_0000 == 0 {
                    addr <<= 8;
                    mask <<= 8;
                }
                self.gen_host(
                    &[(addr, mask)],
                    proto,
                    dir,
                    false,
                    "net <IPv4 network name>",
                )
            }
            Q_DEFAULT | Q_HOST if proto == Q_LINK => {
                self.gen_mac48host_byname(name, dir, "link host NAME")
            }
            Q_DEFAULT | Q_HOST => self.gen_host46_byname(name, proto, proto, dir, false),
            Q_PORT => {
                self.port_pq_to_ipproto(proto, "port")?;
                let Some((port, found)) = nametoport(name) else {
                    return Err(self.bpf_error(format!("unknown port '{name}'")));
                };
                let ip_proto = self.named_port_proto(proto, found, "port", name)?;
                // The services file gives ports below 65536, the C code
                // checks them again.
                self.gen_port_both(port, port, ip_proto, dir, "port")
            }
            Q_PORTRANGE => {
                self.port_pq_to_ipproto(proto, "portrange")?;
                let (port1, port2, found) = self.stringtoportrange(name)?;
                let ip_proto = self.named_port_proto(proto, found, "port in range", name)?;
                self.assert_maxval("port number", port1, 65535)?;
                self.assert_maxval("port number", port2, 65535)?;
                self.gen_port_both(port1, port2, ip_proto, dir, "portrange")
            }
            Q_GATEWAY => self.gen_gateway(name, proto),
            Q_PROTO => {
                let v = self.lookup_proto(name, q)?;
                self.gen_proto(v, proto)
            }
            Q_PROTOCHAIN => {
                let v = self.lookup_proto(name, q)?;
                self.gen_protochain(v, proto)
            }
            Q_UNDEF => Err(self.bpf_error("syntax error in filter expression")),
            _ => self.invalid_qual(&tqkw(q.addr), name),
        }
    }

    /// An IPv4 network with a mask, `net/len` or `net mask mask`.
    /// gencode.c, gen_mcode.
    fn gen_mcode_internal(
        &mut self,
        s1: &str,
        s2: Option<&str>,
        masklen: u32,
        q: Qual,
    ) -> R<usize> {
        if q.proto == Q_DECNET {
            let addr = if q.addr == Q_DEFAULT { Q_HOST } else { q.addr };
            return self.invalid_qual("decnet", &tqkw(addr));
        }
        let Some((n, nlen)) = atoin(s1) else {
            return Err(self.bpf_error(format!("invalid IPv4 address '{s1}'")));
        };
        // As in gen_ncode, the hosts of the tests take the shift modulo 32.
        let n = n.wrapping_shl(32u32.wrapping_sub(nlen));
        let (m, idstr) = match s2 {
            Some(s2) => {
                let Some((m, mlen)) = atoin(s2) else {
                    return Err(self.bpf_error(format!("invalid IPv4 address '{s2}'")));
                };
                (
                    m.wrapping_shl(32u32.wrapping_sub(mlen)),
                    format!("{s1} mask {s2}"),
                )
            }
            None => {
                self.assert_maxval("netmask length", masklen, 32)?;
                // The C code shifts a 64-bit value, so a length of 0 gives 0.
                let m = (0xffff_ffff_u64 << (32 - masklen)) as u32;
                (m, format!("{s1}/{masklen}"))
            }
        };
        if n & !m != 0 {
            return Err(self.bpf_error(format!("non-network bits set in \"{idstr}\"")));
        }
        match q.addr {
            Q_NET => self.gen_host(&[(n, m)], q.proto, q.dir, false, "net <IPv4 prefix>"),
            _ => self.invalid_qual(&tqkw(q.addr), &idstr),
        }
    }

    /// An IPv6 host, or a network with a mask length. gencode.c,
    /// gen_mcode6.
    fn gen_mcode6_internal(&mut self, s: &str, masklen: u32, q: Qual) -> R<usize> {
        // The scanner gives only numeric addresses, which the C code reads
        // with inet_pton.
        let Ok(addr) = s.parse::<std::net::Ipv6Addr>() else {
            return Err(self.bpf_error(format!("'{s}' is not a valid IPv6 address")));
        };
        if masklen > 128 {
            return Err(self.bpf_error("mask length must be <= 128"));
        }
        let mask = u128::MAX.checked_shl(128 - masklen).unwrap_or(0);
        let addr = ipv6_words(u128::from(addr));
        let mask = ipv6_words(mask);
        if addr.iter().zip(mask).any(|(a, m)| a & !m != 0) {
            let message = format!("non-network bits set in \"{s}/{masklen}\"");
            return Err(self.bpf_error(message));
        }
        match q.addr {
            Q_DEFAULT | Q_HOST | Q_NET => {
                if q.addr != Q_NET && masklen != 128 {
                    return self.invalid_qual("host", &format!("{s}/{masklen}"));
                }
                let context = if q.addr == Q_HOST {
                    "host <IPv6 address>"
                } else {
                    "net <IPv6 prefix>"
                };
                self.gen_host6(&[(addr, mask)], q.proto, q.dir, false, context)
            }
            _ if masklen == 128 => self.invalid_qual(&tqkw(q.addr), s),
            _ => self.invalid_qual(&tqkw(q.addr), &format!("{s}/{masklen}")),
        }
    }
}

/// The IPv6 address and the mask as four words in network order, as
/// gen_mcode6 reads them.
fn ipv6_words(value: u128) -> [u32; 4] {
    [96, 64, 32, 0].map(|shift| (value >> shift) as u32)
}

/// A keyword of a qualifier, or a placeholder for a value without one.
/// gencode.c, qual2kw.
fn qual2kw(kind: &str, id: u32, tokens: &[&str]) -> String {
    match usize::try_from(id).ok().and_then(|i| tokens.get(i)) {
        Some(token) if !token.is_empty() => (*token).to_string(),
        _ => format!("<invalid {kind} {id}>"),
    }
}

/// The keywords of the ATM qualifiers. gencode.c, atmkw.
fn atmkw(id: i32) -> String {
    let kw = match id {
        A_METAC => "metac",
        A_BCC => "bcc",
        A_OAMF4SC => "oamf4sc",
        A_OAMF4EC => "oamf4ec",
        A_SC => "sc",
        A_ILMIC => "ilmic",
        A_OAM => "oam",
        A_OAMF4 => "oamf4",
        A_LANE => "lane",
        A_VPI => "vpi",
        A_VCI => "vci",
        A_CONNECTMSG => "connectmsg",
        A_METACONNECT => "metaconnect",
        _ => return format!("<invalid ATM keyword {}>", id as u32),
    };
    kw.to_string()
}

/// The keywords of the SS7 qualifiers. gencode.c, ss7kw.
fn ss7kw(id: i32) -> String {
    let kw = match id {
        M_FISU => "fisu",
        M_LSSU => "lssu",
        M_MSU => "msu",
        MH_FISU => "hfisu",
        MH_LSSU => "hlssu",
        MH_MSU => "hmsu",
        M_SIO => "sio",
        M_OPC => "opc",
        M_DPC => "dpc",
        M_SLS => "sls",
        MH_SIO => "hsio",
        MH_OPC => "hopc",
        MH_DPC => "hdpc",
        MH_SLS => "hsls",
        _ => return format!("<invalid MTP keyword {}>", id as u32),
    };
    kw.to_string()
}

/// The keywords of the protocol qualifiers. gencode.c, pqkw.
const PQKW: [&str; 40] = [
    "", "link", "ip", "arp", "rarp", "sctp", "tcp", "udp", "icmp", "igmp", "igrp", "atalk",
    "decnet", "lat", "sca", "moprc", "mopdl", "ip6", "icmp6", "ah", "esp", "pim", "vrrp", "aarp",
    "iso", "esis", "isis", "clnp", "stp", "ipx", "netbeui", "l1", "l2", "iih", "snp", "csnp",
    "psnp", "lsp", "radio", "carp",
];

/// The keywords of the direction qualifiers. gencode.c, dqkw.
const DQKW: [&str; 11] = [
    "",
    "src",
    "dst",
    "src or dst",
    "src and dst",
    "addr1",
    "addr2",
    "addr3",
    "addr4",
    "ra",
    "ta",
];

/// The keywords of the type qualifiers. gencode.c, tqkw.
const TQKW: [&str; 8] = [
    "",
    "host",
    "net",
    "port",
    "gateway",
    "proto",
    "protochain",
    "portrange",
];

/// gencode.c, pqkw.
fn pqkw(id: u8) -> String {
    qual2kw("proto", id.into(), &PQKW)
}

/// The same for a value of the parser outside the table, which the C code
/// converts to unsigned.
fn pqkw_int(id: i32) -> String {
    qual2kw("proto", id as u32, &PQKW)
}

/// gencode.c, dqkw.
fn dqkw(id: u8) -> String {
    qual2kw("dir", id.into(), &DQKW)
}

/// gencode.c, tqkw.
fn tqkw(id: u8) -> String {
    qual2kw("type", id.into(), &TQKW)
}

/// What gen_wlanhostop and gen_multicast look for at the addresses of an
/// 802.11 header, a MAC address or the group bit.
#[derive(Clone, Copy)]
enum MacMatch {
    Host([u8; 6]),
    Group,
}

impl Gen for Compiler<'_> {
    type Block = usize;
    type Arth = usize;

    fn error(&mut self) -> &mut Option<String> {
        &mut self.error
    }

    fn finish_parse(&mut self, p: usize) -> Option<()> {
        self.finish_parse_internal(p).ok()
    }

    fn gen_loadi(&mut self, val: u32) -> Option<usize> {
        self.gen_loadi_internal(val).ok()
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
        // A constant is negated now, the same way as the optimizer does.
        if self.is_loadi(a) {
            let k = self.ic.stmts[list].k;
            self.ic.stmts[list].k = 0u32.wrapping_sub(k);
            return Some(a);
        }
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

    fn gen_and(&mut self, b0: usize, b1: usize) -> usize {
        self.and(b0, b1)
    }

    fn gen_or(&mut self, b0: usize, b1: usize) -> usize {
        self.or(b0, b1)
    }

    fn gen_not(&mut self, b: usize) {
        self.not(b);
    }

    fn gen_scode(&mut self, name: &str, q: Qual) -> Option<usize> {
        self.gen_scode_internal(name, q).ok()
    }

    fn gen_ecode(&mut self, s: &str, q: Qual) -> Option<usize> {
        self.gen_ecode_internal(s, q).ok()
    }

    fn gen_acode(&mut self, s: &str, q: Qual) -> Option<usize> {
        self.gen_acode_internal(s, q).ok()
    }

    fn gen_mcode(&mut self, s1: &str, s2: Option<&str>, masklen: u32, q: Qual) -> Option<usize> {
        self.gen_mcode_internal(s1, s2, masklen, q).ok()
    }

    fn gen_mcode6(&mut self, s: &str, masklen: u32, q: Qual) -> Option<usize> {
        self.gen_mcode6_internal(s, masklen, q).ok()
    }

    fn gen_ncode(&mut self, s: Option<&str>, v: u32, q: Qual) -> Option<usize> {
        self.gen_ncode_internal(s, v, q).ok()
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

    fn gen_broadcast(&mut self, proto: i32) -> Option<usize> {
        self.gen_broadcast_internal(proto).ok()
    }

    fn gen_multicast(&mut self, proto: i32) -> Option<usize> {
        self.gen_multicast_internal(proto).ok()
    }

    fn gen_ifindex(&mut self, ifindex: i32) -> Option<usize> {
        self.gen_ifindex_internal(ifindex).ok()
    }

    fn gen_inbound_outbound(&mut self, dir: i32) -> Option<usize> {
        self.gen_inbound_outbound_internal(dir != 0).ok()
    }

    fn gen_llc(&mut self) -> Option<usize> {
        self.gen_llc_internal().ok()
    }

    fn gen_llc_i(&mut self) -> Option<usize> {
        self.gen_llc_i_internal().ok()
    }

    fn gen_llc_s(&mut self) -> Option<usize> {
        self.gen_llc_control(LLC_S_FMT, 0x03).ok()
    }

    fn gen_llc_u(&mut self) -> Option<usize> {
        self.gen_llc_control(LLC_U_FMT, 0x03).ok()
    }

    fn gen_llc_s_subtype(&mut self, subtype: u32) -> Option<usize> {
        self.gen_llc_control(subtype, LLC_S_CMD_MASK).ok()
    }

    fn gen_llc_u_subtype(&mut self, subtype: u32) -> Option<usize> {
        self.gen_llc_control(subtype, LLC_U_CMD_MASK).ok()
    }

    fn gen_vlan(&mut self, vlan_num: u32, has_vlan_tag: bool) -> Option<usize> {
        self.gen_vlan_internal(has_vlan_tag.then_some(vlan_num))
            .ok()
    }

    fn gen_mpls(&mut self, label_num: u32, has_label_num: bool) -> Option<usize> {
        self.gen_mpls_internal(has_label_num.then_some(label_num))
            .ok()
    }

    fn gen_pppoed(&mut self) -> Option<usize> {
        self.gen_linktype(ETHERTYPE_PPPOED).ok()
    }

    fn gen_pppoes(&mut self, sess_num: u32, has_sess_num: bool) -> Option<usize> {
        self.gen_pppoes_internal(has_sess_num.then_some(sess_num))
            .ok()
    }

    fn gen_geneve(&mut self, vni: u32, has_vni: bool) -> Option<usize> {
        self.gen_geneve_internal(has_vni.then_some(vni)).ok()
    }

    fn gen_vxlan(&mut self, vni: u32, has_vni: bool) -> Option<usize> {
        self.gen_vxlan_internal(has_vni.then_some(vni)).ok()
    }

    fn gen_atmfield_code(
        &mut self,
        atmfield: i32,
        jvalue: u32,
        jtype: i32,
        reverse: bool,
    ) -> Option<usize> {
        // The parser gives only the jump codes of BPF.
        let Ok(jtype) = u16::try_from(jtype) else {
            return self.func_var_int("gen_atmfield_code", "jtype", jtype).ok();
        };
        self.gen_atmfield_code_internal(atmfield, jvalue, jtype, reverse)
            .ok()
    }

    fn gen_atmtype_abbrev(&mut self, ty: i32) -> Option<usize> {
        self.gen_atmtype_abbrev_internal(ty).ok()
    }

    fn gen_atmmulti_abbrev(&mut self, ty: i32) -> Option<usize> {
        self.gen_atmmulti_abbrev_internal(ty).ok()
    }

    fn gen_mtp2type_abbrev(&mut self, ty: i32) -> Option<usize> {
        self.gen_mtp2type_abbrev_internal(ty).ok()
    }

    fn gen_mtp3field_code(
        &mut self,
        mtp3field: i32,
        jvalue: u32,
        jtype: i32,
        reverse: bool,
    ) -> Option<usize> {
        // The parser gives only the jump codes of BPF.
        let Ok(jtype) = u16::try_from(jtype) else {
            return self.func_var_int("gen_mtp3field_code", "jtype", jtype).ok();
        };
        self.gen_mtp3field_code_internal(mtp3field, jvalue, jtype, reverse)
            .ok()
    }

    fn gen_pf_ifname(&mut self, ifname: &str) -> Option<usize> {
        self.gen_pf_name(ifname, "ifname", PFLOG_IFNAME).ok()
    }

    fn gen_pf_rnr(&mut self, rnr: i32) -> Option<usize> {
        self.gen_pf_field("rnr", PFLOG_RULENR, BPF_W, rnr).ok()
    }

    fn gen_pf_srnr(&mut self, srnr: i32) -> Option<usize> {
        self.gen_pf_field("srnr", PFLOG_SUBRULENR, BPF_W, srnr).ok()
    }

    fn gen_pf_ruleset(&mut self, ruleset: &str) -> Option<usize> {
        self.gen_pf_name(ruleset, "ruleset", PFLOG_RULESET).ok()
    }

    fn gen_pf_reason(&mut self, reason: i32) -> Option<usize> {
        self.gen_pf_field("reason", PFLOG_REASON, BPF_B, reason)
            .ok()
    }

    fn gen_pf_action(&mut self, action: i32) -> Option<usize> {
        self.gen_pf_field("action", PFLOG_ACTION, BPF_B, action)
            .ok()
    }

    fn gen_p80211_type(&mut self, ty: u32, mask: u32) -> Option<usize> {
        self.check_802_11("type/subtype").ok()?;
        self.gen_mcmp(OffRel::LinkHdr, 0, BPF_B, ty, mask).ok()
    }

    fn gen_p80211_fcdir(&mut self, fcdir: u32) -> Option<usize> {
        self.check_802_11("dir").ok()?;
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
    ("A_VPI", A_VPI),
    ("A_VCI", A_VCI),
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

// The offsets of the fields of `struct pfloghdr` in pflog.h, and the size of
// its `ifname` and `ruleset` fields.
const PFLOG_ACTION: u32 = 2;
const PFLOG_REASON: u32 = 3;
const PFLOG_IFNAME: u32 = 4;
const PFLOG_RULESET: u32 = 20;
const PFLOG_RULENR: u32 = 36;
const PFLOG_SUBRULENR: u32 = 40;
const PFLOG_DIR: u32 = 60;
const PFLOG_NAME_SIZE: usize = 16;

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
        for (name, value) in [
            ("IEEE80211_FC1_DIR_MASK", IEEE80211_FC1_DIR_MASK),
            ("IEEE80211_FC1_DIR_DSTODS", IEEE80211_FC1_DIR_DSTODS),
            ("IEEE80211_FC0_TYPE_MASK", IEEE80211_FC0_TYPE_MASK),
            ("IEEE80211_FC0_TYPE_CTL", IEEE80211_FC0_TYPE_CTL),
            ("IEEE80211_FC0_TYPE_DATA", IEEE80211_FC0_TYPE_DATA),
            ("IEEE80211_FC0_SUBTYPE_MASK", IEEE80211_FC0_SUBTYPE_MASK),
            ("IEEE80211_FC0_SUBTYPE_CTS", IEEE80211_FC0_SUBTYPE_CTS),
            ("IEEE80211_FC0_SUBTYPE_ACK", IEEE80211_FC0_SUBTYPE_ACK),
        ] {
            assert_eq!(ieee80211.get(name), Some(&i64::from(value)), "{name}");
        }
    }

    /// Compares the keywords of the qualifiers with pqkw, dqkw and tqkw of
    /// gencode.c in libpcap 1.11.1.
    #[test]
    fn qualifier_keywords_match_libpcap() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(root.join("../../upstream-libpcap/gencode.c"))
            .expect("gencode.c");
        let header = defines(&["gencode.h"]);
        for (func, table) in [
            ("pqkw", &PQKW[..]),
            ("dqkw", &DQKW[..]),
            ("tqkw", &TQKW[..]),
        ] {
            let body = text
                .split(&format!("\n{func}(const unsigned id)\n"))
                .nth(1)
                .expect(func);
            let body = body.split("return qual2kw").next().expect(func);
            let mut found = vec![""; table.len()];
            for line in body.lines() {
                let Some((name, keyword)) = line.trim().split_once("] = \"") else {
                    continue;
                };
                let name = name.trim_start_matches('[');
                let index = usize::try_from(header[name]).expect(name);
                found[index] = keyword.trim_end_matches("\",");
            }
            assert_eq!(found, table, "{func}");
        }
    }

    /// Compares atmkw and ss7kw with gencode.c in libpcap 1.11.1.
    #[test]
    fn atm_and_ss7_keywords_match_libpcap() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(root.join("../../upstream-libpcap/gencode.c"))
            .expect("gencode.c");
        let header = defines(&["gencode.h"]);
        for (func, kw, kind) in [
            ("atmkw", atmkw as fn(i32) -> String, "ATM"),
            ("ss7kw", ss7kw, "MTP"),
        ] {
            let body = text
                .split(&format!("\n{func}(const unsigned id)\n"))
                .nth(1)
                .expect(func);
            let body = body.split("return qual2kw").next().expect(func);
            let mut known = Vec::new();
            for line in body.lines() {
                let Some((name, keyword)) = line.trim().split_once("] = \"") else {
                    continue;
                };
                let id = i32::try_from(header[name.trim_start_matches('[')]).expect(name);
                assert_eq!(kw(id), keyword.trim_end_matches("\","), "{func} {name}");
                known.push(id);
            }
            assert!(known.len() >= 13, "{func}");
            let other = (0..100).find(|id| !known.contains(id)).expect("a free id");
            assert_eq!(kw(other), format!("<invalid {kind} keyword {other}>"));
        }
    }

    /// Computes the offsets of the fields of `struct pfloghdr` from pflog.h.
    #[test]
    fn pflog_offsets_match_the_header_of_libpcap() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream-libpcap");
        let text = std::fs::read_to_string(root.join("pflog.h")).expect("pflog.h");
        let sizes = defines(&["pflog.h"]);
        let body = text.split("struct pfloghdr {").nth(1).expect("pfloghdr");
        let body = body.split("#if").next().expect("fields");
        let mut offsets = std::collections::BTreeMap::new();
        let mut offset = 0;
        for field in body.split(';').filter(|f| !f.trim().is_empty()) {
            let mut words = field.split_whitespace();
            let (ty, name) = (words.next().expect("type"), words.next().expect("name"));
            let (name, count) = match name.split_once('[') {
                Some((name, count)) => {
                    let count = count.trim_end_matches(']');
                    (
                        name,
                        sizes
                            .get(count)
                            .copied()
                            .unwrap_or_else(|| count.parse().expect(count)),
                    )
                }
                None => (name, 1),
            };
            let size = match ty {
                "uint8_t" | "char" => 1,
                "uint32_t" | "int32_t" => 4,
                _ => panic!("{ty}"),
            };
            offsets.insert(name, offset);
            offset += size * count;
        }
        for (name, value) in [
            ("action", PFLOG_ACTION),
            ("reason", PFLOG_REASON),
            ("ifname", PFLOG_IFNAME),
            ("ruleset", PFLOG_RULESET),
            ("rulenr", PFLOG_RULENR),
            ("subrulenr", PFLOG_SUBRULENR),
            ("dir", PFLOG_DIR),
        ] {
            assert_eq!(offsets.get(name), Some(&i64::from(value)), "{name}");
        }
        for name in ["PFLOG_IFNAMSIZ", "PFLOG_RULESET_NAME_SIZE"] {
            assert_eq!(sizes.get(name), Some(&(PFLOG_NAME_SIZE as i64)), "{name}");
        }
    }

    fn program(expr: &str, linktype: u32) -> Result<String, String> {
        let prog = compile(expr.as_bytes(), Handle::LINUX, linktype, 262_144, true, 0)?;
        let mut out = Vec::new();
        crate::pcap::bpf_dump::bpf_dump(&prog, 1, &mut out).expect("a write to memory");
        Ok(String::from_utf8(out).expect("text"))
    }

    /// A live capture on DLT_NULL checks only the AF_INET6 of the system,
    /// in its byte order. gencode.c, gen_loopback_linktype_live. The
    /// filters of savefiles are checked by the accept tests
    /// `link_proto_ip6_offline_*` of libpcap.
    #[test]
    fn an_error_of_the_code_generator_replaces_one_of_the_scanner() {
        // The scanner refuses the number, and the parser reduces `mpls`
        // before it stops. gencode.c, bpf_error.
        for (dlt, expr, error) in [
            (
                DLT_SLIP,
                &b"mpls 4294967296"[..],
                "'mpls' not supported on DLT_SLIP (Serial Line IP)",
            ),
            (
                DLT_EN10MB,
                b"vrrp host ::1 4294967296",
                "'vrrp' is not a valid qualifier for 'host <IPv6 address>'",
            ),
        ] {
            let got = compile(expr, Handle::LINUX, dlt, 65535, true, 0);
            assert_eq!(got.err().as_deref(), Some(error));
        }
    }

    /// gencode.c, gen_ifindex and gen_inbound_outbound: libpcap built for
    /// another system than Linux has no "not a live capture".
    #[test]
    fn keywords_of_the_linux_extensions_fail_by_the_link_type_elsewhere() {
        let other = Handle {
            linux: false,
            ..Handle::LINUX
        };
        for (expr, error) in [
            (
                &b"ifindex 2"[..],
                "'ifindex' not supported on DLT_EN10MB (Ethernet)",
            ),
            (
                b"inbound",
                "'inbound' not supported on DLT_EN10MB (Ethernet)",
            ),
            (
                b"outbound",
                "'outbound' not supported on DLT_EN10MB (Ethernet)",
            ),
        ] {
            let got = compile(expr, other, DLT_EN10MB, 65535, true, 0);
            assert_eq!(got.err().as_deref(), Some(error));
            let got = compile(expr, Handle::LINUX, DLT_EN10MB, 65535, true, 0);
            assert!(
                got.err()
                    .is_some_and(|e| e.starts_with("not a live capture"))
            );
        }
    }

    #[test]
    fn ip6_on_null_checks_the_af_inet6_of_the_system() {
        let prog = compile(b"ip6", Handle::LINUX, DLT_NULL, 65535, true, 0).expect("a program");
        let mut out = Vec::new();
        crate::pcap::bpf_dump::bpf_dump(&prog, 1, &mut out).expect("a write to memory");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "(000) ld       [0]\n\
             (001) jeq      #0xa000000       jt 2\tjf 3\n\
             (002) ret      #65535\n\
             (003) ret      #0\n"
        );
    }

    /// The loop of gen_protochain, where an AH header adds its length to X.
    /// The program is the one of the accept test `ip_protochain` of
    /// libpcap. The filter is never optimized.
    #[test]
    fn protochain_follows_libpcap_1_11_1() {
        assert_eq!(
            program("ip protochain 17", DLT_RAW).as_deref(),
            Ok("(000) ldb      [0]\n\
                (001) and      #0xf0\n\
                (002) jeq      #0x40            jt 3\tjf 20\n\
                (003) ldb      [9]\n\
                (004) ldxb     4*([0]&0xf)\n\
                (005) jeq      #0x11            jt 17\tjf 6\n\
                (006) jeq      #0x3b            jt 17\tjf 7\n\
                (007) jeq      #0x33            jt 8\tjf 17\n\
                (008) ldb      [x + 0]\n\
                (009) st       M[0]\n\
                (010) ldb      [x + 1]\n\
                (011) add      #2\n\
                (012) mul      #4\n\
                (013) add      x\n\
                (014) tax\n\
                (015) ld       M[0]\n\
                (016) ja       5\n\
                (017) add      #0\n\
                (018) jeq      #0x11            jt 19\tjf 20\n\
                (019) ret      #262144\n\
                (020) ret      #0\n")
        );
    }

    /// Some link types leave an offset at OFFSET_NOT_SET, and the unsigned
    /// sums of gencode.c wrap around it.
    #[test]
    fn unset_offsets_wrap_like_in_c() {
        for (expr, linktype) in [
            ("ip protochain 6", DLT_JUNIPER_ES),
            ("geneve", DLT_JUNIPER_ES),
            ("geneve and mpls", DLT_IPNET),
            ("geneve and mpls", DLT_JUNIPER_GGSN),
            ("pppoes", DLT_JUNIPER_ES),
        ] {
            assert!(program(expr, linktype).is_ok(), "{expr}");
        }
        // gencode.c, gen_protochain checks the link type first.
        assert_eq!(
            program("ip protochain 6", DLT_MTP2),
            Err("link-layer protocol filtering not implemented for DLT_MTP2 (SS7 MTP2)".to_owned())
        );
        // gencode.c, gen_linktype has no protocol field for these types.
        for (linktype, name) in [
            (DLT_MFR, "DLT_MFR (FRF.16 Frame Relay)"),
            (DLT_BACNET_MS_TP, "DLT_BACNET_MS_TP (BACnet MS/TP)"),
        ] {
            let message = format!("link-layer protocol filtering not implemented for {name}");
            assert_eq!(program("ip", linktype), Err(message));
        }
    }

    /// gencode.c, gen_scode prints the ports of a range with %d, and
    /// getaddrinfo looks up a negative int service as a name.
    #[test]
    fn large_ports_of_a_range() {
        for (expr, message) in [
            (
                "portrange 3000000000-1",
                "port number 3000000000 greater than maximum 65535",
            ),
            (
                "portrange 1-2147483648",
                "port number 2147483648 greater than maximum 65535",
            ),
            (
                "portrange 02147483648-1",
                "'02147483648' is not a valid port",
            ),
        ] {
            assert_eq!(program(expr, DLT_EN10MB), Err(message.to_owned()), "{expr}");
        }
    }

    /// `protochain` without a protocol frees its register like in libpcap
    /// 1.11.1, so 16 of them use M[0] alone.
    #[test]
    fn protochain_without_a_protocol_frees_its_register() {
        let parts: Vec<String> = (1..=16).map(|i| format!("protochain {i}")).collect();
        let prog = program(&parts.join(" and "), DLT_EN10MB).unwrap();
        assert!(prog.contains("M[0]"));
        assert!(!prog.contains("M[1]"));
    }

    /// An index load frees its register after the load and only then takes
    /// a new one, like in libpcap 1.11.1. With 14 constants held, the
    /// variable offset of 802.11 gets the last free register and keeps it.
    /// testprogs/TESTrun of libpcap, 15_memregs_before_tcp_IEEE802_11.
    #[test]
    fn an_index_load_keeps_its_register_until_the_load() {
        let prog = program(
            "1+(2+(3+(4+(5+(6+(7+(8+(9+(10+(11+(12+(13+(14+tcp[64])))))))))))))==0",
            DLT_IEEE802_11,
        )
        .unwrap();
        let offset = prog
            .lines()
            .find_map(|l| l.strip_prefix("(003) st       "))
            .unwrap();
        let stores: Vec<&str> = prog
            .lines()
            .filter_map(|l| l.split_once(") st       ").map(|(_, r)| r))
            .collect();
        // Only the setup of the offset and its 802.11 adjustment store into it.
        assert_eq!(stores.iter().filter(|&&r| r == offset).count(), 2, "{prog}");
    }

    /// A zero divisor or a long shift is rejected only when the operand is
    /// a plain constant, like in libpcap 1.11.1. testprogs/TESTrun of
    /// libpcap, not_div_by_0 and the like.
    #[test]
    fn only_a_constant_operand_is_checked() {
        for expr in [
            "len / (0 + 1) == 0",
            "len % (0 + 1) == 0",
            "len << (32 - 1) == 0",
        ] {
            assert!(program(expr, DLT_EN10MB).is_ok(), "{expr}");
        }
        for (expr, message) in [
            ("len / 0 == 0", "division by zero"),
            ("len % 0 == 0", "modulo by zero"),
            ("len >> 32 == 0", "shift by more than 31 bits"),
        ] {
            assert_eq!(program(expr, DLT_EN10MB), Err(message.to_owned()), "{expr}");
        }
    }

    /// The VNI of Geneve has 24 bits. gencode.c, gen_geneve_check.
    #[test]
    fn geneve_vni_has_24_bits() {
        assert!(program("geneve 16777215", DLT_EN10MB).is_ok());
        assert_eq!(
            program("geneve 16777216", DLT_EN10MB),
            Err("Geneve VNI 16777216 greater than maximum 16777215".to_string())
        );
    }

    /// Names with fixed addresses for the tests of gen_scode.
    #[derive(Debug)]
    struct FixedNames;

    impl Names for FixedNames {
        fn addrinfo(&self, name: &str) -> Option<Vec<IpAddr>> {
            // gencode.c, gen_host46_byname takes up to 100 addresses of a
            // family.
            let many = |count: u32, v6: bool| {
                (0..count)
                    .map(|i| match v6 {
                        false => IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)),
                        true => IpAddr::from(std::net::Ipv6Addr::from(
                            0xfd00_u128 << 112 | u128::from(i),
                        )),
                    })
                    .collect()
            };
            match name {
                "v4x100" => return Some(many(100, false)),
                "v4x101" => return Some(many(101, false)),
                "v6x101" => return Some(many(101, true)),
                _ => {}
            }
            let addrs: &[&str] = match name {
                "v4" => &["10.0.0.1"],
                "v6" => &["fd00::1"],
                "both" => &["fd00::1", "10.0.0.1"],
                _ => return None,
            };
            Some(
                addrs
                    .iter()
                    .map(|a| a.parse().expect("an address"))
                    .collect(),
            )
        }

        fn ether_hostton(&self, name: &str) -> Option<[u8; 6]> {
            (name == "mac").then_some([0xaa, 0, 4, 0, 0x14, 0x0e])
        }

        fn nametonetaddr(&self, name: &str) -> u32 {
            match name {
                "short" => 0x0a14,
                "full" => 0x0a14_0000,
                _ => 0,
            }
        }
    }

    fn named_program(expr: &str, linktype: u32) -> Result<String, String> {
        let prog = compile_with_names(
            expr.as_bytes(),
            Handle::LINUX,
            linktype,
            262_144,
            false,
            0,
            &FixedNames,
        )?;
        let mut out = Vec::new();
        crate::pcap::bpf_dump::bpf_dump(&prog, 1, &mut out).expect("a write to memory");
        Ok(String::from_utf8(out).expect("text"))
    }

    /// The errors of gen_scode in gencode.c of libpcap 1.11.1 for names,
    /// with IPv6 and without DECNETLIB.
    #[test]
    fn host_name_errors() {
        let cases = [
            (
                "ether host mac",
                DLT_RAW,
                "'link host NAME' not supported on DLT_RAW (Raw IPv4/IPv6)",
            ),
            (
                "ether host other",
                DLT_EN10MB,
                "unknown Ethernet-like host 'other'",
            ),
            (
                "ether host other",
                DLT_PPI,
                "unknown Ethernet-like host 'other'",
            ),
            (
                "decnet host v4",
                DLT_EN10MB,
                "'decnet' is not a valid qualifier for 'host'",
            ),
            ("host other", DLT_EN10MB, "unknown host 'other'"),
            (
                "ip6 host v4",
                DLT_EN10MB,
                "unknown host 'v4' for specified address family",
            ),
            (
                "arp host v6",
                DLT_EN10MB,
                "unknown host 'v6' for specified address family",
            ),
            ("net other", DLT_EN10MB, "unknown network 'other'"),
            (
                "host v4x101",
                DLT_EN10MB,
                "More than 100 IPv4 addresses per name",
            ),
            (
                "host v6x101",
                DLT_EN10MB,
                "More than 100 IPv6 addresses per name",
            ),
            (
                "gateway other",
                DLT_EN10MB,
                "unknown Ethernet-like host 'other'",
            ),
            (
                "gateway v4",
                DLT_RAW,
                "'gateway' not supported on DLT_RAW (Raw IPv4/IPv6)",
            ),
            (
                "tcp gateway v4",
                DLT_EN10MB,
                "'tcp' is not a valid qualifier for 'gateway'",
            ),
        ];
        for (expr, linktype, error) in cases {
            assert_eq!(
                named_program(expr, linktype),
                Err(error.to_string()),
                "{expr}"
            );
        }
    }

    /// A name gives the same program as its addresses. A network number of
    /// fewer bytes moves to the top under a shorter mask, and the IPv4
    /// addresses come before the IPv6 addresses.
    #[test]
    fn names_compile_like_their_addresses() {
        let cases = [
            (
                "ether src host mac",
                DLT_EN10MB,
                "ether src host aa:00:04:00:14:0e",
            ),
            ("ether host mac", DLT_FDDI, "ether host aa:00:04:00:14:0e"),
            ("host v4", DLT_EN10MB, "host 10.0.0.1"),
            ("ip6 dst host both", DLT_EN10MB, "ip6 dst host fd00::1"),
            ("host both", DLT_EN10MB, "host 10.0.0.1 or host fd00::1"),
            ("host both", DLT_RAW, "host 10.0.0.1 or host fd00::1"),
            ("net short", DLT_EN10MB, "net 10.20.0.0/16"),
            ("net full", DLT_EN10MB, "net 10.20.0.0/32"),
        ];
        for (name, linktype, addrs) in cases {
            assert_eq!(
                named_program(name, linktype),
                named_program(addrs, linktype),
                "{name}"
            );
        }
        assert!(named_program("host v4x100", DLT_EN10MB).is_ok());
    }
}
