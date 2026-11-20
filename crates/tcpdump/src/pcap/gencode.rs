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
//! of libpcap. This part has the qualifiers and the functions that the
//! parser calls.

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
        let defines = defines(&["gencode.h"]);
        for (name, value) in NAMES {
            assert_eq!(defines.get(*name), Some(&i64::from(*value)), "{name}");
        }
    }
}
