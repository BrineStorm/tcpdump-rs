// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996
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

//! The parser of filter expressions, after grammar.y.in of libpcap.
//!
//! libpcap gives its grammar to bison, and bison turns it into the tables of
//! an LALR(1) parser. Here the rules are written out in the order of
//! grammar.y.in, and the same tables are built from them at the first use,
//! by the rules of bison. A parse then takes the steps of the parser of
//! libpcap, with the same calls into the code generator and the same errors.

#![deny(clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use super::bpf::{
    BPF_ADD, BPF_AND, BPF_DIV, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_LSH, BPF_MOD, BPF_MUL, BPF_OR,
    BPF_RSH, BPF_SUB, BPF_XOR,
};
use super::gencode::*;
use super::scanner::{Scanner, Token, set_error};

/// The `%token` declarations of grammar.y.in, in their order.
static TOKENS: &[&str] = &[
    "DST",
    "SRC",
    "HOST",
    "GATEWAY",
    "NET",
    "NETMASK",
    "PORT",
    "PORTRANGE",
    "LESS",
    "GREATER",
    "PROTO",
    "PROTOCHAIN",
    "CBYTE",
    "ARP",
    "RARP",
    "IP",
    "SCTP",
    "TCP",
    "UDP",
    "ICMP",
    "IGMP",
    "IGRP",
    "PIM",
    "VRRP",
    "CARP",
    "ATALK",
    "AARP",
    "DECNET",
    "LAT",
    "SCA",
    "MOPRC",
    "MOPDL",
    "TK_BROADCAST",
    "TK_MULTICAST",
    "NUM",
    "INBOUND",
    "OUTBOUND",
    "IFINDEX",
    "PF_IFNAME",
    "PF_RSET",
    "PF_RNR",
    "PF_SRNR",
    "PF_REASON",
    "PF_ACTION",
    "TYPE",
    "SUBTYPE",
    "DIR",
    "ADDR1",
    "ADDR2",
    "ADDR3",
    "ADDR4",
    "RA",
    "TA",
    "LINK",
    "GEQ",
    "LEQ",
    "NEQ",
    "ID",
    "EID",
    "HID",
    "HID6",
    "AID",
    "LSH",
    "RSH",
    "LEN",
    "IPV6",
    "ICMPV6",
    "AH",
    "ESP",
    "VLAN",
    "MPLS",
    "PPPOED",
    "PPPOES",
    "GENEVE",
    "VXLAN",
    "ISO",
    "ESIS",
    "CLNP",
    "ISIS",
    "L1",
    "L2",
    "IIH",
    "LSP",
    "SNP",
    "CSNP",
    "PSNP",
    "STP",
    "IPX",
    "NETBEUI",
    "LANE",
    "LLC",
    "METAC",
    "BCC",
    "SC",
    "ILMIC",
    "OAMF4EC",
    "OAMF4SC",
    "OAM",
    "OAMF4",
    "CONNECTMSG",
    "METACONNECT",
    "VPI",
    "VCI",
    "RADIO",
    "FISU",
    "LSSU",
    "MSU",
    "HFISU",
    "HLSSU",
    "HMSU",
    "SIO",
    "OPC",
    "DPC",
    "SLS",
    "HSIO",
    "HOPC",
    "HDPC",
    "HSLS",
    "LEX_ERROR",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assoc {
    Left,
    Nonassoc,
}

/// The `%left` and `%nonassoc` declarations, from the lowest precedence.
static PRECEDENCE: &[(Assoc, &[&str])] = &[
    (Assoc::Left, &["OR", "AND"]),
    (Assoc::Nonassoc, &["'!'"]),
    (Assoc::Left, &["'|'"]),
    (Assoc::Left, &["'&'"]),
    (Assoc::Left, &["LSH", "RSH"]),
    (Assoc::Left, &["'+'", "'-'"]),
    (Assoc::Left, &["'*'", "'/'"]),
    (Assoc::Nonassoc, &["UMINUS"]),
];

/// What a rule does when it is reduced, after its action in grammar.y.in.
/// `$0` is the value just below the rule on the stack, `$-1` the one below
/// that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    /// No action, or `$$ = $1`. Bison starts `$$` as `$1`.
    Keep,
    /// `$$ = $2`.
    Second,
    /// `$$ = $<blk>0`, the qualifiers of the primitive before.
    Inherit,
    /// `$$` is a constant.
    Const(i32),
    Finish,
    Null,
    /// `$3.b = gen_and($1.b, $3.b); $$ = $3`.
    And,
    Or,
    /// `gen_not($2.b); $$ = $2`.
    Not,
    Ncode,
    Scode,
    HidMask,
    HidNetmask,
    Hid,
    Hid6Mask,
    Hid6,
    Ecode,
    Acode,
    /// `QSET` with the protocol, the direction and the address type.
    Head,
    HeadDir,
    HeadAddr,
    HeadConst(u8),
    Paren,
    ProtoAbbrev,
    /// `gen_relation` with the flag of the reversed comparison.
    Relation(bool),
    Other,
    AtmType,
    AtmMulti,
    /// `$$.b = $2.b; $$.q = qerr`.
    Field,
    Mtp2Type,
    Broadcast,
    Multicast,
    Less,
    Greater,
    Byteop,
    Inbound(i32),
    Ifindex,
    Vlan(bool),
    Mpls(bool),
    Pppoed,
    Pppoes(bool),
    Geneve(bool),
    Vxlan(bool),
    PfIfname,
    PfRset,
    PfRnr,
    PfSrnr,
    PfReason,
    PfAction,
    P80211TypeSubtype,
    P80211Type,
    P80211Subtype,
    P80211Dir,
    TypeNum,
    TypeName,
    SubtypeNum,
    SubtypeName,
    TypeSubtypeName,
    Llc,
    LlcName,
    LlcRnr,
    /// `$$ = (int)$1`.
    ToInt,
    /// An 802.11 direction given by number, grammar.y.in, `dir: NUM`.
    DirNum,
    DirName,
    ReasonName,
    ActionName,
    Loadi,
    Load,
    LoadSized,
    Arth(i32),
    Neg,
    Loadlen,
    AtmField(i32),
    AtmRelation(bool),
    AtmFieldValue,
    Mtp3Field(i32),
    Mtp3Relation(bool),
    Mtp3FieldValue,
}

use Act::*;

/// A rule of grammar.y.in. Terminals are upper case or quoted characters.
struct Rule {
    lhs: &'static str,
    rhs: &'static [&'static str],
    /// The token of `%prec`.
    prec: Option<&'static str>,
    act: Act,
}

const fn r(lhs: &'static str, rhs: &'static [&'static str], act: Act) -> Rule {
    Rule {
        lhs,
        rhs,
        prec: None,
        act,
    }
}

/// The rules of grammar.y.in, in their order.
static GRAMMAR: &[Rule] = &[
    r("prog", &["null", "expr"], Finish),
    r("prog", &["null"], Keep),
    r("null", &[], Null),
    r("expr", &["term"], Keep),
    r("expr", &["expr", "and", "term"], And),
    r("expr", &["expr", "and", "id"], And),
    r("expr", &["expr", "or", "term"], Or),
    r("expr", &["expr", "or", "id"], Or),
    r("and", &["AND"], Inherit),
    r("or", &["OR"], Inherit),
    r("id", &["nid"], Keep),
    r("id", &["pnum"], Ncode),
    r("id", &["paren", "pid", "')'"], Second),
    r("nid", &["ID"], Scode),
    r("nid", &["HID", "'/'", "NUM"], HidMask),
    r("nid", &["HID", "NETMASK", "HID"], HidNetmask),
    r("nid", &["HID"], Hid),
    r("nid", &["HID6", "'/'", "NUM"], Hid6Mask),
    r("nid", &["HID6"], Hid6),
    r("nid", &["EID"], Ecode),
    r("nid", &["AID"], Acode),
    r("nid", &["not", "id"], Not),
    r("not", &["'!'"], Inherit),
    r("paren", &["'('"], Inherit),
    r("pid", &["nid"], Keep),
    r("pid", &["qid", "and", "id"], And),
    r("pid", &["qid", "or", "id"], Or),
    r("qid", &["pnum"], Ncode),
    r("qid", &["pid"], Keep),
    r("term", &["rterm"], Keep),
    r("term", &["not", "term"], Not),
    r("head", &["pqual", "dqual", "aqual"], Head),
    r("head", &["pqual", "dqual"], HeadDir),
    r("head", &["pqual", "aqual"], HeadAddr),
    r("head", &["pqual", "PROTO"], HeadConst(Q_PROTO)),
    r("head", &["pqual", "PROTOCHAIN"], HeadConst(Q_PROTOCHAIN)),
    r("head", &["pqual", "ndaqual"], HeadAddr),
    r("rterm", &["head", "id"], Second),
    r("rterm", &["paren", "expr", "')'"], Paren),
    r("rterm", &["pname"], ProtoAbbrev),
    r("rterm", &["arth", "relop", "arth"], Relation(false)),
    r("rterm", &["arth", "irelop", "arth"], Relation(true)),
    r("rterm", &["other"], Other),
    r("rterm", &["atmtype"], AtmType),
    r("rterm", &["atmmultitype"], AtmMulti),
    r("rterm", &["atmfield", "atmvalue"], Field),
    r("rterm", &["mtp2type"], Mtp2Type),
    r("rterm", &["mtp3field", "mtp3value"], Field),
    r("pqual", &["pname"], Keep),
    r("pqual", &[], Const(Q_DEFAULT as i32)),
    r("dqual", &["SRC"], Const(Q_SRC as i32)),
    r("dqual", &["DST"], Const(Q_DST as i32)),
    r("dqual", &["SRC", "OR", "DST"], Const(Q_OR as i32)),
    r("dqual", &["DST", "OR", "SRC"], Const(Q_OR as i32)),
    r("dqual", &["SRC", "AND", "DST"], Const(Q_AND as i32)),
    r("dqual", &["DST", "AND", "SRC"], Const(Q_AND as i32)),
    r("dqual", &["ADDR1"], Const(Q_ADDR1 as i32)),
    r("dqual", &["ADDR2"], Const(Q_ADDR2 as i32)),
    r("dqual", &["ADDR3"], Const(Q_ADDR3 as i32)),
    r("dqual", &["ADDR4"], Const(Q_ADDR4 as i32)),
    r("dqual", &["RA"], Const(Q_RA as i32)),
    r("dqual", &["TA"], Const(Q_TA as i32)),
    r("aqual", &["HOST"], Const(Q_HOST as i32)),
    r("aqual", &["NET"], Const(Q_NET as i32)),
    r("aqual", &["PORT"], Const(Q_PORT as i32)),
    r("aqual", &["PORTRANGE"], Const(Q_PORTRANGE as i32)),
    r("ndaqual", &["GATEWAY"], Const(Q_GATEWAY as i32)),
    r("pname", &["LINK"], Const(Q_LINK as i32)),
    r("pname", &["IP"], Const(Q_IP as i32)),
    r("pname", &["ARP"], Const(Q_ARP as i32)),
    r("pname", &["RARP"], Const(Q_RARP as i32)),
    r("pname", &["SCTP"], Const(Q_SCTP as i32)),
    r("pname", &["TCP"], Const(Q_TCP as i32)),
    r("pname", &["UDP"], Const(Q_UDP as i32)),
    r("pname", &["ICMP"], Const(Q_ICMP as i32)),
    r("pname", &["IGMP"], Const(Q_IGMP as i32)),
    r("pname", &["IGRP"], Const(Q_IGRP as i32)),
    r("pname", &["PIM"], Const(Q_PIM as i32)),
    r("pname", &["VRRP"], Const(Q_VRRP as i32)),
    r("pname", &["CARP"], Const(Q_CARP as i32)),
    r("pname", &["ATALK"], Const(Q_ATALK as i32)),
    r("pname", &["AARP"], Const(Q_AARP as i32)),
    r("pname", &["DECNET"], Const(Q_DECNET as i32)),
    r("pname", &["LAT"], Const(Q_LAT as i32)),
    r("pname", &["SCA"], Const(Q_SCA as i32)),
    r("pname", &["MOPDL"], Const(Q_MOPDL as i32)),
    r("pname", &["MOPRC"], Const(Q_MOPRC as i32)),
    r("pname", &["IPV6"], Const(Q_IPV6 as i32)),
    r("pname", &["ICMPV6"], Const(Q_ICMPV6 as i32)),
    r("pname", &["AH"], Const(Q_AH as i32)),
    r("pname", &["ESP"], Const(Q_ESP as i32)),
    r("pname", &["ISO"], Const(Q_ISO as i32)),
    r("pname", &["ESIS"], Const(Q_ESIS as i32)),
    r("pname", &["ISIS"], Const(Q_ISIS as i32)),
    r("pname", &["L1"], Const(Q_ISIS_L1 as i32)),
    r("pname", &["L2"], Const(Q_ISIS_L2 as i32)),
    r("pname", &["IIH"], Const(Q_ISIS_IIH as i32)),
    r("pname", &["LSP"], Const(Q_ISIS_LSP as i32)),
    r("pname", &["SNP"], Const(Q_ISIS_SNP as i32)),
    r("pname", &["PSNP"], Const(Q_ISIS_PSNP as i32)),
    r("pname", &["CSNP"], Const(Q_ISIS_CSNP as i32)),
    r("pname", &["CLNP"], Const(Q_CLNP as i32)),
    r("pname", &["STP"], Const(Q_STP as i32)),
    r("pname", &["IPX"], Const(Q_IPX as i32)),
    r("pname", &["NETBEUI"], Const(Q_NETBEUI as i32)),
    r("pname", &["RADIO"], Const(Q_RADIO as i32)),
    r("other", &["pqual", "TK_BROADCAST"], Broadcast),
    r("other", &["pqual", "TK_MULTICAST"], Multicast),
    r("other", &["LESS", "NUM"], Less),
    r("other", &["GREATER", "NUM"], Greater),
    r("other", &["CBYTE", "NUM", "byteop", "NUM"], Byteop),
    r("other", &["INBOUND"], Inbound(0)),
    r("other", &["OUTBOUND"], Inbound(1)),
    r("other", &["IFINDEX", "NUM"], Ifindex),
    r("other", &["VLAN", "pnum"], Vlan(true)),
    r("other", &["VLAN"], Vlan(false)),
    r("other", &["MPLS", "pnum"], Mpls(true)),
    r("other", &["MPLS"], Mpls(false)),
    r("other", &["PPPOED"], Pppoed),
    r("other", &["PPPOES", "pnum"], Pppoes(true)),
    r("other", &["PPPOES"], Pppoes(false)),
    r("other", &["GENEVE", "pnum"], Geneve(true)),
    r("other", &["GENEVE"], Geneve(false)),
    r("other", &["VXLAN", "pnum"], Vxlan(true)),
    r("other", &["VXLAN"], Vxlan(false)),
    r("other", &["pfvar"], Keep),
    r("other", &["pqual", "p80211"], Second),
    r("other", &["pllc"], Keep),
    r("pfvar", &["PF_IFNAME", "ID"], PfIfname),
    r("pfvar", &["PF_RSET", "ID"], PfRset),
    r("pfvar", &["PF_RNR", "NUM"], PfRnr),
    r("pfvar", &["PF_SRNR", "NUM"], PfSrnr),
    r("pfvar", &["PF_REASON", "reason"], PfReason),
    r("pfvar", &["PF_ACTION", "action"], PfAction),
    r(
        "p80211",
        &["TYPE", "type", "SUBTYPE", "subtype"],
        P80211TypeSubtype,
    ),
    r("p80211", &["TYPE", "type"], P80211Type),
    r("p80211", &["SUBTYPE", "type_subtype"], P80211Subtype),
    r("p80211", &["DIR", "dir"], P80211Dir),
    r("type", &["NUM"], TypeNum),
    r("type", &["ID"], TypeName),
    r("subtype", &["NUM"], SubtypeNum),
    r("subtype", &["ID"], SubtypeName),
    r("type_subtype", &["ID"], TypeSubtypeName),
    r("pllc", &["LLC"], Llc),
    r("pllc", &["LLC", "ID"], LlcName),
    r("pllc", &["LLC", "PF_RNR"], LlcRnr),
    r("dir", &["NUM"], DirNum),
    r("dir", &["ID"], DirName),
    r("reason", &["NUM"], ToInt),
    r("reason", &["ID"], ReasonName),
    r("action", &["ID"], ActionName),
    r("relop", &["'>'"], Const(BPF_JGT as i32)),
    r("relop", &["GEQ"], Const(BPF_JGE as i32)),
    r("relop", &["'='"], Const(BPF_JEQ as i32)),
    r("irelop", &["LEQ"], Const(BPF_JGT as i32)),
    r("irelop", &["'<'"], Const(BPF_JGE as i32)),
    r("irelop", &["NEQ"], Const(BPF_JEQ as i32)),
    r("arth", &["pnum"], Loadi),
    r("arth", &["narth"], Keep),
    r("narth", &["pname", "'['", "arth", "']'"], Load),
    r(
        "narth",
        &["pname", "'['", "arth", "':'", "NUM", "']'"],
        LoadSized,
    ),
    r("narth", &["arth", "'+'", "arth"], Arth(BPF_ADD as i32)),
    r("narth", &["arth", "'-'", "arth"], Arth(BPF_SUB as i32)),
    r("narth", &["arth", "'*'", "arth"], Arth(BPF_MUL as i32)),
    r("narth", &["arth", "'/'", "arth"], Arth(BPF_DIV as i32)),
    r("narth", &["arth", "'%'", "arth"], Arth(BPF_MOD as i32)),
    r("narth", &["arth", "'&'", "arth"], Arth(BPF_AND as i32)),
    r("narth", &["arth", "'|'", "arth"], Arth(BPF_OR as i32)),
    r("narth", &["arth", "'^'", "arth"], Arth(BPF_XOR as i32)),
    r("narth", &["arth", "LSH", "arth"], Arth(BPF_LSH as i32)),
    r("narth", &["arth", "RSH", "arth"], Arth(BPF_RSH as i32)),
    Rule {
        lhs: "narth",
        rhs: &["'-'", "arth"],
        prec: Some("UMINUS"),
        act: Neg,
    },
    r("narth", &["paren", "narth", "')'"], Second),
    r("narth", &["LEN"], Loadlen),
    r("byteop", &["'&'"], Const(b'&' as i32)),
    r("byteop", &["'|'"], Const(b'|' as i32)),
    r("byteop", &["'<'"], Const(b'<' as i32)),
    r("byteop", &["'>'"], Const(b'>' as i32)),
    r("byteop", &["'='"], Const(b'=' as i32)),
    r("pnum", &["NUM"], Keep),
    r("pnum", &["paren", "pnum", "')'"], Second),
    r("atmtype", &["LANE"], Const(A_LANE)),
    r("atmtype", &["METAC"], Const(A_METAC)),
    r("atmtype", &["BCC"], Const(A_BCC)),
    r("atmtype", &["OAMF4EC"], Const(A_OAMF4EC)),
    r("atmtype", &["OAMF4SC"], Const(A_OAMF4SC)),
    r("atmtype", &["SC"], Const(A_SC)),
    r("atmtype", &["ILMIC"], Const(A_ILMIC)),
    r("atmmultitype", &["OAM"], Const(A_OAM)),
    r("atmmultitype", &["OAMF4"], Const(A_OAMF4)),
    r("atmmultitype", &["CONNECTMSG"], Const(A_CONNECTMSG)),
    r("atmmultitype", &["METACONNECT"], Const(A_METACONNECT)),
    r("atmfield", &["VPI"], AtmField(A_VPI)),
    r("atmfield", &["VCI"], AtmField(A_VCI)),
    r("atmvalue", &["atmfieldvalue"], Keep),
    r("atmvalue", &["relop", "NUM"], AtmRelation(false)),
    r("atmvalue", &["irelop", "NUM"], AtmRelation(true)),
    r("atmvalue", &["paren", "atmlistvalue", "')'"], Field),
    r("atmfieldvalue", &["NUM"], AtmFieldValue),
    r("atmlistvalue", &["atmfieldvalue"], Keep),
    r("atmlistvalue", &["atmlistvalue", "or", "atmfieldvalue"], Or),
    r("mtp2type", &["FISU"], Const(M_FISU)),
    r("mtp2type", &["LSSU"], Const(M_LSSU)),
    r("mtp2type", &["MSU"], Const(M_MSU)),
    r("mtp2type", &["HFISU"], Const(MH_FISU)),
    r("mtp2type", &["HLSSU"], Const(MH_LSSU)),
    r("mtp2type", &["HMSU"], Const(MH_MSU)),
    r("mtp3field", &["SIO"], Mtp3Field(M_SIO)),
    r("mtp3field", &["OPC"], Mtp3Field(M_OPC)),
    r("mtp3field", &["DPC"], Mtp3Field(M_DPC)),
    r("mtp3field", &["SLS"], Mtp3Field(M_SLS)),
    r("mtp3field", &["HSIO"], Mtp3Field(MH_SIO)),
    r("mtp3field", &["HOPC"], Mtp3Field(MH_OPC)),
    r("mtp3field", &["HDPC"], Mtp3Field(MH_DPC)),
    r("mtp3field", &["HSLS"], Mtp3Field(MH_SLS)),
    r("mtp3value", &["mtp3fieldvalue"], Keep),
    r("mtp3value", &["relop", "NUM"], Mtp3Relation(false)),
    r("mtp3value", &["irelop", "NUM"], Mtp3Relation(true)),
    r("mtp3value", &["paren", "mtp3listvalue", "')'"], Field),
    r("mtp3fieldvalue", &["NUM"], Mtp3FieldValue),
    r("mtp3listvalue", &["mtp3fieldvalue"], Keep),
    r(
        "mtp3listvalue",
        &["mtp3listvalue", "or", "mtp3fieldvalue"],
        Or,
    ),
];

/// `struct tok` of grammar.y.in, a value and its name.
type Tok = (i32, &'static str);

static IEEE80211_TYPES: &[Tok] = &[
    (0x08, "data"),
    (0x00, "mgt"),
    (0x00, "management"),
    (0x04, "ctl"),
    (0x04, "control"),
];

static IEEE80211_MGT_SUBTYPES: &[Tok] = &[
    (0x00, "assocreq"),
    (0x00, "assoc-req"),
    (0x10, "assocresp"),
    (0x10, "assoc-resp"),
    (0x20, "reassocreq"),
    (0x20, "reassoc-req"),
    (0x30, "reassocresp"),
    (0x30, "reassoc-resp"),
    (0x40, "probereq"),
    (0x40, "probe-req"),
    (0x50, "proberesp"),
    (0x50, "probe-resp"),
    (0x80, "beacon"),
    (0x90, "atim"),
    (0xa0, "disassoc"),
    (0xa0, "disassociation"),
    (0xb0, "auth"),
    (0xb0, "authentication"),
    (0xc0, "deauth"),
    (0xc0, "deauthentication"),
];

static IEEE80211_CTL_SUBTYPES: &[Tok] = &[
    (0x80, "bar"),
    (0x90, "ba"),
    (0xa0, "ps-poll"),
    (0xb0, "rts"),
    (0xc0, "cts"),
    (0xd0, "ack"),
    (0xe0, "cf-end"),
    (0xf0, "cf-end-ack"),
];

static IEEE80211_DATA_SUBTYPES: &[Tok] = &[
    (0x00, "data"),
    (0x10, "data-cf-ack"),
    (0x20, "data-cf-poll"),
    (0x30, "data-cf-ack-poll"),
    (0x40, "null"),
    (0x50, "cf-ack"),
    (0x60, "cf-poll"),
    (0x70, "cf-ack-poll"),
    (0x80, "qos-data"),
    (0x90, "qos-data-cf-ack"),
    (0xa0, "qos-data-cf-poll"),
    (0xb0, "qos-data-cf-ack-poll"),
    (0xc0, "qos"),
    (0xe0, "qos-cf-poll"),
    (0xf0, "qos-cf-ack-poll"),
];

static LLC_S_SUBTYPES: &[Tok] = &[(0x01, "rr"), (0x05, "rnr"), (0x09, "rej")];

static LLC_U_SUBTYPES: &[Tok] = &[
    (0x03, "ui"),
    (0x63, "ua"),
    (0x43, "disc"),
    (0x0f, "dm"),
    (0x6f, "sabme"),
    (0xe3, "test"),
    (0xaf, "xid"),
    (0x87, "frmr"),
];

/// `ieee80211_type_subtypes`, the subtypes of each type.
static IEEE80211_TYPE_SUBTYPES: &[(i32, &[Tok])] = &[
    (0x00, IEEE80211_MGT_SUBTYPES),
    (0x04, IEEE80211_CTL_SUBTYPES),
    (0x08, IEEE80211_DATA_SUBTYPES),
];

/// `pflog_reasons`. pflog.h has values that only some systems define.
static PFLOG_REASONS: &[Tok] = &[
    (0, "match"),
    (1, "bad-offset"),
    (2, "fragment"),
    (3, "short"),
    (4, "normalize"),
    (5, "memory"),
    (6, "bad-timestamp"),
    (7, "congestion"),
    (8, "ip-option"),
    (9, "proto-cksum"),
    (10, "state-mismatch"),
    (11, "state-insert"),
    (12, "state-limit"),
    (13, "src-limit"),
    (14, "synproxy"),
    #[cfg(target_os = "freebsd")]
    (15, "map-failed"),
    #[cfg(target_os = "netbsd")]
    (15, "state-locked"),
    #[cfg(target_os = "openbsd")]
    (15, "translate"),
    #[cfg(target_os = "openbsd")]
    (16, "no-route"),
    #[cfg(target_vendor = "apple")]
    (15, "dummynet"),
];

/// `pflog_actions`.
static PFLOG_ACTIONS: &[Tok] = &[
    (0, "pass"),
    (0, "accept"),
    (1, "drop"),
    (1, "block"),
    (2, "scrub"),
    (3, "noscrub"),
    (4, "nat"),
    (5, "nonat"),
    (6, "binat"),
    (7, "nobinat"),
    (8, "rdr"),
    (9, "nordr"),
    (10, "synproxy-drop"),
    #[cfg(target_os = "freebsd")]
    (11, "defer"),
    #[cfg(target_os = "openbsd")]
    (11, "defer"),
    #[cfg(target_os = "openbsd")]
    (12, "match"),
    #[cfg(target_os = "openbsd")]
    (13, "divert"),
    #[cfg(target_os = "openbsd")]
    (14, "rt"),
    #[cfg(target_os = "openbsd")]
    (15, "afrt"),
    #[cfg(target_vendor = "apple")]
    (11, "dummynet"),
    #[cfg(target_vendor = "apple")]
    (12, "nodummynet"),
    #[cfg(target_vendor = "apple")]
    (13, "nat64"),
    #[cfg(target_vendor = "apple")]
    (14, "nonat64"),
];

/// The names of the `dir` rule, with `IEEE80211_FC1_DIR_*`.
static DIRECTIONS: &[Tok] = &[
    (0x00, "nods"),
    (0x01, "tods"),
    (0x02, "fromds"),
    (0x03, "dstods"),
];

const IEEE80211_FC0_TYPE_MASK: u32 = 0x0c;
const IEEE80211_FC1_DIR_MASK: u32 = 0x03;
const IEEE80211_FC0_SUBTYPE_MASK: u32 = 0xf0;
const LLC_RNR: u32 = 0x0005;

/// `str2tok`, the value of a name in a table, ignoring the case.
fn str2tok(s: &str, toks: &[Tok]) -> Option<i32> {
    toks.iter()
        .find(|(_, name)| name.eq_ignore_ascii_case(s))
        .map(|(value, _)| *value)
}

/// `struct blk` of the `%union`, the value of a primitive.
#[derive(Clone)]
struct Blk<B> {
    b: Option<B>,
    q: Qual,
    atmfieldtype: i32,
    mtp3fieldtype: i32,
}

impl<B> Default for Blk<B> {
    fn default() -> Self {
        Blk {
            b: None,
            q: Qual::default(),
            atmfieldtype: 0,
            mtp3fieldtype: 0,
        }
    }
}

/// A value on the stack of the parser, one member of the `%union`.
#[derive(Clone)]
enum Value<B, A> {
    None,
    /// `h`, a `bpf_u_int32`.
    Num(u32),
    /// `i`.
    Int(i32),
    /// `s`. A string that the scanner found wrong is `None`.
    Str(Option<String>),
    /// `a`.
    Arth(A),
    /// `rblk`.
    Block(B),
    /// `blk`.
    Blk(Blk<B>),
}

impl<B: Copy, A: Copy> Value<B, A> {
    fn num(&self) -> u32 {
        match self {
            Value::Num(n) => *n,
            Value::Int(i) => *i as u32,
            _ => 0,
        }
    }

    fn int(&self) -> i32 {
        match self {
            Value::Int(i) => *i,
            Value::Num(n) => *n as i32,
            _ => 0,
        }
    }

    /// The value with its block replaced, `$3.b = ...; $$ = $3`.
    fn with_block(self, b: B) -> Self {
        match self {
            Value::Blk(blk) => Value::Blk(Blk { b: Some(b), ..blk }),
            _ => Value::Block(b),
        }
    }

    fn blk(&self) -> Blk<B> {
        match self {
            Value::Blk(blk) => blk.clone(),
            _ => Blk::default(),
        }
    }

    fn block(&self) -> Option<B> {
        match self {
            Value::Blk(blk) => blk.b,
            Value::Block(b) => Some(*b),
            _ => None,
        }
    }

    fn arth(&self) -> Option<A> {
        match self {
            Value::Arth(a) => Some(*a),
            _ => None,
        }
    }

    fn str(&self) -> Option<String> {
        match self {
            Value::Str(s) => s.clone(),
            _ => None,
        }
    }

    fn from_token(token: Token) -> Self {
        match token {
            Token::Num(n) => Value::Num(n),
            Token::Id(s) | Token::Hid(s) | Token::Aid(s) => Value::Str(Some(s)),
            Token::Eid(s) | Token::Hid6(s) => Value::Str(s),
            _ => Value::None,
        }
    }
}

/// The values that an action sees, `$1` and on, `$0` and `$-1`.
struct Args<'a, B, A> {
    rhs: &'a [Value<B, A>],
    zero: &'a Value<B, A>,
    minus_one: &'a Value<B, A>,
}

impl<B: Copy, A: Copy> Args<'_, B, A> {
    fn value(&self, i: usize) -> Value<B, A> {
        i.checked_sub(1)
            .and_then(|i| self.rhs.get(i))
            .cloned()
            .unwrap_or(Value::None)
    }

    fn num(&self, i: usize) -> u32 {
        self.value(i).num()
    }

    fn int(&self, i: usize) -> i32 {
        self.value(i).int()
    }

    fn blk(&self, i: usize) -> Blk<B> {
        self.value(i).blk()
    }

    fn block(&self, i: usize) -> Option<B> {
        self.value(i).block()
    }

    fn arth(&self, i: usize) -> Option<A> {
        self.value(i).arth()
    }

    fn str(&self, i: usize) -> Option<String> {
        self.value(i).str()
    }

    /// `$<blk>0.q`, the qualifiers of the primitive.
    fn q(&self) -> Qual {
        self.zero.blk().q
    }
}

type Val<G> = Value<<G as Gen>::Block, <G as Gen>::Arth>;

/// The value of a primitive with its block and qualifiers.
fn primitive<G: Gen>(b: G::Block, q: Qual) -> Val<G> {
    Value::Blk(Blk {
        b: Some(b),
        q,
        ..Blk::default()
    })
}

/// Sets the error and gives up the parse, like `YYABORT` after
/// `bpf_set_error`.
fn fail<G: Gen, T>(cg: &mut G, message: String) -> Option<T> {
    set_error(cg.error(), message);
    None
}

/// The check of grammar.y.in that an address goes with its qualifier.
/// `what` names the kind of address.
fn check_modifier<G: Gen>(cg: &mut G, q: Qual, what: &str) -> Option<()> {
    let name = match q.addr {
        Q_PORT => "port",
        Q_PORTRANGE => "portrange",
        Q_PROTO => "proto",
        Q_PROTOCHAIN => "protochain",
        _ => return Some(()),
    };
    // The message of `proto` on an IPv6 prefix has a space at the end in
    // libpcap.
    let space = if q.addr == Q_PROTO && what == "IPv6 address and prefix length" {
        " "
    } else {
        ""
    };
    fail(cg, format!("'{name}' qualifier applied to {what}{space}"))
}

/// `QSET`.
fn qset<B, A>(proto: i32, dir: i32, addr: i32) -> Value<B, A> {
    Value::Blk(Blk {
        q: Qual {
            proto: proto as u8,
            dir: dir as u8,
            addr: addr as u8,
        },
        ..Blk::default()
    })
}

/// Runs the action of a rule. `None` gives up the parse.
fn act<G: Gen>(act: Act, args: &Args<'_, G::Block, G::Arth>, cg: &mut G) -> Option<Val<G>> {
    let rterm = |b: G::Block| primitive::<G>(b, QERR);
    let atm = |b: G::Block| {
        Value::Blk(Blk {
            b: Some(b),
            ..Blk::default()
        })
    };
    Some(match act {
        Keep => args.value(1),
        Second => args.value(2),
        Inherit => args.zero.clone(),
        Const(v) => Value::Int(v),
        Finish => {
            cg.finish_parse(args.block(2)?)?;
            args.value(1)
        }
        Null => Value::Blk(Blk {
            q: QERR,
            ..Blk::default()
        }),
        And => {
            let b = cg.gen_and(args.block(1)?, args.block(3)?);
            args.value(3).with_block(b)
        }
        Or => {
            let b = cg.gen_or(args.block(1)?, args.block(3)?);
            args.value(3).with_block(b)
        }
        Not => {
            cg.gen_not(args.block(2)?);
            args.value(2)
        }
        Ncode => {
            let q = args.q();
            primitive::<G>(cg.gen_ncode(None, args.num(1), q)?, q)
        }
        Scode => {
            let s = args.str(1)?;
            let q = args.q();
            primitive::<G>(cg.gen_scode(&s, q)?, q)
        }
        HidMask => {
            let s = args.str(1)?;
            let q = args.q();
            check_modifier(cg, q, "IPv4 address and prefix length")?;
            primitive::<G>(cg.gen_mcode(&s, None, args.num(3), q)?, q)
        }
        HidNetmask => {
            let s1 = args.str(1)?;
            let s2 = args.str(3)?;
            let q = args.q();
            check_modifier(cg, q, "IPv4 address and netmask")?;
            primitive::<G>(cg.gen_mcode(&s1, Some(&s2), 0, q)?, q)
        }
        Hid => {
            let s = args.str(1)?;
            let q = args.q();
            check_modifier(cg, q, "IPv4 address")?;
            primitive::<G>(cg.gen_ncode(Some(&s), 0, q)?, q)
        }
        Hid6Mask => {
            let s = args.str(1)?;
            let q = args.q();
            check_modifier(cg, q, "IPv6 address and prefix length")?;
            primitive::<G>(cg.gen_mcode6(&s, args.num(3), q)?, q)
        }
        Hid6 => {
            let s = args.str(1)?;
            let q = args.q();
            check_modifier(cg, q, "IPv6 address")?;
            primitive::<G>(cg.gen_mcode6(&s, 128, q)?, q)
        }
        Ecode => {
            let s = args.str(1)?;
            let q = args.q();
            primitive::<G>(cg.gen_ecode(&s, q)?, q)
        }
        Acode => {
            let s = args.str(1)?;
            let q = args.q();
            primitive::<G>(cg.gen_acode(&s, q)?, q)
        }
        Head => qset(args.int(1), args.int(2), args.int(3)),
        HeadDir => qset(args.int(1), args.int(2), Q_DEFAULT.into()),
        HeadAddr => qset(args.int(1), Q_DEFAULT.into(), args.int(2)),
        HeadConst(addr) => qset(args.int(1), Q_DEFAULT.into(), addr.into()),
        Paren => {
            let mut v = args.blk(1);
            v.b = args.blk(2).b;
            Value::Blk(v)
        }
        ProtoAbbrev => rterm(cg.gen_proto_abbrev(args.int(1))?),
        Relation(reversed) => {
            let (a0, a1) = (args.arth(1)?, args.arth(3)?);
            rterm(cg.gen_relation(args.int(2), a0, a1, reversed)?)
        }
        Other => Value::Blk(Blk {
            b: args.block(1),
            q: QERR,
            ..Blk::default()
        }),
        AtmType => rterm(cg.gen_atmtype_abbrev(args.int(1))?),
        AtmMulti => rterm(cg.gen_atmmulti_abbrev(args.int(1))?),
        Field => {
            let mut v = args.blk(1);
            v.b = args.blk(2).b;
            v.q = QERR;
            Value::Blk(v)
        }
        Mtp2Type => rterm(cg.gen_mtp2type_abbrev(args.int(1))?),
        Broadcast => Value::Block(cg.gen_broadcast(args.int(1))?),
        Multicast => Value::Block(cg.gen_multicast(args.int(1))?),
        Less => Value::Block(cg.gen_less(args.int(2))?),
        Greater => Value::Block(cg.gen_greater(args.int(2))?),
        Byteop => Value::Block(cg.gen_byteop(args.int(3), args.int(2), args.num(4))?),
        Inbound(dir) => Value::Block(cg.gen_inbound_outbound(dir)?),
        Ifindex => Value::Block(cg.gen_ifindex(args.int(2))?),
        Vlan(has) => Value::Block(cg.gen_vlan(if has { args.num(2) } else { 0 }, has)?),
        Mpls(has) => Value::Block(cg.gen_mpls(if has { args.num(2) } else { 0 }, has)?),
        Pppoed => Value::Block(cg.gen_pppoed()?),
        Pppoes(has) => Value::Block(cg.gen_pppoes(if has { args.num(2) } else { 0 }, has)?),
        Geneve(has) => Value::Block(cg.gen_geneve(if has { args.num(2) } else { 0 }, has)?),
        Vxlan(has) => Value::Block(cg.gen_vxlan(if has { args.num(2) } else { 0 }, has)?),
        PfIfname => Value::Block(cg.gen_pf_ifname(&args.str(2)?)?),
        PfRset => Value::Block(cg.gen_pf_ruleset(&args.str(2)?)?),
        PfRnr => Value::Block(cg.gen_pf_rnr(args.int(2))?),
        PfSrnr => Value::Block(cg.gen_pf_srnr(args.int(2))?),
        PfReason => Value::Block(cg.gen_pf_reason(args.int(2))?),
        PfAction => Value::Block(cg.gen_pf_action(args.int(2))?),
        P80211TypeSubtype => {
            let ty = (args.int(2) | args.int(4)) as u32;
            let mask = IEEE80211_FC0_TYPE_MASK | IEEE80211_FC0_SUBTYPE_MASK;
            Value::Block(cg.gen_p80211_type(ty, mask)?)
        }
        P80211Type => {
            Value::Block(cg.gen_p80211_type(args.int(2) as u32, IEEE80211_FC0_TYPE_MASK)?)
        }
        P80211Subtype => {
            let mask = IEEE80211_FC0_TYPE_MASK | IEEE80211_FC0_SUBTYPE_MASK;
            Value::Block(cg.gen_p80211_type(args.int(2) as u32, mask)?)
        }
        P80211Dir => Value::Block(cg.gen_p80211_fcdir(args.int(2) as u32)?),
        TypeNum => {
            let n = args.num(1);
            if n & !IEEE80211_FC0_TYPE_MASK != 0 {
                return fail(cg, format!("invalid 802.11 type value 0x{n:02x}"));
            }
            Value::Int(n as i32)
        }
        TypeName => {
            let s = args.str(1)?;
            match str2tok(&s, IEEE80211_TYPES) {
                Some(v) => Value::Int(v),
                None => return fail(cg, format!("unknown 802.11 type name \"{s}\"")),
            }
        }
        SubtypeNum => {
            let n = args.num(1);
            if n & !IEEE80211_FC0_SUBTYPE_MASK != 0 {
                return fail(cg, format!("invalid 802.11 subtype value 0x{n:02x}"));
            }
            Value::Int(n as i32)
        }
        SubtypeName => {
            let s = args.str(1)?;
            // `$<i>-1` is the type before the word subtype.
            let ty = args.minus_one.int();
            let Some((_, types)) = IEEE80211_TYPE_SUBTYPES.iter().find(|(t, _)| *t == ty) else {
                return fail(cg, "unknown 802.11 type".to_string());
            };
            match str2tok(&s, types) {
                Some(v) => Value::Int(v),
                None => return fail(cg, format!("unknown 802.11 subtype name \"{s}\"")),
            }
        }
        TypeSubtypeName => {
            let s = args.str(1)?;
            let found = IEEE80211_TYPE_SUBTYPES
                .iter()
                .find_map(|(ty, types)| str2tok(&s, types).map(|v| v | ty));
            match found {
                Some(v) => Value::Int(v),
                None => return fail(cg, "unknown 802.11 type name".to_string()),
            }
        }
        Llc => Value::Block(cg.gen_llc()?),
        LlcName => {
            let s = args.str(2)?;
            let b = if s.eq_ignore_ascii_case("i") {
                cg.gen_llc_i()?
            } else if s.eq_ignore_ascii_case("s") {
                cg.gen_llc_s()?
            } else if s.eq_ignore_ascii_case("u") {
                cg.gen_llc_u()?
            } else if let Some(subtype) = str2tok(&s, LLC_S_SUBTYPES) {
                cg.gen_llc_s_subtype(subtype as u32)?
            } else if let Some(subtype) = str2tok(&s, LLC_U_SUBTYPES) {
                cg.gen_llc_u_subtype(subtype as u32)?
            } else {
                return fail(cg, format!("unknown LLC type name \"{s}\""));
            };
            Value::Block(b)
        }
        LlcRnr => Value::Block(cg.gen_llc_s_subtype(LLC_RNR)?),
        ToInt => Value::Int(args.int(1)),
        DirNum => {
            let n = args.num(1);
            if n & !IEEE80211_FC1_DIR_MASK != 0 {
                return fail(cg, format!("invalid 802.11 direction value 0x{n:x}"));
            }
            Value::Int(n as i32)
        }
        DirName => {
            let s = args.str(1)?;
            match str2tok(&s, DIRECTIONS) {
                Some(v) => Value::Int(v),
                None => return fail(cg, "unknown 802.11 direction".to_string()),
            }
        }
        ReasonName => {
            let s = args.str(1)?;
            match str2tok(&s, PFLOG_REASONS) {
                Some(v) => Value::Int(v),
                None => return fail(cg, format!("unknown PF reason \"{s}\"")),
            }
        }
        ActionName => {
            let s = args.str(1)?;
            match str2tok(&s, PFLOG_ACTIONS) {
                Some(v) => Value::Int(v),
                None => return fail(cg, format!("unknown PF action \"{s}\"")),
            }
        }
        Loadi => Value::Arth(cg.gen_loadi(args.num(1))?),
        Load => Value::Arth(cg.gen_load(args.int(1), args.arth(3)?, 1)?),
        LoadSized => Value::Arth(cg.gen_load(args.int(1), args.arth(3)?, args.num(5))?),
        Arth(code) => Value::Arth(cg.gen_arth(code, args.arth(1)?, args.arth(3)?)?),
        Neg => Value::Arth(cg.gen_neg(args.arth(2)?)?),
        Loadlen => Value::Arth(cg.gen_loadlen()?),
        AtmField(ty) => Value::Blk(Blk {
            atmfieldtype: ty,
            ..Blk::default()
        }),
        AtmRelation(reverse) => {
            let ty = args.zero.blk().atmfieldtype;
            atm(cg.gen_atmfield_code(ty, args.num(2), args.int(1), reverse)?)
        }
        AtmFieldValue => {
            let ty = args.zero.blk().atmfieldtype;
            let mut v = Blk {
                atmfieldtype: ty,
                ..Blk::default()
            };
            if ty == A_VPI || ty == A_VCI {
                let jeq = BPF_JEQ.into();
                v.b = Some(cg.gen_atmfield_code(ty, args.num(1), jeq, false)?);
            }
            Value::Blk(v)
        }
        Mtp3Field(ty) => Value::Blk(Blk {
            mtp3fieldtype: ty,
            ..Blk::default()
        }),
        Mtp3Relation(reverse) => {
            let ty = args.zero.blk().mtp3fieldtype;
            atm(cg.gen_mtp3field_code(ty, args.num(2), args.int(1), reverse)?)
        }
        Mtp3FieldValue => {
            let ty = args.zero.blk().mtp3fieldtype;
            let mut v = Blk {
                mtp3fieldtype: ty,
                ..Blk::default()
            };
            let fields = [M_SIO, M_OPC, M_DPC, M_SLS, MH_SIO, MH_OPC, MH_DPC, MH_SLS];
            if fields.contains(&ty) {
                let jeq = BPF_JEQ.into();
                v.b = Some(cg.gen_mtp3field_code(ty, args.num(1), jeq, false)?);
            }
            Value::Blk(v)
        }
    })
}

/// `YYMAXDEPTH` of bison. The stack of states never grows to this size.
const MAX_DEPTH: usize = 10000;

/// Parses a filter expression and calls the code generator on the way, like
/// `pcap_parse`. On failure the error of the code generator is set.
pub fn parse<G: Gen>(text: &[u8], cg: &mut G) -> Option<()> {
    let tables = tables();
    let mut scanner = Scanner::new(text);
    let mut states: Vec<usize> = vec![0];
    let mut values: Vec<Val<G>> = vec![Value::None];
    // The token read and not shifted yet, `yychar` and `yylval`.
    let mut lookahead: Option<(usize, Val<G>)> = None;
    loop {
        if states.len() >= MAX_DEPTH {
            let message = "can't parse filter expression: memory exhausted";
            return fail(cg, message.to_string());
        }
        let state = *states.last()?;
        if state == tables.final_state {
            return Some(());
        }
        let mut entry = Entry::Default;
        if tables.reads.get(state).copied().unwrap_or(false) {
            let terminal = match &lookahead {
                Some((terminal, _)) => *terminal,
                None => {
                    let (terminal, value) = match scanner.lex(cg.error()) {
                        Some(token) => (tables.terminal(&token), Value::from_token(token)),
                        None => (END, Value::None),
                    };
                    lookahead = Some((terminal, value));
                    terminal
                }
            };
            entry = tables.action(state, terminal);
        }
        if entry == Entry::Default {
            entry = match tables.defaults.get(state).copied().flatten() {
                Some(rule) => Entry::Reduce(rule),
                None => Entry::Error,
            };
        }
        match entry {
            Entry::Shift(to) => {
                let (_, value) = lookahead.take()?;
                states.push(to);
                values.push(value);
            }
            Entry::Reduce(rule) => {
                let &(lhs, len, rule_act) = tables.rules.get(rule)?;
                let base = values.len().checked_sub(len)?;
                let rhs = values.split_off(base);
                states.truncate(base);
                let none = Value::None;
                let args = Args {
                    rhs: &rhs,
                    zero: values.last().unwrap_or(&none),
                    minus_one: base
                        .checked_sub(2)
                        .and_then(|i| values.get(i))
                        .unwrap_or(&none),
                };
                let value = act(rule_act, &args, cg)?;
                let to = tables.goto(*states.last()?, lhs)?;
                states.push(to);
                values.push(value);
            }
            Entry::Default | Entry::Error => {
                let message = "can't parse filter expression: syntax error";
                return fail(cg, message.to_string());
            }
        }
    }
}

/// The terminal `$end`, what the scanner gives at the end of the text.
const END: usize = 0;
/// The terminal `$undefined`, for a token that the grammar does not know.
const UNDEFINED: usize = 1;

/// An entry of the action table. `Default` takes the default reduction of
/// the state, or gives a syntax error when the state has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Default,
    Shift(usize),
    Reduce(usize),
    Error,
}

/// The tables of the parser, like `yytable`, `yydefact` and `yypgoto` of
/// bison, unpacked.
struct Tables {
    terminals: usize,
    nonterminals: usize,
    /// The terminal of each token name, upper case without `_`, and of each
    /// quoted character.
    terminal_of: HashMap<String, usize>,
    /// The left side, the length and the action of each rule. Rule 0 is
    /// `$accept: prog $end`.
    rules: Vec<(usize, usize, Act)>,
    /// `terminals` entries for each state.
    actions: Vec<Entry>,
    defaults: Vec<Option<usize>>,
    /// Whether a state looks at the next token, where `yypact` is not
    /// `YYPACT_NINF` in bison.
    reads: Vec<bool>,
    /// `nonterminals` entries for each state.
    gotos: Vec<Option<usize>>,
    /// `YYFINAL`, the state after `$end`, where the parse is accepted.
    final_state: usize,
}

impl Tables {
    fn action(&self, state: usize, terminal: usize) -> Entry {
        let at = state * self.terminals + terminal;
        self.actions.get(at).copied().unwrap_or(Entry::Error)
    }

    fn goto(&self, state: usize, lhs: usize) -> Option<usize> {
        let at = state * self.nonterminals + lhs.checked_sub(self.terminals)?;
        self.gotos.get(at).copied().flatten()
    }

    /// The terminal of a token, `YYTRANSLATE`.
    fn terminal(&self, token: &Token) -> usize {
        let name = match token {
            Token::Char(c) => format!("'{}'", char::from(*c)),
            _ => {
                let debug = format!("{token:?}");
                debug
                    .split('(')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase()
            }
        };
        self.terminal_of.get(&name).copied().unwrap_or(UNDEFINED)
    }
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| build().0)
}

const WORDS: usize = 3;

/// A set of terminals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Set([u64; WORDS]);

impl Set {
    fn insert(&mut self, t: usize) {
        if let Some(word) = self.0.get_mut(t / 64) {
            *word |= 1 << (t % 64);
        }
    }

    fn remove(&mut self, t: usize) {
        if let Some(word) = self.0.get_mut(t / 64) {
            *word &= !(1 << (t % 64));
        }
    }

    fn contains(&self, t: usize) -> bool {
        self.0
            .get(t / 64)
            .is_some_and(|word| word >> (t % 64) & 1 == 1)
    }

    /// Adds the members of `other` and tells whether any of them is new.
    fn add(&mut self, other: &Set) -> bool {
        let mut changed = false;
        for (word, more) in self.0.iter_mut().zip(other.0) {
            changed |= more & !*word != 0;
            *word |= more;
        }
        changed
    }

    fn and(&self, other: &Set) -> Set {
        let mut set = *self;
        for (word, other) in set.0.iter_mut().zip(other.0) {
            *word &= other;
        }
        set
    }

    fn len(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }

    fn iter(self) -> impl Iterator<Item = usize> {
        (0..WORDS * 64).filter(move |&t| self.contains(t))
    }
}

/// A rule with its symbols as numbers.
struct Production {
    lhs: usize,
    rhs: Vec<usize>,
    /// The precedence level of the rule, 0 for none.
    prec: usize,
}

impl Production {
    fn next(&self, dot: usize) -> Option<usize> {
        self.rhs.get(dot).copied()
    }

    fn rest(&self, dot: usize) -> &[usize] {
        self.rhs.get(dot..).unwrap_or_default()
    }
}

/// An LR(0) state, its kernel items as rule and position, the nonterminals
/// of its closure, and its transitions.
struct State {
    kernel: Vec<(usize, usize)>,
    closure: Vec<usize>,
    gotos: BTreeMap<usize, usize>,
}

/// FIRST of a sequence of symbols and whether the sequence can be empty.
fn first_of(first: &[Set], nullable: &[bool], seq: &[usize]) -> (Set, bool) {
    let mut set = Set::default();
    for &s in seq {
        if let Some(f) = first.get(s) {
            set.add(f);
        }
        if !nullable.get(s).copied().unwrap_or(false) {
            return (set, false);
        }
    }
    (set, true)
}

/// Builds the tables the way bison does for an LALR(1) parser with default
/// reductions in all states, and counts the shift/reduce and
/// reduce/reduce conflicts.
fn build() -> (Tables, usize, usize) {
    // Symbols are numbered like in bison, the terminals first.
    let mut names: Vec<&'static str> = vec!["$end", "$undefined"];
    let add = |names: &mut Vec<&'static str>, name: &'static str| {
        if !names.contains(&name) {
            names.push(name);
        }
    };
    for name in TOKENS {
        add(&mut names, name);
    }
    for (_, tokens) in PRECEDENCE {
        for name in *tokens {
            add(&mut names, name);
        }
    }
    for rule in GRAMMAR {
        for name in rule.rhs.iter().filter(|name| name.starts_with('\'')) {
            add(&mut names, name);
        }
    }
    let terminals = names.len();
    assert!(terminals <= WORDS * 64, "too many terminals");
    add(&mut names, "$accept");
    for rule in GRAMMAR {
        add(&mut names, rule.lhs);
    }
    let symbols = names.len();
    let index: HashMap<&str, usize> = names.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let symbol = |name: &str| index.get(name).copied().unwrap_or(UNDEFINED);

    let mut prec = vec![(0, Assoc::Left); terminals];
    for (level, (assoc, tokens)) in PRECEDENCE.iter().enumerate() {
        for name in *tokens {
            if let Some(p) = prec.get_mut(symbol(name)) {
                *p = (level + 1, *assoc);
            }
        }
    }
    let level = |t: usize| prec.get(t).map_or(0, |p| p.0);

    let mut productions = vec![Production {
        lhs: symbol("$accept"),
        rhs: vec![symbol("prog"), END],
        prec: 0,
    }];
    let mut acts = vec![Keep];
    for rule in GRAMMAR {
        let rhs: Vec<usize> = rule.rhs.iter().map(|name| symbol(name)).collect();
        // A rule takes the precedence of its last terminal, or of %prec.
        let prec = match rule.prec {
            Some(name) => level(symbol(name)),
            None => rhs
                .iter()
                .rev()
                .find(|&&s| s < terminals)
                .map_or(0, |&t| level(t)),
        };
        productions.push(Production {
            lhs: symbol(rule.lhs),
            rhs,
            prec,
        });
        acts.push(rule.act);
    }
    let mut rules_of = vec![Vec::new(); symbols];
    for (r, p) in productions.iter().enumerate() {
        if let Some(rules) = rules_of.get_mut(p.lhs) {
            rules.push(r);
        }
    }
    let rules_of = |s: usize| rules_of.get(s).map_or(&[][..], Vec::as_slice);
    let production = |r: usize| productions.get(r);

    let mut nullable = vec![false; symbols];
    let mut first = vec![Set::default(); symbols];
    for (t, f) in first.iter_mut().enumerate().take(terminals) {
        f.insert(t);
    }
    loop {
        let mut changed = false;
        for p in &productions {
            let (set, empty) = first_of(&first, &nullable, &p.rhs);
            if let Some(f) = first.get_mut(p.lhs) {
                changed |= f.add(&set);
            }
            if let Some(n) = nullable.get_mut(p.lhs)
                && empty
                && !*n
            {
                *n = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // The LR(0) states.
    let closure = |kernel: &[(usize, usize)]| {
        let mut list: Vec<usize> = Vec::new();
        for &(r, dot) in kernel {
            if let Some(s) = production(r).and_then(|p| p.next(dot))
                && s >= terminals
                && !list.contains(&s)
            {
                list.push(s);
            }
        }
        let mut i = 0;
        while let Some(&c) = list.get(i) {
            for &r in rules_of(c) {
                if let Some(&s) = production(r).and_then(|p| p.rhs.first())
                    && s >= terminals
                    && !list.contains(&s)
                {
                    list.push(s);
                }
            }
            i += 1;
        }
        list
    };
    let mut states = vec![State {
        kernel: vec![(0, 0)],
        closure: Vec::new(),
        gotos: BTreeMap::new(),
    }];
    let mut by_kernel: HashMap<Vec<(usize, usize)>, usize> = HashMap::from([(vec![(0, 0)], 0)]);
    let mut s = 0;
    while let Some(kernel) = states.get(s).map(|state| state.kernel.clone()) {
        let list = closure(&kernel);
        let items = kernel.iter().copied().chain(
            list.iter()
                .flat_map(|&c| rules_of(c).iter().map(|&r| (r, 0))),
        );
        let mut moves: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
        for (r, dot) in items {
            if let Some(x) = production(r).and_then(|p| p.next(dot)) {
                moves.entry(x).or_default().push((r, dot + 1));
            }
        }
        let mut gotos = BTreeMap::new();
        for (x, mut target) in moves {
            target.sort_unstable();
            target.dedup();
            let to = match by_kernel.get(&target) {
                Some(&to) => to,
                None => {
                    let to = states.len();
                    by_kernel.insert(target.clone(), to);
                    states.push(State {
                        kernel: target,
                        closure: Vec::new(),
                        gotos: BTreeMap::new(),
                    });
                    to
                }
            };
            gotos.insert(x, to);
        }
        if let Some(state) = states.get_mut(s) {
            state.closure = list;
            state.gotos = gotos;
        }
        s += 1;
    }

    // The LALR(1) lookaheads. `la` has a set for each kernel item. The
    // lookaheads of the closure come from the kernel, and every item passes
    // its lookaheads on to the item after its next symbol.
    let closure_lookaheads = |state: &State, kernel_la: &[Set]| {
        let mut la = vec![Set::default(); symbols];
        loop {
            let mut changed = false;
            let kernel = state.kernel.iter().zip(kernel_la.iter().copied());
            let closure = state
                .closure
                .iter()
                .flat_map(|&c| rules_of(c).iter().map(|&r| (r, 0)))
                .map(|(r, dot)| {
                    let lhs = production(r).map_or(0, |p| p.lhs);
                    ((r, dot), la.get(lhs).copied().unwrap_or_default())
                });
            let items: Vec<((usize, usize), Set)> = kernel
                .map(|(&item, set)| (item, set))
                .chain(closure)
                .collect();
            for ((r, dot), set) in items {
                let Some(p) = production(r) else { continue };
                if let Some(b) = p.next(dot)
                    && b >= terminals
                {
                    let (mut add, empty) = first_of(&first, &nullable, p.rest(dot + 1));
                    if empty {
                        add.add(&set);
                    }
                    if let Some(l) = la.get_mut(b) {
                        changed |= l.add(&add);
                    }
                }
            }
            if !changed {
                return la;
            }
        }
    };
    let mut la: Vec<Vec<Set>> = states
        .iter()
        .map(|state| vec![Set::default(); state.kernel.len()])
        .collect();
    loop {
        let mut changed = false;
        for (s, state) in states.iter().enumerate() {
            let kernel_la = la.get(s).cloned().unwrap_or_default();
            let nt_la = closure_lookaheads(state, &kernel_la);
            let kernel = state.kernel.iter().copied().zip(kernel_la.iter().copied());
            let closure = state.closure.iter().flat_map(|&c| {
                let set = nt_la.get(c).copied().unwrap_or_default();
                rules_of(c).iter().map(move |&r| ((r, 0), set))
            });
            for ((r, dot), set) in kernel.chain(closure) {
                let Some(x) = production(r).and_then(|p| p.next(dot)) else {
                    continue;
                };
                let Some(&to) = state.gotos.get(&x) else {
                    continue;
                };
                let at = states
                    .get(to)
                    .and_then(|target| target.kernel.binary_search(&(r, dot + 1)).ok());
                if let Some(l) = at.and_then(|at| la.get_mut(to).and_then(|l| l.get_mut(at))) {
                    changed |= l.add(&set);
                }
            }
        }
        if !changed {
            break;
        }
    }

    // The actions, with conflicts settled by precedence the way bison does
    // it, then by shifting, then by the earlier rule.
    let mut actions = Vec::with_capacity(states.len() * terminals);
    let mut defaults = Vec::with_capacity(states.len());
    let mut reads = Vec::with_capacity(states.len());
    let mut shift_reduce = 0;
    let mut reduce_reduce = 0;
    for (s, state) in states.iter().enumerate() {
        let kernel_la = la.get(s).cloned().unwrap_or_default();
        let nt_la = closure_lookaheads(state, &kernel_la);
        let mut reductions: Vec<(usize, Set)> = Vec::new();
        for (&(r, dot), set) in state.kernel.iter().zip(kernel_la) {
            if production(r).is_some_and(|p| p.rhs.len() == dot) {
                reductions.push((r, set));
            }
        }
        for &c in &state.closure {
            for &r in rules_of(c) {
                if production(r).is_some_and(|p| p.rhs.is_empty()) {
                    reductions.push((r, nt_la.get(c).copied().unwrap_or_default()));
                }
            }
        }
        reductions.sort_by_key(|(r, _)| *r);
        let shifts: Vec<(usize, usize)> = state
            .gotos
            .iter()
            .filter(|(x, _)| **x < terminals)
            .map(|(x, to)| (*x, *to))
            .collect();
        let consistent = reductions.len() <= 1 && (reductions.is_empty() || shifts.is_empty());

        let mut row = vec![Entry::Default; terminals];
        let mut shift_set = Set::default();
        for (t, _) in &shifts {
            shift_set.insert(*t);
        }
        let mut errors = Vec::new();
        if !consistent {
            for (r, set) in &mut reductions {
                let rule_prec = production(*r).map_or(0, |p| p.prec);
                if rule_prec == 0 || set.and(&shift_set).len() == 0 {
                    continue;
                }
                for t in set.and(&shift_set).iter() {
                    let (token_prec, assoc) = prec.get(t).copied().unwrap_or((0, Assoc::Left));
                    if token_prec == 0 {
                        continue;
                    }
                    if token_prec < rule_prec || (token_prec == rule_prec && assoc == Assoc::Left) {
                        shift_set.remove(t);
                    } else if token_prec > rule_prec {
                        set.remove(t);
                    } else {
                        shift_set.remove(t);
                        set.remove(t);
                        errors.push(t);
                    }
                }
            }
            let mut all = Set::default();
            for (_, set) in &reductions {
                all.add(set);
            }
            shift_reduce += all.and(&shift_set).len();
            for t in all.iter() {
                let count = reductions.iter().filter(|(_, set)| set.contains(t)).count();
                reduce_reduce += count.saturating_sub(1);
            }
            for (r, set) in reductions.iter().rev() {
                for t in set.iter() {
                    if let Some(entry) = row.get_mut(t) {
                        *entry = Entry::Reduce(*r);
                    }
                }
            }
        }
        for (t, to) in &shifts {
            if shift_set.contains(*t)
                && let Some(entry) = row.get_mut(*t)
            {
                *entry = Entry::Shift(*to);
            }
        }
        for t in errors {
            if let Some(entry) = row.get_mut(t) {
                *entry = Entry::Error;
            }
        }
        let mut default = None;
        if consistent {
            default = reductions.first().map(|(r, _)| *r);
        } else {
            let mut max = 0;
            for (r, _) in &reductions {
                let count = row.iter().filter(|&&e| e == Entry::Reduce(*r)).count();
                if count > max {
                    max = count;
                    default = Some(*r);
                }
            }
            if let Some(r) = default {
                for entry in &mut row {
                    if *entry == Entry::Reduce(r) {
                        *entry = Entry::Default;
                    }
                }
            }
        }
        if default.is_none() {
            for entry in &mut row {
                if *entry == Entry::Error {
                    *entry = Entry::Default;
                }
            }
        }
        reads.push(row.iter().any(|&e| e != Entry::Default));
        defaults.push(default);
        actions.extend(row);
    }

    let nonterminals = symbols - terminals;
    let mut gotos = vec![None; states.len() * nonterminals];
    for (s, state) in states.iter().enumerate() {
        for (&x, &to) in &state.gotos {
            if let Some(nt) = x.checked_sub(terminals)
                && let Some(entry) = gotos.get_mut(s * nonterminals + nt)
            {
                *entry = Some(to);
            }
        }
    }
    let final_state = by_kernel.get(&vec![(0, 2)]).copied().unwrap_or(usize::MAX);
    let terminal_of = names
        .iter()
        .take(terminals)
        .enumerate()
        .map(|(t, name)| {
            let key = if name.starts_with('\'') {
                name.to_string()
            } else {
                name.replace('_', "")
            };
            (key, t)
        })
        .collect();
    let rules = productions
        .iter()
        .zip(acts)
        .map(|(p, act)| (p.lhs, p.rhs.len(), act))
        .collect();
    let tables = Tables {
        terminals,
        nonterminals,
        terminal_of,
        rules,
        actions,
        defaults,
        reads,
        gotos,
        final_state,
    };
    (tables, shift_reduce, reduce_reduce)
}

#[cfg(test)]
mod tests {
    use super::super::scanner::KEYWORDS;
    use super::*;
    use crate::upstream_test::of_this_system;
    use std::collections::BTreeSet;

    fn source(file: &str) -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream-libpcap");
        std::fs::read_to_string(root.join(file)).expect("a file of libpcap")
    }

    /// A rule of grammar.y.in as written there.
    struct SourceRule {
        lhs: String,
        rhs: Vec<String>,
        prec: Option<String>,
        action: String,
    }

    /// Reads the rules between the two `%%` of grammar.y.in.
    fn source_rules() -> Vec<SourceRule> {
        let text = source("grammar.y.in");
        let body = text.split("\n%%\n").nth(1).expect("the rules");
        let chars: Vec<char> = body.chars().collect();
        let mut words: Vec<String> = Vec::new();
        let mut i = 0;
        while let Some(&c) = chars.get(i) {
            let rest: String = chars.iter().skip(i).take(2).collect();
            if c.is_whitespace() {
                i += 1;
            } else if rest == "/*" {
                while chars.iter().skip(i).take(2).collect::<String>() != "*/" {
                    i += 1;
                }
                i += 2;
            } else if c == '{' {
                let mut depth = 0;
                let mut action = String::new();
                loop {
                    let c = *chars.get(i).expect("the end of an action");
                    depth += match c {
                        '{' => 1,
                        '}' => -1,
                        _ => 0,
                    };
                    action.push(c);
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
                words.push(action);
            } else if c == '\'' {
                words.push(chars.iter().skip(i).take(3).collect());
                i += 3;
            } else if c == ':' || c == ';' || c == '|' {
                words.push(c.to_string());
                i += 1;
            } else {
                let word: String = chars
                    .iter()
                    .skip(i)
                    .take_while(|c| c.is_alphanumeric() || **c == '_' || **c == '%')
                    .collect();
                assert!(!word.is_empty(), "{c}");
                i += word.chars().count();
                words.push(word);
            }
        }
        let mut rules = Vec::new();
        let mut lhs = String::new();
        let new = |lhs: &str| SourceRule {
            lhs: lhs.to_string(),
            rhs: Vec::new(),
            prec: None,
            action: String::new(),
        };
        let mut rule = new("");
        let mut words = words.into_iter().peekable();
        while let Some(word) = words.next() {
            if words.peek().is_some_and(|next| next == ":") {
                words.next();
                lhs = word;
                rule = new(&lhs);
            } else if word == "|" || word == ";" {
                rules.push(std::mem::replace(&mut rule, new(&lhs)));
            } else if word == "%prec" {
                rule.prec = words.next();
            } else if word.starts_with('{') {
                rule.action = word;
            } else {
                rule.rhs.push(word);
            }
        }
        rules
    }

    /// The text of an action without its braces.
    fn inner(action: &str) -> &str {
        action
            .strip_prefix('{')
            .and_then(|a| a.strip_suffix('}'))
            .unwrap_or(action)
            .trim()
    }

    #[test]
    fn rules_match_the_grammar_of_libpcap() {
        let rules = source_rules();
        assert_eq!(rules.len(), GRAMMAR.len());
        for (ours, theirs) in GRAMMAR.iter().zip(&rules) {
            let rhs: Vec<&str> = theirs.rhs.iter().map(String::as_str).collect();
            assert_eq!((ours.lhs, ours.rhs), (theirs.lhs.as_str(), &rhs[..]));
            assert_eq!(ours.prec, theirs.prec.as_deref(), "{}", theirs.lhs);
            let action = inner(&theirs.action);
            let keep = action.is_empty() || action == "$$ = $1;";
            // `reason: NUM` converts `$1` to the type of `$$` without a cast.
            let converts = ours.act == ToInt && theirs.lhs == "reason";
            assert_eq!(ours.act == Keep || converts, keep, "{} {rhs:?}", theirs.lhs);
        }
    }

    impl Act {
        /// The functions that the action calls.
        fn calls(self) -> &'static [&'static str] {
            match self {
                Keep | Second | Inherit | Const(_) | Null | Head | HeadDir | HeadAddr
                | HeadConst(_) | Paren | Other | Field | TypeNum | SubtypeNum | ToInt | DirNum
                | DirName | AtmField(_) | Mtp3Field(_) => &[],
                Finish => &["finish_parse"],
                And => &["gen_and"],
                Or => &["gen_or"],
                Not => &["gen_not"],
                Ncode | Hid => &["gen_ncode"],
                Scode => &["gen_scode"],
                HidMask | HidNetmask => &["gen_mcode"],
                Hid6Mask | Hid6 => &["gen_mcode6"],
                Ecode => &["gen_ecode"],
                Acode => &["gen_acode"],
                ProtoAbbrev => &["gen_proto_abbrev"],
                Relation(_) => &["gen_relation"],
                AtmType => &["gen_atmtype_abbrev"],
                AtmMulti => &["gen_atmmulti_abbrev"],
                Mtp2Type => &["gen_mtp2type_abbrev"],
                Broadcast => &["gen_broadcast"],
                Multicast => &["gen_multicast"],
                Less => &["gen_less"],
                Greater => &["gen_greater"],
                Byteop => &["gen_byteop"],
                Inbound(_) => &["gen_inbound_outbound"],
                Ifindex => &["gen_ifindex"],
                Vlan(_) => &["gen_vlan"],
                Mpls(_) => &["gen_mpls"],
                Pppoed => &["gen_pppoed"],
                Pppoes(_) => &["gen_pppoes"],
                Geneve(_) => &["gen_geneve"],
                Vxlan(_) => &["gen_vxlan"],
                PfIfname => &["gen_pf_ifname"],
                PfRset => &["gen_pf_ruleset"],
                PfRnr => &["gen_pf_rnr"],
                PfSrnr => &["gen_pf_srnr"],
                PfReason => &["gen_pf_reason"],
                PfAction => &["gen_pf_action"],
                P80211TypeSubtype | P80211Type | P80211Subtype => &["gen_p80211_type"],
                P80211Dir => &["gen_p80211_fcdir"],
                TypeName | SubtypeName | TypeSubtypeName => &["str2tok"],
                Llc => &["gen_llc"],
                LlcName => &[
                    "gen_llc_i",
                    "gen_llc_s",
                    "gen_llc_s_subtype",
                    "gen_llc_u",
                    "gen_llc_u_subtype",
                    "str2tok",
                ],
                LlcRnr => &["gen_llc_s_subtype"],
                ReasonName => &["pfreason_to_num"],
                ActionName => &["pfaction_to_num"],
                Loadi => &["gen_loadi"],
                Load | LoadSized => &["gen_load"],
                Arth(_) => &["gen_arth"],
                Neg => &["gen_neg"],
                Loadlen => &["gen_loadlen"],
                AtmRelation(_) | AtmFieldValue => &["gen_atmfield_code"],
                Mtp3Relation(_) | Mtp3FieldValue => &["gen_mtp3field_code"],
            }
        }

        /// The constant that the action uses.
        fn constant(self) -> Option<i64> {
            match self {
                Const(v) | Arth(v) | AtmField(v) | Mtp3Field(v) => Some(v.into()),
                HeadConst(v) => Some(v.into()),
                _ => None,
            }
        }

        /// The flag that the action passes as the last argument.
        fn flag(self) -> Option<bool> {
            match self {
                Relation(f) | AtmRelation(f) | Mtp3Relation(f) | Vlan(f) | Mpls(f) | Pppoes(f)
                | Geneve(f) | Vxlan(f) => Some(f),
                Inbound(dir) => Some(dir == 1),
                _ => None,
            }
        }
    }

    /// The words of C code, with the character after each.
    fn identifiers(code: &str) -> Vec<(String, Option<char>)> {
        let mut out = Vec::new();
        let mut word = String::new();
        for c in code.chars().chain(Some(' ')) {
            if c.is_alphanumeric() || c == '_' {
                word.push(c);
            } else if !word.is_empty() {
                out.push((std::mem::take(&mut word), Some(c)));
            }
        }
        out
    }

    #[test]
    fn actions_call_the_functions_of_libpcap() {
        for (ours, theirs) in GRAMMAR.iter().zip(source_rules()) {
            let called: BTreeSet<String> = identifiers(&theirs.action)
                .into_iter()
                .filter(|(word, next)| {
                    *next == Some('(')
                        && (word.starts_with("gen_")
                            || word.ends_with("_to_num")
                            || word == "finish_parse"
                            || word == "str2tok")
                })
                .map(|(word, _)| word)
                .collect();
            let expected: BTreeSet<String> =
                ours.act.calls().iter().map(|s| s.to_string()).collect();
            assert_eq!(called, expected, "{} {:?}", ours.lhs, ours.rhs);
        }
    }

    #[test]
    fn constants_and_flags_match_the_actions() {
        let defines = defines(&["gencode.h", "pcap/bpf.h"]);
        for (ours, theirs) in GRAMMAR.iter().zip(source_rules()) {
            let action = inner(&theirs.action);
            if let Some(value) = ours.act.constant() {
                let named = identifiers(action)
                    .into_iter()
                    .rev()
                    .find_map(|(word, _)| defines.get(&word).copied());
                let quoted = action
                    .split('\'')
                    .nth(1)
                    .and_then(|c| c.bytes().next())
                    .map(i64::from);
                assert_eq!(Some(value), named.or(quoted), "{} {:?}", ours.lhs, ours.rhs);
            }
            if let Some(flag) = ours.act.flag() {
                assert_eq!(flag, action.contains(", 1)"), "{} {:?}", ours.lhs, ours.rhs);
            }
        }
    }

    /// Reads a table `{ value, name }` of grammar.y.in with the entries of
    /// this system.
    fn source_table(name: &str, defines: &BTreeMap<String, i64>) -> Vec<(i64, String)> {
        let text = of_this_system(&source("grammar.y.in"));
        let start = text.find(&format!("{name}[] = {{")).expect(name);
        let mut out = Vec::new();
        for line in text.get(start..).unwrap_or_default().lines().skip(1) {
            let line = line.split("/*").next().unwrap_or_default().trim();
            if line.starts_with("{ 0, NULL }") {
                break;
            }
            let entry = line.trim_end_matches(',').trim_matches(['{', '}']);
            let (value, name) = entry.split_once(',').expect(line);
            let value = value
                .split('|')
                .map(|part| *defines.get(part.trim()).expect(part))
                .fold(0, |all, part| all | part);
            out.push((value, name.trim().trim_matches('"').to_string()));
        }
        out
    }

    #[test]
    fn tables_match_the_grammar_of_libpcap() {
        let defines = defines(&["ieee80211.h", "llc.h", "pflog.h"]);
        let tables: [(&str, &[Tok]); 8] = [
            ("ieee80211_types", IEEE80211_TYPES),
            ("ieee80211_mgt_subtypes", IEEE80211_MGT_SUBTYPES),
            ("ieee80211_ctl_subtypes", IEEE80211_CTL_SUBTYPES),
            ("ieee80211_data_subtypes", IEEE80211_DATA_SUBTYPES),
            ("llc_s_subtypes", LLC_S_SUBTYPES),
            ("llc_u_subtypes", LLC_U_SUBTYPES),
            ("pflog_reasons", PFLOG_REASONS),
            ("pflog_actions", PFLOG_ACTIONS),
        ];
        for (name, ours) in tables {
            let ours: Vec<(i64, String)> = ours
                .iter()
                .map(|(v, s)| (i64::from(*v), s.to_string()))
                .collect();
            assert_eq!(ours, source_table(name, &defines), "{name}");
        }
        let theirs = source_table("ieee80211_type_subtypes", &defines);
        assert_eq!(theirs.len(), IEEE80211_TYPE_SUBTYPES.len());
        for ((ty, toks), (value, name)) in IEEE80211_TYPE_SUBTYPES.iter().zip(theirs) {
            assert_eq!(i64::from(*ty), value);
            let named = tables.iter().find(|(n, _)| *n == name).map(|(_, t)| *t);
            assert_eq!(named, Some(*toks), "{name}");
        }
        for (value, name) in DIRECTIONS {
            let define = format!("IEEE80211_FC1_DIR_{}", name.to_uppercase());
            assert_eq!(defines.get(&define), Some(&i64::from(*value)), "{name}");
        }
        let get = |name: &str| defines.get(name).copied();
        assert_eq!(
            get("IEEE80211_FC0_TYPE_MASK"),
            Some(IEEE80211_FC0_TYPE_MASK.into())
        );
        assert_eq!(
            get("IEEE80211_FC0_SUBTYPE_MASK"),
            Some(IEEE80211_FC0_SUBTYPE_MASK.into())
        );
        assert_eq!(get("LLC_RNR"), Some(LLC_RNR.into()));
    }

    #[test]
    fn declarations_match_the_grammar_of_libpcap() {
        let text = source("grammar.y.in");
        let mut tokens = Vec::new();
        let mut precedence = Vec::new();
        let mut expect = None;
        for line in text.lines() {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("%token") => tokens.extend(words),
                Some("%left") => precedence.push((Assoc::Left, words.collect::<Vec<_>>())),
                Some("%nonassoc") => precedence.push((Assoc::Nonassoc, words.collect())),
                Some("%expect") => expect = words.next().and_then(|n| n.parse().ok()),
                _ => {}
            }
        }
        assert_eq!(tokens, TOKENS);
        let ours: Vec<(Assoc, Vec<&str>)> =
            PRECEDENCE.iter().map(|(a, t)| (*a, t.to_vec())).collect();
        assert_eq!(precedence, ours);
        let (_, shift_reduce, reduce_reduce) = build();
        assert_eq!(Some(shift_reduce), expect);
        assert_eq!(reduce_reduce, 0);
    }

    #[test]
    fn every_symbol_is_known_and_every_token_is_used() {
        let lhs: BTreeSet<&str> = GRAMMAR.iter().map(|r| r.lhs).collect();
        let mut used = BTreeSet::new();
        for rule in GRAMMAR {
            for name in rule.rhs.iter().chain(&rule.prec) {
                let known = lhs.contains(name)
                    || TOKENS.contains(name)
                    || name.starts_with('\'')
                    || PRECEDENCE.iter().any(|(_, t)| t.contains(name));
                assert!(known, "{name}");
                used.insert(*name);
            }
        }
        for token in TOKENS.iter().filter(|t| **t != "LEX_ERROR") {
            assert!(used.contains(token), "{token}");
        }
    }

    #[test]
    fn tokens_of_the_scanner_have_terminals() {
        let tables = tables();
        for (word, token) in KEYWORDS {
            assert_ne!(tables.terminal(token), UNDEFINED, "{word}");
        }
        let others = [
            Token::Num(1),
            Token::Id(String::new()),
            Token::Eid(None),
            Token::Hid(String::new()),
            Token::Hid6(None),
            Token::Aid(String::new()),
            Token::Geq,
            Token::Leq,
            Token::Neq,
            Token::Lsh,
            Token::Rsh,
            Token::LexError,
            Token::Char(b'('),
            Token::Char(b'^'),
        ];
        for token in others {
            assert_ne!(tables.terminal(&token), UNDEFINED, "{token:?}");
        }
        assert_eq!(tables.terminal(&Token::Char(b'@')), UNDEFINED);
    }

    /// A code generator that writes down its calls. Blocks and arithmetic
    /// values are numbered from 1 in the order they are made.
    #[derive(Default)]
    struct Recorder {
        log: Vec<String>,
        made: usize,
        error: Option<String>,
        /// Calls that start so fail.
        fail: &'static str,
    }

    impl Recorder {
        fn make(&mut self, line: String) -> Option<usize> {
            if !self.fail.is_empty() && line.starts_with(self.fail) {
                set_error(&mut self.error, format!("failed {line}"));
                return None;
            }
            self.log.push(line);
            self.made += 1;
            Some(self.made)
        }
    }

    fn q(q: Qual) -> String {
        format!("[{} {} {}]", q.proto, q.dir, q.addr)
    }

    impl Gen for Recorder {
        type Block = usize;
        type Arth = usize;

        fn error(&mut self) -> &mut Option<String> {
            &mut self.error
        }
        fn finish_parse(&mut self, p: usize) -> Option<()> {
            self.log.push(format!("finish {p}"));
            Some(())
        }
        fn gen_loadi(&mut self, val: u32) -> Option<usize> {
            self.make(format!("loadi {val}"))
        }
        fn gen_load(&mut self, proto: i32, inst: usize, size: u32) -> Option<usize> {
            self.make(format!("load {proto} {inst} {size}"))
        }
        fn gen_loadlen(&mut self) -> Option<usize> {
            self.make("loadlen".to_string())
        }
        fn gen_neg(&mut self, a: usize) -> Option<usize> {
            self.make(format!("neg {a}"))
        }
        fn gen_arth(&mut self, code: i32, a0: usize, a1: usize) -> Option<usize> {
            self.make(format!("arth {code} {a0} {a1}"))
        }
        fn gen_and(&mut self, b0: usize, b1: usize) -> usize {
            self.log.push(format!("and {b0} {b1}"));
            b1
        }
        fn gen_or(&mut self, b0: usize, b1: usize) -> usize {
            self.log.push(format!("or {b0} {b1}"));
            b1
        }
        fn gen_not(&mut self, b: usize) {
            self.log.push(format!("not {b}"));
        }
        fn gen_scode(&mut self, name: &str, qual: Qual) -> Option<usize> {
            self.make(format!("scode {name} {}", q(qual)))
        }
        fn gen_ecode(&mut self, s: &str, qual: Qual) -> Option<usize> {
            self.make(format!("ecode {s} {}", q(qual)))
        }
        fn gen_acode(&mut self, s: &str, qual: Qual) -> Option<usize> {
            self.make(format!("acode {s} {}", q(qual)))
        }
        fn gen_mcode(&mut self, s1: &str, s2: Option<&str>, len: u32, qual: Qual) -> Option<usize> {
            let s2 = s2.unwrap_or("-");
            self.make(format!("mcode {s1} {s2} {len} {}", q(qual)))
        }
        fn gen_mcode6(&mut self, s: &str, masklen: u32, qual: Qual) -> Option<usize> {
            self.make(format!("mcode6 {s} {masklen} {}", q(qual)))
        }
        fn gen_ncode(&mut self, s: Option<&str>, v: u32, qual: Qual) -> Option<usize> {
            let s = s.unwrap_or("-");
            self.make(format!("ncode {s} {v} {}", q(qual)))
        }
        fn gen_proto_abbrev(&mut self, proto: i32) -> Option<usize> {
            self.make(format!("proto_abbrev {proto}"))
        }
        fn gen_relation(&mut self, code: i32, a0: usize, a1: usize, rev: bool) -> Option<usize> {
            self.make(format!("relation {code} {a0} {a1} {}", u8::from(rev)))
        }
        fn gen_less(&mut self, n: i32) -> Option<usize> {
            self.make(format!("less {n}"))
        }
        fn gen_greater(&mut self, n: i32) -> Option<usize> {
            self.make(format!("greater {n}"))
        }
        fn gen_byteop(&mut self, op: i32, idx: i32, val: u32) -> Option<usize> {
            self.make(format!("byteop {op} {idx} {val}"))
        }
        fn gen_broadcast(&mut self, proto: i32) -> Option<usize> {
            self.make(format!("broadcast {proto}"))
        }
        fn gen_multicast(&mut self, proto: i32) -> Option<usize> {
            self.make(format!("multicast {proto}"))
        }
        fn gen_ifindex(&mut self, ifindex: i32) -> Option<usize> {
            self.make(format!("ifindex {ifindex}"))
        }
        fn gen_inbound_outbound(&mut self, dir: i32) -> Option<usize> {
            self.make(format!("inbound {dir}"))
        }
        fn gen_llc(&mut self) -> Option<usize> {
            self.make("llc".to_string())
        }
        fn gen_llc_i(&mut self) -> Option<usize> {
            self.make("llc_i".to_string())
        }
        fn gen_llc_s(&mut self) -> Option<usize> {
            self.make("llc_s".to_string())
        }
        fn gen_llc_u(&mut self) -> Option<usize> {
            self.make("llc_u".to_string())
        }
        fn gen_llc_s_subtype(&mut self, subtype: u32) -> Option<usize> {
            self.make(format!("llc_s_subtype {subtype}"))
        }
        fn gen_llc_u_subtype(&mut self, subtype: u32) -> Option<usize> {
            self.make(format!("llc_u_subtype {subtype}"))
        }
        fn gen_vlan(&mut self, num: u32, has: bool) -> Option<usize> {
            self.make(format!("vlan {num} {}", u8::from(has)))
        }
        fn gen_mpls(&mut self, num: u32, has: bool) -> Option<usize> {
            self.make(format!("mpls {num} {}", u8::from(has)))
        }
        fn gen_pppoed(&mut self) -> Option<usize> {
            self.make("pppoed".to_string())
        }
        fn gen_pppoes(&mut self, num: u32, has: bool) -> Option<usize> {
            self.make(format!("pppoes {num} {}", u8::from(has)))
        }
        fn gen_geneve(&mut self, vni: u32, has: bool) -> Option<usize> {
            self.make(format!("geneve {vni} {}", u8::from(has)))
        }
        fn gen_vxlan(&mut self, vni: u32, has: bool) -> Option<usize> {
            self.make(format!("vxlan {vni} {}", u8::from(has)))
        }
        fn gen_atmfield_code(&mut self, f: i32, v: u32, ty: i32, rev: bool) -> Option<usize> {
            self.make(format!("atmfield_code {f} {v} {ty} {}", u8::from(rev)))
        }
        fn gen_atmtype_abbrev(&mut self, ty: i32) -> Option<usize> {
            self.make(format!("atmtype_abbrev {ty}"))
        }
        fn gen_atmmulti_abbrev(&mut self, ty: i32) -> Option<usize> {
            self.make(format!("atmmulti_abbrev {ty}"))
        }
        fn gen_mtp2type_abbrev(&mut self, ty: i32) -> Option<usize> {
            self.make(format!("mtp2type_abbrev {ty}"))
        }
        fn gen_mtp3field_code(&mut self, f: i32, v: u32, ty: i32, rev: bool) -> Option<usize> {
            self.make(format!("mtp3field_code {f} {v} {ty} {}", u8::from(rev)))
        }
        fn gen_pf_ifname(&mut self, ifname: &str) -> Option<usize> {
            self.make(format!("pf_ifname {ifname}"))
        }
        fn gen_pf_rnr(&mut self, rnr: i32) -> Option<usize> {
            self.make(format!("pf_rnr {rnr}"))
        }
        fn gen_pf_srnr(&mut self, srnr: i32) -> Option<usize> {
            self.make(format!("pf_srnr {srnr}"))
        }
        fn gen_pf_ruleset(&mut self, ruleset: &str) -> Option<usize> {
            self.make(format!("pf_ruleset {ruleset}"))
        }
        fn gen_pf_reason(&mut self, reason: i32) -> Option<usize> {
            self.make(format!("pf_reason {reason}"))
        }
        fn gen_pf_action(&mut self, action: i32) -> Option<usize> {
            self.make(format!("pf_action {action}"))
        }
        fn gen_p80211_type(&mut self, ty: u32, mask: u32) -> Option<usize> {
            self.make(format!("p80211_type {ty:#x} {mask:#x}"))
        }
        fn gen_p80211_fcdir(&mut self, fcdir: u32) -> Option<usize> {
            self.make(format!("p80211_fcdir {fcdir}"))
        }
    }

    fn run(text: &str, fail: &'static str) -> (Option<()>, Recorder) {
        let mut recorder = Recorder {
            fail,
            ..Recorder::default()
        };
        let result = parse(text.as_bytes(), &mut recorder);
        (result, recorder)
    }

    /// The calls of a parse that succeeds.
    fn calls(text: &str) -> Vec<String> {
        let (result, recorder) = run(text, "");
        assert_eq!(result, Some(()), "{text}: {:?}", recorder.error);
        recorder.log
    }

    /// The error of a parse that fails.
    fn error(text: &str) -> String {
        let (result, recorder) = run(text, "");
        assert_eq!(result, None, "{text}");
        recorder.error.expect("an error")
    }

    const SYNTAX: &str = "can't parse filter expression: syntax error";

    #[test]
    fn primitives_take_the_qualifiers_before_them() {
        let cases: &[(&str, &[&str])] = &[
            (
                "host a or b",
                &["scode a [0 0 1]", "scode b [0 0 1]", "or 1 2", "finish 2"],
            ),
            (
                "tcp port 80 and not src 1.2.3.4",
                &[
                    "ncode - 80 [6 0 3]",
                    "ncode 1.2.3.4 0 [0 1 0]",
                    "not 2",
                    "and 1 2",
                    "finish 2",
                ],
            ),
            (
                "src host a and (b or c)",
                &[
                    "scode a [0 1 1]",
                    "scode b [0 1 1]",
                    "scode c [0 1 1]",
                    "or 2 3",
                    "and 1 3",
                    "finish 3",
                ],
            ),
            ("ip proto 6", &["ncode - 6 [2 0 5]", "finish 1"]),
            ("tcp", &["proto_abbrev 6", "finish 1"]),
            (
                "net 10.0.0.0 mask 255.0.0.0",
                &["mcode 10.0.0.0 255.0.0.0 0 [0 0 2]", "finish 1"],
            ),
            (
                "ether host 1:2:3:4:5:6",
                &["ecode 1:2:3:4:5:6 [1 0 1]", "finish 1"],
            ),
            ("ether broadcast", &["broadcast 1", "finish 1"]),
            (
                "vlan 10 and vlan",
                &["vlan 10 1", "vlan 0 0", "and 1 2", "finish 2"],
            ),
            ("byte 2 & 0x10", &["byteop 38 2 16", "finish 1"]),
            ("", &[]),
        ];
        for (text, expected) in cases {
            assert_eq!(calls(text), *expected, "{text}");
        }
    }

    #[test]
    fn arithmetic_follows_the_precedence() {
        let cases: &[(&str, &[&str])] = &[
            (
                "ip[2:2] - 1 > len",
                &[
                    "loadi 2",
                    "load 2 1 2",
                    "loadi 1",
                    "arth 16 2 3",
                    "loadlen",
                    "relation 32 4 5 0",
                    "finish 6",
                ],
            ),
            (
                "1 + 2 * 3 = 7",
                &[
                    "loadi 1",
                    "loadi 2",
                    "loadi 3",
                    "arth 32 2 3",
                    "arth 0 1 4",
                    "loadi 7",
                    "relation 16 5 6 0",
                    "finish 7",
                ],
            ),
            (
                "len <= 100",
                &["loadlen", "loadi 100", "relation 32 1 2 1", "finish 3"],
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(calls(text), *expected, "{text}");
        }
    }

    #[test]
    fn named_values_of_802_11_llc_and_pf() {
        let cases: &[(&str, &[&str])] = &[
            (
                "type data subtype null",
                &["p80211_type 0x48 0xfc", "finish 1"],
            ),
            ("subtype null", &["p80211_type 0x48 0xfc", "finish 1"]),
            ("type ctl", &["p80211_type 0x4 0xc", "finish 1"]),
            ("dir tods", &["p80211_fcdir 1", "finish 1"]),
            ("llc s", &["llc_s", "finish 1"]),
            ("llc rnr", &["llc_s_subtype 5", "finish 1"]),
            ("llc ui", &["llc_u_subtype 3", "finish 1"]),
            ("action pass", &["pf_action 0", "finish 1"]),
            ("reason 3", &["pf_reason 3", "finish 1"]),
        ];
        for (text, expected) in cases {
            assert_eq!(calls(text), *expected, "{text}");
        }
    }

    #[test]
    fn atm_and_mtp3_fields_take_their_type() {
        let cases: &[(&str, &[&str])] = &[
            ("vpi 1", &["atmfield_code 51 1 16 0", "finish 1"]),
            ("vci > 5", &["atmfield_code 52 5 32 0", "finish 1"]),
            (
                "vpi (1 or 2)",
                &[
                    "atmfield_code 51 1 16 0",
                    "atmfield_code 51 2 16 0",
                    "or 1 2",
                    "finish 2",
                ],
            ),
            ("sio 3", &["mtp3field_code 1 3 16 0", "finish 1"]),
            ("hdpc != 4", &["mtp3field_code 7 4 16 1", "finish 1"]),
        ];
        for (text, expected) in cases {
            assert_eq!(calls(text), *expected, "{text}");
        }
    }

    #[test]
    fn errors_of_the_actions() {
        let cases = [
            ("host", SYNTAX),
            ("port 1.2.3.4", "'port' qualifier applied to IPv4 address"),
            (
                "portrange 1.2.3.4/8",
                "'portrange' qualifier applied to IPv4 address and prefix length",
            ),
            (
                "proto 1.2.3.4 mask 1.2.3.4",
                "'proto' qualifier applied to IPv4 address and netmask",
            ),
            ("proto ::1", "'proto' qualifier applied to IPv6 address"),
            (
                "proto ::1/64",
                "'proto' qualifier applied to IPv6 address and prefix length ",
            ),
            (
                "protochain ::1/64",
                "'protochain' qualifier applied to IPv6 address and prefix length",
            ),
            ("host 09", "number 09 contains non-octal digit"),
            ("type foo", "unknown 802.11 type name \"foo\""),
            ("type 3", "invalid 802.11 type value 0x03"),
            ("type 8 subtype 0x101", "invalid 802.11 subtype value 0x101"),
            (
                "type ctl subtype null",
                "unknown 802.11 subtype name \"null\"",
            ),
            ("type 12 subtype null", "unknown 802.11 type"),
            ("subtype foo", "unknown 802.11 type name"),
            ("dir x", "unknown 802.11 direction"),
            ("dir 4", "invalid 802.11 direction value 0x4"),
            ("dir 0x1c", "invalid 802.11 direction value 0x1c"),
            ("llc foo", "unknown LLC type name \"foo\""),
            ("reason foo", "unknown PF reason \"foo\""),
            ("action foo", "unknown PF action \"foo\""),
        ];
        for (text, expected) in cases {
            assert_eq!(error(text), expected, "{text}");
        }
        let (result, recorder) = run("host a and", "");
        assert_eq!(result, None);
        assert_eq!(recorder.log, ["scode a [0 0 1]"]);
        assert_eq!(recorder.error.as_deref(), Some(SYNTAX));
    }

    #[test]
    fn a_failed_call_ends_the_parse_with_its_error() {
        let (result, recorder) = run("host a or b", "scode b");
        assert_eq!(result, None);
        assert_eq!(recorder.log, ["scode a [0 0 1]"]);
        assert_eq!(recorder.error.as_deref(), Some("failed scode b [0 0 1]"));
    }

    /// Bison stops at a stack of `YYMAXDEPTH` states. Each parenthesis adds
    /// a state, after the first state and `null`, and before `pqual` is
    /// reduced at the end of the text.
    #[test]
    fn deep_nesting_exhausts_the_stack() {
        assert_eq!(error(&"(".repeat(9996)), SYNTAX);
        assert_eq!(
            error(&"(".repeat(9997)),
            "can't parse filter expression: memory exhausted"
        );
    }
}
