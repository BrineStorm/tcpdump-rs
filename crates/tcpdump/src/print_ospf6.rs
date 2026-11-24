// Copyright (c) 1992, 1993, 1994, 1995, 1996, 1997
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
// OSPF support contributed by Jeffrey Honig (jch@mitchell.cit.cornell.edu)

//! IPv6 Open Shortest Path First, OSPFv3. print-ospf6.c.
//!
//! Every place where the original returns 1 for a cut packet ends with
//! the mark of a cut, the same as a failed read, so both return
//! `Stop::Truncated` here.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck, trunc_here};
use crate::ospf::*;
use crate::print_ospf::{ospf_grace_lsa_print, ospf_te_lsa_print};
use crate::util_print::{bittok2str_or, print_unknown_data, tok2str, tok2str_or_else};

// The options, a field of 24 bits, RFC 5340 section A.2.
const OSPF6_OPTION_V6: u32 = 0x01;
const OSPF6_OPTION_E: u32 = 0x02;
const OSPF6_OPTION_MC: u32 = 0x04;
const OSPF6_OPTION_N: u32 = 0x08;
const OSPF6_OPTION_R: u32 = 0x10;
const OSPF6_OPTION_DC: u32 = 0x20;
const OSPF6_OPTION_AF: u32 = 0x0100;
const OSPF6_OPTION_L: u32 = 0x0200;
const OSPF6_OPTION_AT: u32 = 0x0400;

// The flags of a database description.
const OSPF6_DB_INIT: u8 = 0x04;
const OSPF6_DB_MORE: u8 = 0x02;
const OSPF6_DB_MASTER: u8 = 0x01;
const OSPF6_DB_M6: u8 = 0x10;

// The LSA types.
const LS_TYPE_ROUTER: u16 = 1;
const LS_TYPE_NETWORK: u16 = 2;
const LS_TYPE_INTER_AP: u16 = 3;
const LS_TYPE_INTER_AR: u16 = 4;
const LS_TYPE_ASE: u16 = 5;
const LS_TYPE_GROUP: u16 = 6;
const LS_TYPE_NSSA: u16 = 7;
const LS_TYPE_LINK: u16 = 8;
const LS_TYPE_INTRA_AP: u16 = 9;
const LS_TYPE_INTRA_ATE: u16 = 10;
const LS_TYPE_GRACE: u16 = 11;
const LS_TYPE_RI: u16 = 12;
const LS_TYPE_INTER_ASTE: u16 = 13;
const LS_TYPE_L1VPN: u16 = 14;
const LS_TYPE_MASK: u16 = 0x1fff;

// The flooding scopes of an LSA type.
const LS_SCOPE_LINKLOCAL: u16 = 0x0000;
const LS_SCOPE_AREA: u16 = 0x2000;
const LS_SCOPE_AS: u16 = 0x4000;
const LS_SCOPE_MASK: u16 = 0x6000;
const LS_SCOPE_U: u16 = 0x8000;

// The types of a link of a router LSA.
const RLA_TYPE_ROUTER: u8 = 1;
const RLA_TYPE_TRANSIT: u8 = 2;
const RLA_TYPE_VIRTUAL: u8 = 4;

// The flags of a router LSA.
const RLA_FLAG_B: u8 = 0x01;
const RLA_FLAG_E: u8 = 0x02;
const RLA_FLAG_V: u8 = 0x04;
const RLA_FLAG_W: u8 = 0x08;
const RLA_FLAG_NT: u8 = 0x10;

// The options of a prefix.
const LSA_PREFIX_OPT_NU: u8 = 0x01;
const LSA_PREFIX_OPT_LA: u8 = 0x02;
const LSA_PREFIX_OPT_MC: u8 = 0x04;
const LSA_PREFIX_OPT_P: u8 = 0x08;
const LSA_PREFIX_OPT_DN: u8 = 0x10;
const LSA_PREFIX_OPT_N: u8 = 0x20;

// The flags of the metric of an AS external LSA.
const ASLA_FLAG_FWDADDR: u32 = 0x0200_0000;
const ASLA_FLAG_ROUTETAG: u32 = 0x0100_0000;

/// The authentication trailer, RFC 6506 section 4.1.
const OSPF6_AT_HDRLEN: u32 = 16;
const OSPF6_AUTH_TYPE_HMAC: u16 = 0x0001;

/// The size of the main header.
const OSPF6HDR_LEN: usize = 16;

// The fields of struct ospf6hdr.
const OSPF6_VERSION: usize = 0;
const OSPF6_TYPE: usize = 1;
const OSPF6_LEN: usize = 2;
const OSPF6_ROUTERID: usize = 4;
const OSPF6_AREAID: usize = 8;
const OSPF6_INSTANCEID: usize = 14;

// The fields of struct lsa6_hdr.
const LS_AGE: usize = 0;
const LS_TYPE: usize = 2;
const LS_STATEID: usize = 4;
const LS_ROUTER: usize = 8;
const LS_SEQ: usize = 12;
const LS_LENGTH: usize = 18;

// The fields of struct hello6 after the main header.
const HELLO_IFID: usize = OSPF6HDR_LEN;
/// The options of 24 bits, the priority is the first byte of the word.
const HELLO_OPTIONS: usize = OSPF6HDR_LEN + 4;
const HELLO_HELLOINT: usize = OSPF6HDR_LEN + 8;
const HELLO_DEADINT: usize = OSPF6HDR_LEN + 10;
const HELLO_DR: usize = OSPF6HDR_LEN + 12;
const HELLO_BDR: usize = OSPF6HDR_LEN + 16;
const HELLO_NEIGHBOR: usize = OSPF6HDR_LEN + 20;

// The fields of struct dd6 after the main header.
const DB_OPTIONS: usize = OSPF6HDR_LEN;
const DB_MTU: usize = OSPF6HDR_LEN + 4;
const DB_FLAGS: usize = OSPF6HDR_LEN + 7;
const DB_SEQ: usize = OSPF6HDR_LEN + 8;
const DB_LSHDR: usize = OSPF6HDR_LEN + 12;

/// `sizeof(struct lsr6)`, with the type at 2, the LSA-ID at 4 and the
/// router at 8.
const LSR6_LEN: usize = 12;

/// `sizeof(struct rlalink6)`, with the type at 0, the metric at 2, the
/// interface at 4, the neighbor interface at 8 and the neighbor at 12.
const RLALINK6_LEN: u32 = 16;

/// The fixed part of struct lsa6_prefix, the prefix follows.
const LSA6_PREFIX_LEN: u32 = 4;

/// `sizeof(nd_ipv6)`.
const IPV6_ADDR_LEN: u32 = 16;

/// print-ospf6.c, ospf6_option_values.
const OSPF6_OPTION_VALUES: &[(u32, &str)] = &[
    (OSPF6_OPTION_V6, "V6"),
    (OSPF6_OPTION_E, "External"),
    (OSPF6_OPTION_MC, "Deprecated"),
    (OSPF6_OPTION_N, "NSSA"),
    (OSPF6_OPTION_R, "Router"),
    (OSPF6_OPTION_DC, "Demand Circuit"),
    (OSPF6_OPTION_AF, "AFs Support"),
    (OSPF6_OPTION_L, "LLS"),
    (OSPF6_OPTION_AT, "Authentication Trailer"),
];

/// print-ospf6.c, ospf6_rla_flag_values.
const OSPF6_RLA_FLAG_VALUES: &[(u8, &str)] = &[
    (RLA_FLAG_B, "ABR"),
    (RLA_FLAG_E, "External"),
    (RLA_FLAG_V, "Virtual-Link Endpoint"),
    (RLA_FLAG_W, "Deprecated"),
    (RLA_FLAG_NT, "NSSA Translator"),
];

/// print-ospf6.c, ospf6_asla_flag_values.
const OSPF6_ASLA_FLAG_VALUES: &[(u32, &str)] = &[
    (ASLA_FLAG_EXTERNAL, "External Type 2"),
    (ASLA_FLAG_FWDADDR, "Forwarding"),
    (ASLA_FLAG_ROUTETAG, "Tag"),
];

/// print-ospf6.c, ospf6_type_values.
const OSPF6_TYPE_VALUES: &[(u8, &str)] = &[
    (OSPF_TYPE_HELLO, "Hello"),
    (OSPF_TYPE_DD, "Database Description"),
    (OSPF_TYPE_LS_REQ, "LS-Request"),
    (OSPF_TYPE_LS_UPDATE, "LS-Update"),
    (OSPF_TYPE_LS_ACK, "LS-Ack"),
];

/// print-ospf6.c, ospf6_lsa_values.
const OSPF6_LSA_VALUES: &[(u16, &str)] = &[
    (LS_TYPE_ROUTER, "Router"),
    (LS_TYPE_NETWORK, "Network"),
    (LS_TYPE_INTER_AP, "Inter-Area Prefix"),
    (LS_TYPE_INTER_AR, "Inter-Area Router"),
    (LS_TYPE_ASE, "External"),
    (LS_TYPE_GROUP, "Deprecated"),
    (LS_TYPE_NSSA, "NSSA"),
    (LS_TYPE_LINK, "Link"),
    (LS_TYPE_INTRA_AP, "Intra-Area Prefix"),
    (LS_TYPE_INTRA_ATE, "Intra-Area TE"),
    (LS_TYPE_GRACE, "Grace"),
    (LS_TYPE_RI, "Router Information"),
    (LS_TYPE_INTER_ASTE, "Inter-AS-TE"),
    (LS_TYPE_L1VPN, "Layer 1 VPN"),
];

/// print-ospf6.c, ospf6_ls_scope_values.
const OSPF6_LS_SCOPE_VALUES: &[(u16, &str)] = &[
    (LS_SCOPE_LINKLOCAL, "Link Local"),
    (LS_SCOPE_AREA, "Area Local"),
    (LS_SCOPE_AS, "Domain Wide"),
];

/// print-ospf6.c, ospf6_dd_flag_values.
const OSPF6_DD_FLAG_VALUES: &[(u8, &str)] = &[
    (OSPF6_DB_INIT, "Init"),
    (OSPF6_DB_MORE, "More"),
    (OSPF6_DB_MASTER, "Master"),
    (OSPF6_DB_M6, "IPv6 MTU"),
];

/// print-ospf6.c, ospf6_lsa_prefix_option_values.
const OSPF6_LSA_PREFIX_OPTION_VALUES: &[(u8, &str)] = &[
    (LSA_PREFIX_OPT_NU, "No Unicast"),
    (LSA_PREFIX_OPT_LA, "Local address"),
    (LSA_PREFIX_OPT_MC, "Deprecated"),
    (LSA_PREFIX_OPT_P, "Propagate"),
    (LSA_PREFIX_OPT_DN, "Down"),
    (LSA_PREFIX_OPT_N, "N-bit"),
];

/// print-ospf6.c, ospf6_auth_type_str.
const OSPF6_AUTH_TYPE_STR: &[(u16, &str)] = &[(OSPF6_AUTH_TYPE_HMAC, "HMAC")];

/// The options of 24 bits in a word at `offset`.
fn options(bp: &[u8], offset: usize) -> Result<String, Stop> {
    let options = get_be_u32(bp, offset)?;
    Ok(bittok2str_or(OSPF6_OPTION_VALUES, options, "none"))
}

/// Prints an LSA type with the LSA-ID at `stateid`.
/// print-ospf6.c, ospf6_print_ls_type.
fn ospf6_print_ls_type(
    ndo: &mut Netdissect,
    ls_type: u16,
    bp: &[u8],
    stateid: usize,
) -> PrintResult {
    let name = tok2str(OSPF6_LSA_VALUES, ls_type & LS_TYPE_MASK).unwrap_or("Unknown");
    let scope = tok2str(OSPF6_LS_SCOPE_VALUES, ls_type & LS_SCOPE_MASK).unwrap_or("Unknown");
    let transitive = if ls_type & LS_SCOPE_U != 0 {
        ", transitive"
    } else {
        ""
    };
    let id = get_ipaddr_string(ndo, bp, stateid)?;
    nd_print!(
        ndo,
        "\n\t    {name} LSA ({}), {scope} Scope{transitive}, LSA-ID {id}",
        ls_type & LS_TYPE_MASK
    )
}

/// Prints the LSA header at `lsh`, which must end before `dataend`.
/// print-ospf6.c, ospf6_print_lshdr.
fn ospf6_print_lshdr(
    ndo: &mut Netdissect,
    bp: &[u8],
    lsh: usize,
    dataend: usize,
) -> Result<(), Goto> {
    if lsh + LSA_HDR_LEN > dataend {
        return Err(Goto::Trunc);
    }
    let ls_length = get_be_u16(bp, lsh + LS_LENGTH)?;
    if usize::from(ls_length) < LSA_HDR_LEN {
        nd_print!(
            ndo,
            "\n\t\t  Bogus length {ls_length} < header ({LSA_HDR_LEN})"
        )?;
        return Err(Goto::Trunc);
    }
    let router = get_ipaddr_string(ndo, bp, lsh + LS_ROUTER)?;
    let seq = get_be_u32(bp, lsh + LS_SEQ)?;
    let age = get_be_u16(bp, lsh + LS_AGE)?;
    nd_print!(
        ndo,
        "\n\t  Advertising Router {router}, seq 0x{seq:08x}, age {age}s, length {}",
        usize::from(ls_length) - LSA_HDR_LEN
    )?;
    let ls_type = get_be_u16(bp, lsh + LS_TYPE)?;
    Ok(ospf6_print_ls_type(ndo, ls_type, bp, lsh + LS_STATEID)?)
}

/// Prints the prefix at `tptr` with `lsa_length` bytes left in the LSA and
/// returns its length. print-ospf6.c, ospf6_print_lsaprefix.
fn ospf6_print_lsaprefix(
    ndo: &mut Netdissect,
    bp: &[u8],
    tptr: usize,
    lsa_length: u32,
) -> Result<u32, Goto> {
    let Some(lsa_length) = lsa_length.checked_sub(LSA6_PREFIX_LEN) else {
        return Err(Goto::Trunc);
    };
    tcheck(bp, tptr, LSA6_PREFIX_LEN as usize)?;
    let prefix_len = get_u8(bp, tptr)?;
    let wordlen = u32::from(prefix_len).div_ceil(32);
    if wordlen * 4 > IPV6_ADDR_LEN {
        nd_print!(ndo, " bogus prefixlen /{prefix_len}")?;
        return Err(Goto::Trunc);
    }
    if lsa_length < wordlen * 4 {
        return Err(Goto::Trunc);
    }
    let mut prefix = [0; IPV6_ADDR_LEN as usize];
    let bytes = get_bytes(bp, tptr + LSA6_PREFIX_LEN as usize, wordlen as usize * 4)?;
    if let Some(start) = prefix.get_mut(..bytes.len()) {
        start.copy_from_slice(bytes);
    }
    let text = get_ip6addr_string(ndo, &prefix, 0)?;
    nd_print!(ndo, "\n\t\t{text}/{prefix_len}")?;
    let opt = get_u8(bp, tptr + 1)?;
    if opt != 0 {
        let names = bittok2str_or(OSPF6_LSA_PREFIX_OPTION_VALUES, u32::from(opt), "none");
        nd_print!(ndo, ", Options [{names}]")?;
    }
    nd_print!(ndo, ", metric {}", get_be_u16(bp, tptr + 2)?)?;
    Ok(LSA6_PREFIX_LEN + wordlen * 4)
}

/// Prints `count` prefixes from `tptr` on, or all of `lsa_length` when
/// there is no count. Returns the bytes left.
fn print_prefixes(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    mut lsa_length: u32,
    count: Option<u32>,
) -> Result<u32, Goto> {
    let mut left = count;
    loop {
        match &mut left {
            Some(0) => break,
            Some(n) => *n -= 1,
            None if lsa_length == 0 => break,
            None => {}
        }
        let bytelen = ospf6_print_lsaprefix(ndo, bp, tptr, lsa_length)?;
        // The prefix fits in lsa_length, or its print fails.
        lsa_length -= bytelen;
        tptr += bytelen as usize;
    }
    Ok(lsa_length)
}

/// Prints the LSA at `lsap`, which must end before `dataend`.
/// print-ospf6.c, ospf6_print_lsa.
fn ospf6_print_lsa(
    ndo: &mut Netdissect,
    bp: &[u8],
    lsap: usize,
    dataend: usize,
) -> Result<(), Goto> {
    ospf6_print_lshdr(ndo, bp, lsap, dataend)?;
    let length = get_be_u16(bp, lsap + LS_LENGTH)?;
    // The length includes the header.
    if usize::from(length) < LSA_HDR_LEN || lsap + usize::from(length) > dataend {
        return Err(Goto::Trunc);
    }
    let mut lsa_length = u32::from(length) - LSA_HDR_LEN as u32;
    let tptr = lsap + LSA_HDR_LEN;

    match get_be_u16(bp, lsap + LS_TYPE)? {
        t if t == LS_TYPE_ROUTER | LS_SCOPE_AREA => {
            lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
            nd_print!(ndo, "\n\t      Options [{}]", options(bp, tptr)?)?;
            let flags = get_u8(bp, tptr)?;
            let flags = bittok2str_or(OSPF6_RLA_FLAG_VALUES, u32::from(flags), "none");
            nd_print!(ndo, ", RLA-Flags [{flags}]")?;
            let mut rlp = tptr + 4;
            while lsa_length != 0 {
                lsa_length = lsa_length.checked_sub(RLALINK6_LEN).ok_or(Goto::Trunc)?;
                tcheck(bp, rlp, RLALINK6_LEN as usize)?;
                let link_type = get_u8(bp, rlp)?;
                let label = match link_type {
                    RLA_TYPE_VIRTUAL => "Virtual Link: Neighbor Router-ID",
                    RLA_TYPE_ROUTER => "Neighbor Router-ID",
                    RLA_TYPE_TRANSIT => "Neighbor Network-ID",
                    _ => {
                        return Ok(nd_print!(
                            ndo,
                            "\n\t      Unknown Router Links Type 0x{link_type:02x}"
                        )?);
                    }
                };
                let nrtid = get_ipaddr_string(ndo, bp, rlp + 12)?;
                let nifid = get_ipaddr_string(ndo, bp, rlp + 8)?;
                let ifid = get_ipaddr_string(ndo, bp, rlp + 4)?;
                nd_print!(
                    ndo,
                    "\n\t      {label} {nrtid}\n\t      Neighbor Interface-ID {nifid}, Interface {ifid}"
                )?;
                nd_print!(ndo, ", metric {}", get_be_u16(bp, rlp + 2)?)?;
                rlp += RLALINK6_LEN as usize;
            }
        }
        t if t == LS_TYPE_NETWORK | LS_SCOPE_AREA => {
            lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
            nd_print!(ndo, "\n\t      Options [{}]", options(bp, tptr)?)?;
            nd_print!(ndo, "\n\t      Connected Routers:")?;
            let mut ap = tptr + 4;
            while lsa_length != 0 {
                lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
                let router = get_ipaddr_string(ndo, bp, ap)?;
                nd_print!(ndo, "\n\t\t{router}")?;
                ap += 4;
            }
        }
        t if t == LS_TYPE_INTER_AP | LS_SCOPE_AREA => {
            lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
            let metric = get_be_u32(bp, tptr)? & SLA_MASK_METRIC;
            nd_print!(ndo, ", metric {metric}")?;
            print_prefixes(ndo, bp, tptr + 4, lsa_length, None)?;
        }
        t if t == LS_TYPE_ASE | LS_SCOPE_AS => {
            lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
            let flags32 = get_be_u32(bp, tptr)?;
            let flags = bittok2str_or(OSPF6_ASLA_FLAG_VALUES, flags32, "none");
            nd_print!(ndo, "\n\t     Flags [{flags}]")?;
            nd_print!(ndo, " metric {}", flags32 & ASLA_MASK_METRIC)?;
            let lsapp = tptr + 4;
            let bytelen = ospf6_print_lsaprefix(ndo, bp, lsapp, lsa_length)?;
            lsa_length -= bytelen;
            let mut tptr = lsapp + bytelen as usize;
            if flags32 & ASLA_FLAG_FWDADDR != 0 {
                lsa_length = lsa_length.checked_sub(IPV6_ADDR_LEN).ok_or(Goto::Trunc)?;
                let forward = get_ip6addr_string(ndo, bp, tptr)?;
                nd_print!(ndo, " forward {forward}")?;
                tptr += IPV6_ADDR_LEN as usize;
            }
            if flags32 & ASLA_FLAG_ROUTETAG != 0 {
                lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
                let tag = get_ipaddr_string(ndo, bp, tptr)?;
                nd_print!(ndo, " tag {tag}")?;
                tptr += 4;
            }
            // The original tests the first byte of the metric of the
            // prefix, where RFC 5340 has the type of the referenced LSA.
            if get_u8(bp, lsapp + 2)? != 0 {
                lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
                let id = get_ipaddr_string(ndo, bp, tptr)?;
                nd_print!(ndo, " RefLSID: {id}")?;
            }
        }
        LS_TYPE_LINK => {
            lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
            tcheck(bp, tptr, 4)?;
            nd_print!(ndo, "\n\t      Options [{}]", options(bp, tptr)?)?;
            lsa_length = lsa_length
                .checked_sub(IPV6_ADDR_LEN + 4)
                .ok_or(Goto::Trunc)?;
            let prefixes = get_be_u32(bp, tptr + 20)?;
            let priority = get_u8(bp, tptr)?;
            let lladdr = get_ip6addr_string(ndo, bp, tptr + 4)?;
            nd_print!(
                ndo,
                "\n\t      Priority {priority}, Link-local address {lladdr}, Prefixes {prefixes}:"
            )?;
            print_prefixes(ndo, bp, tptr + 24, lsa_length, Some(prefixes))?;
        }
        t if t == LS_TYPE_INTRA_AP | LS_SCOPE_AREA => {
            // The original takes only the router ID and the count of
            // prefixes from the length, 6 of the 12 bytes before the
            // prefixes.
            lsa_length = lsa_length.checked_sub(4).ok_or(Goto::Trunc)?;
            tcheck(bp, tptr + 8, 4)?;
            let ls_type = get_be_u16(bp, tptr + 2)?;
            ospf6_print_ls_type(ndo, ls_type, bp, tptr + 4)?;
            lsa_length = lsa_length.checked_sub(2).ok_or(Goto::Trunc)?;
            let prefixes = get_be_u16(bp, tptr)?;
            nd_print!(ndo, "\n\t      Prefixes {prefixes}:")?;
            print_prefixes(ndo, bp, tptr + 12, lsa_length, Some(u32::from(prefixes)))?;
        }
        t if t == LS_TYPE_GRACE | LS_SCOPE_LINKLOCAL => {
            if !ospf_grace_lsa_print(ndo, bp, tptr, lsa_length)? {
                return Err(Goto::Trunc);
            }
        }
        t if t == LS_TYPE_INTRA_ATE | LS_SCOPE_LINKLOCAL => {
            if !ospf_te_lsa_print(ndo, bp, tptr, lsa_length)? {
                return Err(Goto::Trunc);
            }
        }
        _ => {
            if !print_unknown_data(ndo, bp, tptr, "\n\t      ", lsa_length)? {
                return Err(Goto::Trunc);
            }
        }
    }
    Ok(())
}

/// Prints the packet after the main header up to `dataend`.
/// print-ospf6.c, ospf6_decode_v3.
fn ospf6_decode_v3(ndo: &mut Netdissect, bp: &[u8], dataend: usize) -> Result<(), Goto> {
    match get_u8(bp, OSPF6_TYPE)? {
        OSPF_TYPE_HELLO => {
            nd_print!(ndo, "\n\tOptions [{}]", options(bp, HELLO_OPTIONS)?)?;
            let helloint = get_be_u16(bp, HELLO_HELLOINT)?;
            let deadint = get_be_u16(bp, HELLO_DEADINT)?;
            let ifid = get_ipaddr_string(ndo, bp, HELLO_IFID)?;
            let priority = get_u8(bp, HELLO_OPTIONS)?;
            nd_print!(
                ndo,
                "\n\t  Hello Timer {helloint}s, Dead Timer {deadint}s, Interface-ID {ifid}, Priority {priority}"
            )?;
            if get_be_u32(bp, HELLO_DR)? != 0 {
                let dr = get_ipaddr_string(ndo, bp, HELLO_DR)?;
                nd_print!(ndo, "\n\t  Designated Router {dr}")?;
            }
            if get_be_u32(bp, HELLO_BDR)? != 0 {
                let bdr = get_ipaddr_string(ndo, bp, HELLO_BDR)?;
                nd_print!(ndo, ", Backup Designated Router {bdr}")?;
            }
            if ndo.vflag > 1 {
                nd_print!(ndo, "\n\t  Neighbor List:")?;
                let mut ap = HELLO_NEIGHBOR;
                while ap < dataend {
                    let neighbor = get_ipaddr_string(ndo, bp, ap)?;
                    nd_print!(ndo, "\n\t    {neighbor}")?;
                    ap += 4;
                }
            }
        }
        OSPF_TYPE_DD => {
            nd_print!(ndo, "\n\tOptions [{}]", options(bp, DB_OPTIONS)?)?;
            let flags = get_u8(bp, DB_FLAGS)?;
            let flags = bittok2str_or(OSPF6_DD_FLAG_VALUES, u32::from(flags), "none");
            nd_print!(ndo, ", DD Flags [{flags}]")?;
            let mtu = get_be_u16(bp, DB_MTU)?;
            let seq = get_be_u32(bp, DB_SEQ)?;
            nd_print!(ndo, ", MTU {mtu}, DD-Sequence 0x{seq:08x}")?;
            if ndo.vflag > 1 {
                print_lshdrs(ndo, bp, DB_LSHDR, dataend)?;
            }
        }
        OSPF_TYPE_LS_REQ if ndo.vflag > 1 => {
            let mut lsrp = OSPF6HDR_LEN;
            while lsrp < dataend {
                tcheck(bp, lsrp, LSR6_LEN)?;
                let router = get_ipaddr_string(ndo, bp, lsrp + 8)?;
                nd_print!(ndo, "\n\t  Advertising Router {router}")?;
                let ls_type = get_be_u16(bp, lsrp + 2)?;
                ospf6_print_ls_type(ndo, ls_type, bp, lsrp + 4)?;
                lsrp += LSR6_LEN;
            }
        }
        OSPF_TYPE_LS_UPDATE if ndo.vflag > 1 => {
            let mut count = get_be_u32(bp, OSPF6HDR_LEN)?;
            let mut lsap = OSPF6HDR_LEN + 4;
            while lsap < dataend && count != 0 {
                count -= 1;
                ospf6_print_lsa(ndo, bp, lsap, dataend)?;
                lsap += usize::from(get_be_u16(bp, lsap + LS_LENGTH)?);
            }
        }
        OSPF_TYPE_LS_ACK if ndo.vflag > 1 => {
            print_lshdrs(ndo, bp, OSPF6HDR_LEN, dataend)?;
        }
        _ => {}
    }
    Ok(())
}

/// Prints the LSA headers from `lshp` up to `dataend`.
fn print_lshdrs(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut lshp: usize,
    dataend: usize,
) -> Result<(), Goto> {
    while lshp < dataend {
        ospf6_print_lshdr(ndo, bp, lshp, dataend)?;
        lshp += LSA_HDR_LEN;
    }
    Ok(())
}

/// Prints the link-local signaling data of `len` bytes at the start of
/// `cp` and returns its length, RFC 5613 section 2.2 without the TLVs.
/// print-ospf6.c, ospf6_print_lls.
fn ospf6_print_lls(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<u32, Goto> {
    if len == 0 {
        return Ok(0);
    }
    if len < OSPF_LLS_HDRLEN {
        return Err(Goto::Trunc);
    }
    nd_print!(ndo, "\n\tLLS Checksum 0x{:04x}", get_be_u16(cp, 0)?)?;
    let llsdatalen = get_be_u16(cp, 2)?;
    nd_print!(ndo, ", Data Length {llsdatalen}")?;
    if u32::from(llsdatalen) < OSPF_LLS_HDRLEN || u32::from(llsdatalen) > len {
        return Err(Goto::Trunc);
    }
    tcheck(cp, 4, usize::from(llsdatalen) - OSPF_LLS_HDRLEN as usize)?;
    Ok(u32::from(llsdatalen))
}

/// Prints the authentication trailer of `len` bytes at the start of `cp`.
/// RFC 6506 section 4.1. print-ospf6.c, ospf6_decode_at.
fn ospf6_decode_at(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<(), Goto> {
    if len == 0 {
        return Ok(());
    }
    if len < OSPF6_AT_HDRLEN {
        return Err(Goto::Trunc);
    }
    let auth_type = tok2str_or_else(OSPF6_AUTH_TYPE_STR, get_be_u16(cp, 0)?, |t| {
        format!("unknown (0x{t:04x})")
    });
    nd_print!(ndo, "\n\tAuthentication Type {auth_type}")?;
    let authdatalen = get_be_u16(cp, 2)?;
    nd_print!(ndo, ", Length {authdatalen}")?;
    if u32::from(authdatalen) < OSPF6_AT_HDRLEN || u32::from(authdatalen) > len {
        return Err(Goto::Trunc);
    }
    nd_print!(ndo, ", SAID {}", get_be_u16(cp, 6)?)?;
    nd_print!(ndo, ", CSN 0x{:08x}", get_be_u32(cp, 8)?)?;
    nd_print!(ndo, ":{:08x}", get_be_u32(cp, 12)?)?;
    let datalen = u32::from(authdatalen) - OSPF6_AT_HDRLEN;
    let data = OSPF6_AT_HDRLEN as usize;
    tcheck(cp, data, datalen as usize)?;
    if ndo.vflag > 1 {
        print_unknown_data(ndo, cp, data, "\n\tAuthentication Data ", datalen)?;
    }
    Ok(())
}

/// Prints the data of `len` bytes at `cp` after the packet. Link-local
/// signaling may come first in Hello and Database Description packets with
/// the L bit. An authentication trailer may follow in any packet, so it is
/// decoded whatever the AT bit says.
/// print-ospf6.c, ospf6_decode_v3_trailer.
fn ospf6_decode_v3_trailer(
    ndo: &mut Netdissect,
    bp: &[u8],
    cp: &[u8],
    len: u32,
) -> Result<(), Goto> {
    let lls = match get_u8(bp, OSPF6_TYPE)? {
        OSPF_TYPE_HELLO => get_be_u32(bp, HELLO_OPTIONS)? & OSPF6_OPTION_L != 0,
        OSPF_TYPE_DD => get_be_u32(bp, DB_OPTIONS)? & OSPF6_OPTION_L != 0,
        _ => false,
    };
    let llslen = if lls {
        ospf6_print_lls(ndo, cp, len)?
    } else {
        0
    };
    ospf6_decode_at(ndo, after(cp, llslen as usize), len - llslen)
}

/// Prints an OSPFv3 packet of `length` bytes. print-ospf6.c, ospf6_print.
pub fn ospf6_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ospf3";
    // A cut goes to the label of ospf6_print, which marks it and returns to
    // the caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| ospf6_print_body(ndo, bp, length))
}

fn ospf6_print_body(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<(), Goto> {
    let packet_type = get_u8(bp, OSPF6_TYPE)?;
    let name = tok2str(OSPF6_TYPE_VALUES, packet_type);
    let version = get_u8(bp, OSPF6_VERSION)?;
    let Some(name) = name else {
        return Ok(nd_print!(
            ndo,
            "OSPFv{version}, unknown packet type ({packet_type}), length {length}"
        )?);
    };
    nd_print!(ndo, "OSPFv{version}, {name}, length {length}")?;
    if ndo.vflag == 0 {
        return Ok(());
    }

    // The OSPFv3 data comes first, optional trailing data may follow.
    let datalen = get_be_u16(bp, OSPF6_LEN)?;
    if u32::from(datalen) > length {
        return Ok(nd_print!(ndo, " [len {datalen}]")?);
    }
    let dataend = usize::from(datalen);

    let router = get_ipaddr_string(ndo, bp, OSPF6_ROUTERID)?;
    nd_print!(ndo, "\n\tRouter-ID {router}")?;
    if get_be_u32(bp, OSPF6_AREAID)? != 0 {
        let area = get_ipaddr_string(ndo, bp, OSPF6_AREAID)?;
        nd_print!(ndo, ", Area {area}")?;
    } else {
        nd_print!(ndo, ", Backbone Area")?;
    }
    let instance = get_u8(bp, OSPF6_INSTANCEID)?;
    if instance != 0 {
        nd_print!(ndo, ", Instance {instance}")?;
    }

    if version == 3 {
        ospf6_decode_v3(ndo, bp, dataend)?;
        let trailer = after(bp, dataend);
        ospf6_decode_v3_trailer(ndo, bp, trailer, length - u32::from(datalen))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as an OSPFv3 packet of `length` bytes at verbosity
    /// `vflag`, with the mark of a cut that the caller of the original adds.
    fn run(data: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = ospf6_print(&mut ndo, data, length) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// The main header of a packet of `packet_type` and `len` bytes from
    /// router 1.1.1.1 in area 0.0.0.1.
    fn header(packet_type: u8, len: u16) -> Vec<u8> {
        let [hi, lo] = len.to_be_bytes();
        vec![3, packet_type, hi, lo, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0]
    }

    /// An LSA header of `ls_type` and `length` bytes from router 2.2.2.2.
    fn lshdr(ls_type: u16, length: u16) -> Vec<u8> {
        let [th, tl] = ls_type.to_be_bytes();
        let [lh, ll] = length.to_be_bytes();
        vec![
            0, 5, th, tl, 0, 0, 0, 7, 2, 2, 2, 2, 0x80, 0, 0, 1, 0, 0, lh, ll,
        ]
    }

    const PREFIX: &str = "OSPFv3";
    const ROUTER: &str = "\n\tRouter-ID 1.1.1.1, Area 0.0.0.1";
    const LSHDR: &str = "\n\t  Advertising Router 2.2.2.2, seq 0x80000001, age 5s, length";

    #[test]
    fn tables_match_the_original() {
        let source = read("print-ospf6.c");
        let header = read("ospf.h");
        let defines = c_constants(&[&header, &source]);
        assert_eq!(
            values(OSPF6_OPTION_VALUES),
            c_table_values(&source, "ospf6_option_values", &defines)
        );
        assert_eq!(
            values(OSPF6_RLA_FLAG_VALUES),
            c_table_values(&source, "ospf6_rla_flag_values", &defines)
        );
        assert_eq!(
            values(OSPF6_ASLA_FLAG_VALUES),
            c_table_values(&source, "ospf6_asla_flag_values", &defines)
        );
        assert_eq!(
            values(OSPF6_TYPE_VALUES),
            c_table_values(&source, "ospf6_type_values", &defines)
        );
        assert_eq!(
            values(OSPF6_LSA_VALUES),
            c_table_values(&source, "ospf6_lsa_values", &defines)
        );
        assert_eq!(
            values(OSPF6_LS_SCOPE_VALUES),
            c_table_values(&source, "ospf6_ls_scope_values", &defines)
        );
        assert_eq!(
            values(OSPF6_DD_FLAG_VALUES),
            c_table_values(&source, "ospf6_dd_flag_values", &defines)
        );
        assert_eq!(
            values(OSPF6_LSA_PREFIX_OPTION_VALUES),
            c_table_values(&source, "ospf6_lsa_prefix_option_values", &defines)
        );
        assert_eq!(
            values(OSPF6_AUTH_TYPE_STR),
            c_table_values(&source, "ospf6_auth_type_str", &defines)
        );
        let ours = [
            ("LS_TYPE_MASK", u64::from(LS_TYPE_MASK)),
            ("LS_SCOPE_U", u64::from(LS_SCOPE_U)),
            ("RLA_TYPE_ROUTER", u64::from(RLA_TYPE_ROUTER)),
            ("RLA_TYPE_TRANSIT", u64::from(RLA_TYPE_TRANSIT)),
            ("RLA_TYPE_VIRTUAL", u64::from(RLA_TYPE_VIRTUAL)),
            ("SLA_MASK_METRIC", u64::from(SLA_MASK_METRIC)),
            ("ASLA_MASK_METRIC", u64::from(ASLA_MASK_METRIC)),
            ("OSPF6_AT_HDRLEN", u64::from(OSPF6_AT_HDRLEN)),
            ("OSPF6HDR_LEN", OSPF6HDR_LEN as u64),
            ("OSPF_LLS_HDRLEN", u64::from(OSPF_LLS_HDRLEN)),
        ];
        for (name, value) in ours {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }

    #[test]
    fn hellos_print_the_timers_and_the_neighbors_from_vv() {
        let mut data = header(1, 40);
        // Interface 5, priority 1, the options V6, E and R.
        data.extend_from_slice(&[0, 0, 0, 5, 1, 0, 0, 0x13, 0, 10, 0, 40]);
        data.extend_from_slice(&[1, 1, 1, 1, 0, 0, 0, 0, 2, 2, 2, 2]);
        let body = "\n\tOptions [V6, External, Router]\
                    \n\t  Hello Timer 10s, Dead Timer 40s, Interface-ID 0.0.0.5, Priority 1\
                    \n\t  Designated Router 1.1.1.1";
        assert_eq!(run(&data, 40, 0), format!("{PREFIX}, Hello, length 40"));
        assert_eq!(
            run(&data, 40, 1),
            format!("{PREFIX}, Hello, length 40{ROUTER}{body}")
        );
        assert_eq!(
            run(&data, 40, 2),
            format!("{PREFIX}, Hello, length 40{ROUTER}{body}\n\t  Neighbor List:\n\t    2.2.2.2")
        );
        // The neighbor is cut, as in packet 6 of ospf6_print_lshdr-oobr.
        assert_eq!(
            run(&data[..36], 40, 2),
            format!("{PREFIX}, Hello, length 40{ROUTER}{body}\n\t  Neighbor List: [|ospf3]")
        );
    }

    #[test]
    fn the_header_checks_the_type_and_the_length() {
        assert_eq!(
            run(&header(9, 16), 16, 1),
            format!("{PREFIX}, unknown packet type (9), length 16")
        );
        assert_eq!(
            run(&header(5, 20), 16, 1),
            format!("{PREFIX}, LS-Ack, length 16 [len 20]")
        );
        let mut data = header(5, 16);
        data[8..12].copy_from_slice(&[0, 0, 0, 0]);
        data[14] = 82;
        assert_eq!(
            run(&data, 16, 1),
            format!("{PREFIX}, LS-Ack, length 16\n\tRouter-ID 1.1.1.1, Backbone Area, Instance 82")
        );
    }

    #[test]
    fn acks_print_the_lsa_headers() {
        let mut data = header(5, 36);
        data.extend_from_slice(&lshdr(0xc001, 40));
        assert_eq!(
            run(&data, 36, 2),
            format!(
                "{PREFIX}, LS-Ack, length 36{ROUTER}{LSHDR} 20\
                 \n\t    Router LSA (1), Domain Wide Scope, transitive, LSA-ID 0.0.0.7"
            )
        );
        // A header past the data is a cut.
        assert_eq!(
            run(&data, 36, 1),
            format!("{PREFIX}, LS-Ack, length 36{ROUTER}")
        );
        let mut short = header(5, 30);
        short.extend_from_slice(&lshdr(1, 40));
        assert_eq!(
            run(&short, 36, 2),
            format!("{PREFIX}, LS-Ack, length 36{ROUTER} [|ospf3]")
        );
        let mut bogus = header(5, 36);
        bogus.extend_from_slice(&lshdr(0x1fff, 19));
        assert_eq!(
            run(&bogus, 36, 2),
            format!(
                "{PREFIX}, LS-Ack, length 36{ROUTER}\n\t\t  Bogus length 19 < header (20) [|ospf3]"
            )
        );
    }

    #[test]
    fn database_descriptions_print_the_flags() {
        let mut data = header(2, 28);
        data.extend_from_slice(&[0, 0, 0, 0x13, 0x05, 0xdc, 0, 7, 0, 0, 0x1d, 0x46]);
        assert_eq!(
            run(&data, 28, 2),
            format!(
                "{PREFIX}, Database Description, length 28{ROUTER}\
                 \n\tOptions [V6, External, Router], DD Flags [Init, More, Master], MTU 1500, DD-Sequence 0x00001d46"
            )
        );
    }

    #[test]
    fn requests_print_each_lsa() {
        let mut data = header(3, 40);
        data.extend_from_slice(&[0, 0, 0x20, 1, 0, 0, 0, 0, 1, 1, 1, 1]);
        data.extend_from_slice(&[0, 0, 0x20, 1, 0, 0, 0, 0, 1, 1, 1, 1]);
        let one = "\n\t  Advertising Router 1.1.1.1\
                   \n\t    Router LSA (1), Area Local Scope, LSA-ID 0.0.0.0";
        assert_eq!(
            run(&data, 40, 2),
            format!("{PREFIX}, LS-Request, length 40{ROUTER}{one}{one}")
        );
        assert_eq!(
            run(&data[..39], 40, 2),
            format!("{PREFIX}, LS-Request, length 40{ROUTER}{one} [|ospf3]")
        );
    }

    #[test]
    fn checks_go_to_the_label_and_reads_jump_out() {
        // ND_TCHECK goes to the label of ospf6_print, which marks the cut
        // and returns normally. A failed read jumps to the caller.
        let mut data = header(3, 28);
        data.extend_from_slice(&[0, 0, 0x20, 1, 0, 0, 0, 0, 1, 1, 1, 1]);
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = 2;
        assert!(ospf6_print(&mut ndo, &data[..27], 28).is_ok());
        assert!(matches!(
            ospf6_print(&mut ndo, &data[..10], 28),
            Err(Stop::Truncated)
        ));
        let text = String::from_utf8(out).expect("text");
        assert!(text.starts_with("OSPFv3, LS-Request, length 28"), "{text}");
        assert!(text.contains(ROUTER), "{text}");
        assert!(text.contains(" [|ospf3]OSPFv3"), "{text}");
    }

    /// An update with the LSAs `lsas`.
    fn update(lsas: &[u8], count: u32) -> (Vec<u8>, u32) {
        let len = 20 + lsas.len();
        let mut data = header(4, len as u16);
        data.extend_from_slice(&count.to_be_bytes());
        data.extend_from_slice(lsas);
        (data, len as u32)
    }

    fn lsa(ls_type: u16, body: &[u8]) -> Vec<u8> {
        let mut data = lshdr(ls_type, 20 + body.len() as u16);
        data.extend_from_slice(body);
        data
    }

    fn update_text(len: u32, body: &str) -> String {
        format!("{PREFIX}, LS-Update, length {len}{ROUTER}{body}")
    }

    #[test]
    fn router_lsas_print_every_link() {
        let mut body = vec![0x03, 0, 0, 0x13];
        body.extend_from_slice(&[1, 0, 0, 10, 0, 0, 0, 5, 0, 0, 0, 6, 3, 3, 3, 3]);
        body.extend_from_slice(&[2, 0, 0, 20, 0, 0, 0, 5, 0, 0, 0, 6, 4, 4, 4, 4]);
        body.extend_from_slice(&[4, 0, 0, 30, 0, 0, 0, 5, 0, 0, 0, 6, 5, 5, 5, 5]);
        body.extend_from_slice(&[9, 0, 0, 30, 0, 0, 0, 5, 0, 0, 0, 6, 5, 5, 5, 5]);
        let (data, len) = update(&lsa(0x2001, &body), 1);
        let ifs = "\n\t      Neighbor Interface-ID 0.0.0.6, Interface 0.0.0.5";
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 68\n\t    Router LSA (1), Area Local Scope, LSA-ID 0.0.0.7\
                     \n\t      Options [V6, External, Router], RLA-Flags [ABR, External]\
                     \n\t      Neighbor Router-ID 3.3.3.3{ifs}, metric 10\
                     \n\t      Neighbor Network-ID 4.4.4.4{ifs}, metric 20\
                     \n\t      Virtual Link: Neighbor Router-ID 5.5.5.5{ifs}, metric 30\
                     \n\t      Unknown Router Links Type 0x09"
                )
            )
        );
    }

    #[test]
    fn prefix_lsas_print_every_prefix() {
        // An inter-area prefix with the metric 10 and 2001:db8::/32.
        let body = [0, 0, 0, 10, 32, 0x09, 0, 7, 0x20, 0x01, 0x0d, 0xb8];
        let (data, len) = update(&lsa(0x2003, &body), 1);
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 12\n\t    Inter-Area Prefix LSA (3), Area Local Scope, LSA-ID 0.0.0.7, metric 10\
                     \n\t\t2001:db8::/32, Options [No Unicast, Propagate], metric 7"
                )
            )
        );
        // A prefix longer than 128 bits.
        let body = [0, 0, 0, 10, 129, 0, 0, 7];
        let (data, len) = update(&lsa(0x2003, &body), 1);
        assert!(run(&data, len, 2).ends_with(", metric 10 bogus prefixlen /129 [|ospf3]"));
        // A prefix past the LSA.
        let body = [0, 0, 0, 10, 64, 0, 0, 7, 0x20, 0x01, 0x0d, 0xb8];
        let (data, len) = update(&lsa(0x2003, &body), 1);
        assert!(run(&data, len, 2).ends_with(", metric 10 [|ospf3]"));
        // An intra-area prefix that refers to a network LSA.
        let mut body = vec![0, 1, 0x20, 0x02, 0, 0, 0, 9, 1, 1, 1, 1];
        body.extend_from_slice(&[0, 0, 0, 1]);
        let (data, len) = update(&lsa(0x2009, &body), 1);
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 16\n\t    Intra-Area Prefix LSA (9), Area Local Scope, LSA-ID 0.0.0.7\
                     \n\t    Network LSA (2), Area Local Scope, LSA-ID 0.0.0.9\
                     \n\t      Prefixes 1:\n\t\t::/0, metric 1"
                )
            )
        );
    }

    #[test]
    fn link_and_external_lsas_print_their_fields() {
        let mut body = vec![1, 0, 0, 0x13];
        body.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        body.extend_from_slice(&[0, 0, 0, 1, 64, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1]);
        let (data, len) = update(&lsa(0x0008, &body), 1);
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 36\n\t    Link LSA (8), Link Local Scope, LSA-ID 0.0.0.7\
                     \n\t      Options [V6, External, Router]\
                     \n\t      Priority 1, Link-local address fe80::1, Prefixes 1:\
                     \n\t\t2001:db8:0:1::/64, metric 0"
                )
            )
        );
        // An external route with every optional field, the reference
        // follows the first byte of the metric of the prefix.
        let mut body = vec![0x83, 0, 0, 20, 0, 0, 1, 0];
        body.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        body.extend_from_slice(&[9, 9, 9, 9, 8, 8, 8, 8]);
        let (data, len) = update(&lsa(0x4005, &body), 1);
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 32\n\t    External LSA (5), Domain Wide Scope, LSA-ID 0.0.0.7\
                     \n\t     Flags [External Type 2, Forwarding, Tag] metric 20\
                     \n\t\t::/0, metric 256 forward 2001:db8::1 tag 9.9.9.9 RefLSID: 8.8.8.8"
                )
            )
        );
    }

    #[test]
    fn other_lsas_are_dumped_and_counted() {
        let (data, len) = update(
            &[
                lsa(0x2002, &[0, 0, 0, 0x13, 3, 3, 3, 3]),
                lsa(0x400c, &[0xab]),
            ]
            .concat(),
            1,
        );
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 8\n\t    Network LSA (2), Area Local Scope, LSA-ID 0.0.0.7\
                     \n\t      Options [V6, External, Router]\
                     \n\t      Connected Routers:\n\t\t3.3.3.3"
                )
            )
        );
        let (data, len) = update(&lsa(0x400c, &[0xab, 0xcd]), 1);
        assert_eq!(
            run(&data, len, 2),
            update_text(
                len,
                &format!(
                    "{LSHDR} 2\n\t    Router Information LSA (12), Domain Wide Scope, LSA-ID 0.0.0.7\
                     \n\t      0x0000:  abcd"
                )
            )
        );
    }

    #[test]
    fn trailers_print_lls_and_authentication() {
        // A hello with the bits L and AT.
        let mut data = header(1, 36);
        data.extend_from_slice(&[0, 0, 0, 5, 1, 0, 0x06, 0x13, 0, 10, 0, 40]);
        data.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&[0xab, 0xcd, 0, 4]);
        data.extend_from_slice(&[0, 1, 0, 18, 0, 0, 0, 1, 0, 0, 0, 0, 0x52, 0xda, 0x4e, 0x0e]);
        data.extend_from_slice(&[0xca, 0x4d]);
        let len = data.len() as u32;
        let hello = "\n\tOptions [V6, External, Router, LLS, Authentication Trailer]\
                     \n\t  Hello Timer 10s, Dead Timer 40s, Interface-ID 0.0.0.5, Priority 1";
        let lls = "\n\tLLS Checksum 0xabcd, Data Length 4";
        let at = "\n\tAuthentication Type HMAC, Length 18, SAID 1, CSN 0x00000000:52da4e0e";
        assert_eq!(
            run(&data, len, 2),
            format!(
                "{PREFIX}, Hello, length {len}{ROUTER}{hello}\n\t  Neighbor List:{lls}{at}\
                 \n\tAuthentication Data 0x0000:  ca4d"
            )
        );
        assert_eq!(
            run(&data, len, 1),
            format!("{PREFIX}, Hello, length {len}{ROUTER}{hello}{lls}{at}")
        );
        // The trailer is cut.
        assert_eq!(
            run(&data[..len as usize - 1], len, 1),
            format!("{PREFIX}, Hello, length {len}{ROUTER}{hello}{lls}{at} [|ospf3]")
        );
        // A trailer shorter than its header.
        assert_eq!(
            run(&data[..44], 44, 1),
            format!("{PREFIX}, Hello, length 44{ROUTER}{hello}{lls} [|ospf3]")
        );
    }
}
