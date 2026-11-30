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

//! Open Shortest Path First, OSPFv2. print-ospf.c.
//!
//! A cut LSA stops the whole packet with the mark of a cut, the original
//! jumps out there. A malformed TLV ends only its LSA, the original
//! returns -1 there, and the printers of TLVs return `Ok(false)` for it.
//! The printers of grace and TE LSAs serve OSPFv3 too.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{get_be_u16, get_be_u24, get_be_u32, get_u8, tcheck_len_longjmp, ttest_len};
use crate::gmpls::{
    DIFFSERV_TE_BC_VALUES, GMPLS_ENCODING_VALUES, GMPLS_LINK_PROT_VALUES, GMPLS_SWITCH_CAP_VALUES,
    mbps,
};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::ospf::*;
use crate::util_print::{
    bittok2str_or, nd_print_invalid, nd_printjnp, print_unknown_data, tok2str,
};

// The options.
const OSPF_OPTION_MT: u8 = 0x01;
const OSPF_OPTION_E: u8 = 0x02;
const OSPF_OPTION_MC: u8 = 0x04;
const OSPF_OPTION_NP: u8 = 0x08;
const OSPF_OPTION_L: u8 = 0x10;
const OSPF_OPTION_DC: u8 = 0x20;
const OSPF_OPTION_O: u8 = 0x40;
const OSPF_OPTION_DN: u8 = 0x80;

// The authentication types.
const OSPF_AUTH_NONE: u16 = 0;
const OSPF_AUTH_SIMPLE: u16 = 1;
const OSPF_AUTH_SIMPLE_LEN: u32 = 8;
const OSPF_AUTH_MD5: u16 = 2;
const OSPF_AUTH_MD5_LEN: u32 = 16;
const OSPF_AUTH_SIZE: usize = 8;

// The flags of a database description.
const OSPF_DB_INIT: u8 = 0x04;
const OSPF_DB_MORE: u8 = 0x02;
const OSPF_DB_MASTER: u8 = 0x01;
const OSPF_DB_RESYNC: u8 = 0x08;

// The types of LSA.
const LS_TYPE_ROUTER: u8 = 1;
const LS_TYPE_NETWORK: u8 = 2;
const LS_TYPE_SUM_IP: u8 = 3;
const LS_TYPE_SUM_ABR: u8 = 4;
const LS_TYPE_ASE: u8 = 5;
const LS_TYPE_GROUP: u8 = 6;
const LS_TYPE_NSSA: u8 = 7;
const LS_TYPE_OPAQUE_LL: u8 = 9;
const LS_TYPE_OPAQUE_AL: u8 = 10;
const LS_TYPE_OPAQUE_DW: u8 = 11;

// The types of opaque LSA.
const LS_OPAQUE_TYPE_TE: u8 = 1;
const LS_OPAQUE_TYPE_GRACE: u8 = 3;
const LS_OPAQUE_TYPE_RI: u8 = 4;

// The TLVs of a TE LSA and the sub-TLVs of its link TLV.
const LS_OPAQUE_TE_TLV_ROUTER: u16 = 1;
const LS_OPAQUE_TE_TLV_LINK: u16 = 2;
const LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE: u16 = 1;
const LS_OPAQUE_TE_LINK_SUBTLV_LINK_ID: u16 = 2;
const LS_OPAQUE_TE_LINK_SUBTLV_LOCAL_IP: u16 = 3;
const LS_OPAQUE_TE_LINK_SUBTLV_REMOTE_IP: u16 = 4;
const LS_OPAQUE_TE_LINK_SUBTLV_TE_METRIC: u16 = 5;
const LS_OPAQUE_TE_LINK_SUBTLV_MAX_BW: u16 = 6;
const LS_OPAQUE_TE_LINK_SUBTLV_MAX_RES_BW: u16 = 7;
const LS_OPAQUE_TE_LINK_SUBTLV_UNRES_BW: u16 = 8;
const LS_OPAQUE_TE_LINK_SUBTLV_ADMIN_GROUP: u16 = 9;
const LS_OPAQUE_TE_LINK_SUBTLV_LINK_LOCAL_REMOTE_ID: u16 = 11;
const LS_OPAQUE_TE_LINK_SUBTLV_LINK_PROTECTION_TYPE: u16 = 14;
const LS_OPAQUE_TE_LINK_SUBTLV_INTF_SW_CAP_DESCR: u16 = 15;
const LS_OPAQUE_TE_LINK_SUBTLV_SHARED_RISK_GROUP: u16 = 16;
const LS_OPAQUE_TE_LINK_SUBTLV_BW_CONSTRAINTS: u16 = 17;
const LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE_PTP: u8 = 1;
const LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE_MA: u8 = 2;

// The TLVs of a grace LSA.
const LS_OPAQUE_GRACE_TLV_PERIOD: u16 = 1;
const LS_OPAQUE_GRACE_TLV_REASON: u16 = 2;
const LS_OPAQUE_GRACE_TLV_INT_ADDRESS: u16 = 3;
const LS_OPAQUE_GRACE_TLV_REASON_UNKNOWN: u8 = 0;
const LS_OPAQUE_GRACE_TLV_REASON_SW_RESTART: u8 = 1;
const LS_OPAQUE_GRACE_TLV_REASON_SW_UPGRADE: u8 = 2;
const LS_OPAQUE_GRACE_TLV_REASON_CP_SWITCH: u8 = 3;

// The TLV of a router information LSA.
const LS_OPAQUE_RI_TLV_CAP: u16 = 1;

// The types of a link in a router LSA.
const RLA_TYPE_ROUTER: u8 = 1;
const RLA_TYPE_TRANSIT: u8 = 2;
const RLA_TYPE_STUB: u8 = 3;
const RLA_TYPE_VIRTUAL: u8 = 4;

// The flags of a router LSA.
const RLA_FLAG_B: u8 = 0x01;
const RLA_FLAG_E: u8 = 0x02;
const RLA_FLAG_V: u8 = 0x04;
const RLA_FLAG_W: u8 = 0x08;
const RLA_FLAG_NT: u8 = 0x10;
const RLA_FLAG_H: u8 = 0x80;

// The topology in the metric of summary and AS external LSAs.
const SLA_MASK_TOS: u32 = 0x7f00_0000;
const SLA_SHIFT_TOS: u32 = 24;
const ASLA_MASK_TOS: u32 = 0x7f00_0000;
const ASLA_SHIFT_TOS: u32 = 24;

// The vertex types of a group membership LSA.
const MCLA_VERTEX_ROUTER: u32 = 1;
const MCLA_VERTEX_NETWORK: u32 = 2;

// The link-local signaling TLVs and options.
const OSPF_LLS_EO: u16 = 1;
const OSPF_LLS_MD5: u16 = 2;
const OSPF_LLS_EO_LR: u32 = 0x0000_0001;
const OSPF_LLS_EO_RS: u32 = 0x0000_0002;

/// The offsets of the fields of struct ospfhdr in ospf.h.
struct Hdr;

impl Hdr {
    const VERSION: usize = 0;
    const TYPE: usize = 1;
    const LEN: usize = 2;
    const ROUTERID: usize = 4;
    const AREAID: usize = 8;
    const AUTHTYPE: usize = 14;
    const AUTHDATA: usize = 16;
    const HELLO_MASK: usize = 24;
    const HELLO_HELLOINT: usize = 28;
    const HELLO_OPTIONS: usize = 30;
    const HELLO_PRIORITY: usize = 31;
    const HELLO_DEADINT: usize = 32;
    const HELLO_DR: usize = 36;
    const HELLO_BDR: usize = 40;
    const HELLO_NEIGHBOR: usize = 44;
    const DB_IFMTU: usize = 24;
    const DB_OPTIONS: usize = 26;
    const DB_FLAGS: usize = 27;
    const DB_SEQ: usize = 28;
    const DB_LSHDR: usize = 32;
    const LSR: usize = 24;
    const LSU_COUNT: usize = 24;
    const LSU_LSA: usize = 28;
    const LSA_LSHDR: usize = 24;
}

/// The offsets of the fields of struct lsa_hdr in ospf.h, and the sizes
/// of the repeated parts of LSAs and requests.
struct Lsa;

impl Lsa {
    const AGE: usize = 0;
    const OPTIONS: usize = 2;
    const TYPE: usize = 3;
    const ID: usize = 4;
    const ROUTER: usize = 8;
    const SEQ: usize = 12;
    const LENGTH: usize = 18;
    const RLALINK: usize = 12;
    const TOS: usize = 4;
    const ASLAMETRIC: usize = 12;
    const MCLA: usize = 8;
    const LSR: usize = 12;
}

const OSPF_OPTION_VALUES: &[(u8, &str)] = &[
    (OSPF_OPTION_MT, "MultiTopology"),
    (OSPF_OPTION_E, "External"),
    (OSPF_OPTION_MC, "Multicast"),
    (OSPF_OPTION_NP, "NSSA"),
    (OSPF_OPTION_L, "LLS"),
    (OSPF_OPTION_DC, "Demand Circuit"),
    (OSPF_OPTION_O, "Opaque"),
    (OSPF_OPTION_DN, "Up/Down"),
];

const OSPF_AUTHTYPE_VALUES: &[(u16, &str)] = &[
    (OSPF_AUTH_NONE, "none"),
    (OSPF_AUTH_SIMPLE, "simple"),
    (OSPF_AUTH_MD5, "MD5"),
];

const OSPF_RLA_FLAG_VALUES: &[(u8, &str)] = &[
    (RLA_FLAG_B, "ABR"),
    (RLA_FLAG_E, "ASBR"),
    (RLA_FLAG_V, "Virtual"),
    (RLA_FLAG_W, "Wildcard"),
    (RLA_FLAG_NT, "Nt"),
    (RLA_FLAG_H, "Host"),
];

const TYPE2STR: &[(u8, &str)] = &[
    (OSPF_TYPE_HELLO, "Hello"),
    (OSPF_TYPE_DD, "Database Description"),
    (OSPF_TYPE_LS_REQ, "LS-Request"),
    (OSPF_TYPE_LS_UPDATE, "LS-Update"),
    (OSPF_TYPE_LS_ACK, "LS-Ack"),
];

const LSA_VALUES: &[(u8, &str)] = &[
    (LS_TYPE_ROUTER, "Router"),
    (LS_TYPE_NETWORK, "Network"),
    (LS_TYPE_SUM_IP, "Summary"),
    (LS_TYPE_SUM_ABR, "ASBR Summary"),
    (LS_TYPE_ASE, "External"),
    (LS_TYPE_GROUP, "Multicast Group"),
    (LS_TYPE_NSSA, "NSSA"),
    (LS_TYPE_OPAQUE_LL, "Link Local Opaque"),
    (LS_TYPE_OPAQUE_AL, "Area Local Opaque"),
    (LS_TYPE_OPAQUE_DW, "Domain Wide Opaque"),
];

const OSPF_DD_FLAG_VALUES: &[(u8, &str)] = &[
    (OSPF_DB_INIT, "Init"),
    (OSPF_DB_MORE, "More"),
    (OSPF_DB_MASTER, "Master"),
    (OSPF_DB_RESYNC, "OOBResync"),
];

const LSA_OPAQUE_VALUES: &[(u8, &str)] = &[
    (LS_OPAQUE_TYPE_TE, "Traffic Engineering"),
    (LS_OPAQUE_TYPE_GRACE, "Graceful restart"),
    (LS_OPAQUE_TYPE_RI, "Router Information"),
];

const LSA_OPAQUE_TE_TLV_VALUES: &[(u16, &str)] = &[
    (LS_OPAQUE_TE_TLV_ROUTER, "Router Address"),
    (LS_OPAQUE_TE_TLV_LINK, "Link"),
];

const LSA_OPAQUE_TE_LINK_TLV_SUBTLV_VALUES: &[(u16, &str)] = &[
    (LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE, "Link Type"),
    (LS_OPAQUE_TE_LINK_SUBTLV_LINK_ID, "Link ID"),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_LOCAL_IP,
        "Local Interface IP address",
    ),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_REMOTE_IP,
        "Remote Interface IP address",
    ),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_TE_METRIC,
        "Traffic Engineering Metric",
    ),
    (LS_OPAQUE_TE_LINK_SUBTLV_MAX_BW, "Maximum Bandwidth"),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_MAX_RES_BW,
        "Maximum Reservable Bandwidth",
    ),
    (LS_OPAQUE_TE_LINK_SUBTLV_UNRES_BW, "Unreserved Bandwidth"),
    (LS_OPAQUE_TE_LINK_SUBTLV_ADMIN_GROUP, "Administrative Group"),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_LINK_LOCAL_REMOTE_ID,
        "Link Local/Remote Identifier",
    ),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_LINK_PROTECTION_TYPE,
        "Link Protection Type",
    ),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_INTF_SW_CAP_DESCR,
        "Interface Switching Capability",
    ),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_SHARED_RISK_GROUP,
        "Shared Risk Link Group",
    ),
    (
        LS_OPAQUE_TE_LINK_SUBTLV_BW_CONSTRAINTS,
        "Bandwidth Constraints",
    ),
];

const LSA_OPAQUE_GRACE_TLV_VALUES: &[(u16, &str)] = &[
    (LS_OPAQUE_GRACE_TLV_PERIOD, "Grace Period"),
    (LS_OPAQUE_GRACE_TLV_REASON, "Graceful restart Reason"),
    (LS_OPAQUE_GRACE_TLV_INT_ADDRESS, "IPv4 interface address"),
];

const LSA_OPAQUE_GRACE_TLV_REASON_VALUES: &[(u8, &str)] = &[
    (LS_OPAQUE_GRACE_TLV_REASON_UNKNOWN, "Unknown"),
    (LS_OPAQUE_GRACE_TLV_REASON_SW_RESTART, "Software Restart"),
    (
        LS_OPAQUE_GRACE_TLV_REASON_SW_UPGRADE,
        "Software Reload/Upgrade",
    ),
    (
        LS_OPAQUE_GRACE_TLV_REASON_CP_SWITCH,
        "Control Processor Switch",
    ),
];

const LSA_OPAQUE_TE_TLV_LINK_TYPE_SUB_TLV_VALUES: &[(u8, &str)] = &[
    (LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE_PTP, "Point-to-point"),
    (LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE_MA, "Multi-Access"),
];

const LSA_OPAQUE_RI_TLV_VALUES: &[(u16, &str)] = &[(LS_OPAQUE_RI_TLV_CAP, "Router Capabilities")];

const LSA_OPAQUE_RI_TLV_CAP_VALUES: &[(u32, &str)] = &[
    (1, "Reserved"),
    (2, "Reserved"),
    (4, "Reserved"),
    (8, "Reserved"),
    (16, "graceful restart capable"),
    (32, "graceful restart helper"),
    (64, "Stub router support"),
    (128, "Traffic engineering"),
    (256, "p2p over LAN"),
    (512, "path computation server"),
];

const OSPF_LLS_TLV_VALUES: &[(u16, &str)] = &[
    (OSPF_LLS_EO, "Extended Options"),
    (OSPF_LLS_MD5, "MD5 Authentication"),
];

const OSPF_LLS_EO_OPTIONS: &[(u32, &str)] =
    &[(OSPF_LLS_EO_LR, "LSDB resync"), (OSPF_LLS_EO_RS, "Restart")];

/// The topologies of draft-ietf-ospf-mt-09.
const OSPF_TOPOLOGY_VALUES: &[(u32, &str)] = &[(0, "default"), (1, "multicast"), (2, "management")];

/// `len` rounded up to a multiple of 4. In OSPF everything is aligned to
/// 32 bits, TLVs too.
fn pad4(len: u32) -> u32 {
    len.next_multiple_of(4)
}

/// Whether an LSA of type `ls_type` has the opaque type and ID in place of
/// the LSA ID.
fn is_opaque(ls_type: u32) -> bool {
    [LS_TYPE_OPAQUE_LL, LS_TYPE_OPAQUE_AL, LS_TYPE_OPAQUE_DW]
        .iter()
        .any(|&t| u32::from(t) == ls_type)
}

/// The name of an LSA type, which a request has in 32 bits.
fn lsa_name(ls_type: u32) -> &'static str {
    u8::try_from(ls_type)
        .ok()
        .and_then(|t| tok2str(LSA_VALUES, t))
        .unwrap_or("unknown")
}

/// Prints `text` and the marker of a bad value, and gives up on the LSA.
/// The `invalid` label of ospf_te_lsa_print.
fn invalid(ndo: &mut Netdissect, text: &str) -> Result<bool, Stop> {
    nd_print!(ndo, "{text}")?;
    nd_print_invalid(ndo)?;
    Ok(false)
}

/// Prints the TLVs of a grace LSA of `ls_length` bytes at `tptr`. Returns
/// false where the original returns -1. print-ospf.c, ospf_grace_lsa_print.
pub(crate) fn ospf_grace_lsa_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    mut ls_length: u32,
) -> Result<bool, Stop> {
    while ls_length > 0 {
        if !ttest_len(bp, tptr, 4) {
            return Ok(false);
        }
        if ls_length < 4 {
            nd_print!(ndo, "\n\t    Remaining LS length {ls_length} < 4")?;
            return Ok(false);
        }
        let tlv_type = get_be_u16(bp, tptr)?;
        let tlv_length = u32::from(get_be_u16(bp, tptr + 2)?);
        tptr += 4;
        ls_length -= 4;

        let name = tok2str(LSA_OPAQUE_GRACE_TLV_VALUES, tlv_type).unwrap_or("unknown");
        nd_print!(
            ndo,
            "\n\t    {name} TLV ({tlv_type}), length {tlv_length}, value: "
        )?;
        if tlv_length > ls_length {
            nd_print!(ndo, "\n\t    Bogus length {tlv_length} > {ls_length}")?;
            return Ok(false);
        }
        // Infinite loop protection.
        if tlv_type == 0 || tlv_length == 0 {
            return Ok(false);
        }
        if !ttest_len(bp, tptr, tlv_length as usize) {
            return Ok(false);
        }
        match tlv_type {
            LS_OPAQUE_GRACE_TLV_PERIOD => {
                if tlv_length != 4 {
                    nd_print!(ndo, "\n\t    Bogus length {tlv_length} != 4")?;
                    return Ok(false);
                }
                nd_print!(ndo, "{}s", get_be_u32(bp, tptr)?)?;
            }
            LS_OPAQUE_GRACE_TLV_REASON => {
                if tlv_length != 1 {
                    nd_print!(ndo, "\n\t    Bogus length {tlv_length} != 1")?;
                    return Ok(false);
                }
                let reason = get_u8(bp, tptr)?;
                let name = tok2str(LSA_OPAQUE_GRACE_TLV_REASON_VALUES, reason).unwrap_or("Unknown");
                nd_print!(ndo, "{name} ({reason})")?;
            }
            LS_OPAQUE_GRACE_TLV_INT_ADDRESS => {
                if tlv_length != 4 {
                    nd_print!(ndo, "\n\t    Bogus length {tlv_length} != 4")?;
                    return Ok(false);
                }
                let address = get_ipaddr_string(ndo, bp, tptr)?;
                nd_print!(ndo, "{address}")?;
            }
            _ => {
                if ndo.vflag <= 1 && !print_unknown_data(ndo, bp, tptr, "\n\t      ", tlv_length)? {
                    return Ok(false);
                }
            }
        }
        let tlv_length = pad4(tlv_length);
        // The padding may take the unsigned length of the original below
        // zero, and then the loop runs until the data ends.
        ls_length = ls_length.wrapping_sub(tlv_length);
        tptr += tlv_length as usize;
    }
    Ok(true)
}

/// Prints the value of a sub-TLV of a TE link TLV, and moves `tptr` on
/// where the original does. Returns false where the original returns -1.
/// print-ospf.c, ospf_te_lsa_print.
fn te_link_subtlv_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tptr: &mut usize,
    subtlv_type: u16,
    subtlv_length: u32,
) -> Result<bool, Stop> {
    let at = *tptr;
    match subtlv_type {
        LS_OPAQUE_TE_LINK_SUBTLV_ADMIN_GROUP => {
            if subtlv_length != 4 {
                return invalid(ndo, " != 4");
            }
            nd_print!(ndo, ", 0x{:08x}", get_be_u32(bp, at)?)?;
        }
        LS_OPAQUE_TE_LINK_SUBTLV_LINK_ID | LS_OPAQUE_TE_LINK_SUBTLV_LINK_LOCAL_REMOTE_ID => {
            if subtlv_length != 4 && subtlv_length != 8 {
                return invalid(ndo, " != 4 && != 8");
            }
            let id = get_ipaddr_string(ndo, bp, at)?;
            nd_print!(ndo, ", {id} (0x{:08x})", get_be_u32(bp, at)?)?;
            // RFC 4203.
            if subtlv_length == 8 {
                let id = get_ipaddr_string(ndo, bp, at + 4)?;
                nd_print!(ndo, ", {id} (0x{:08x})", get_be_u32(bp, at + 4)?)?;
            }
        }
        LS_OPAQUE_TE_LINK_SUBTLV_LOCAL_IP | LS_OPAQUE_TE_LINK_SUBTLV_REMOTE_IP => {
            if subtlv_length != 4 {
                return invalid(ndo, " != 4");
            }
            let address = get_ipaddr_string(ndo, bp, at)?;
            nd_print!(ndo, ", {address}")?;
        }
        LS_OPAQUE_TE_LINK_SUBTLV_MAX_BW | LS_OPAQUE_TE_LINK_SUBTLV_MAX_RES_BW => {
            if subtlv_length != 4 {
                return invalid(ndo, " != 4");
            }
            nd_print!(ndo, ", {} Mbps", mbps(get_be_u32(bp, at)?))?;
        }
        LS_OPAQUE_TE_LINK_SUBTLV_UNRES_BW => {
            if subtlv_length != 32 {
                return invalid(ndo, " != 32");
            }
            for te_class in 0..8 {
                let bw = mbps(get_be_u32(bp, at + te_class * 4)?);
                nd_print!(ndo, "\n\t\tTE-Class {te_class}: {bw} Mbps")?;
            }
        }
        LS_OPAQUE_TE_LINK_SUBTLV_BW_CONSTRAINTS => {
            if subtlv_length < 4 {
                return invalid(ndo, " < 4");
            }
            // The model ID in 1 byte and 3 reserved bytes.
            let model = get_u8(bp, at)?;
            let name = tok2str(DIFFSERV_TE_BC_VALUES, model).unwrap_or("unknown");
            nd_print!(
                ndo,
                "\n\t\tBandwidth Constraints Model ID: {name} ({model})"
            )?;
            if !subtlv_length.is_multiple_of(4) {
                return invalid(ndo, &format!("\n\t\tlength {subtlv_length} != N x 4"));
            }
            if subtlv_length > 36 {
                return invalid(ndo, &format!("\n\t\tlength {subtlv_length} > 36"));
            }
            for te_class in 0..(subtlv_length as usize - 4) / 4 {
                let bw = mbps(get_be_u32(bp, at + 4 + te_class * 4)?);
                nd_print!(ndo, "\n\t\t  Bandwidth constraint CT{te_class}: {bw} Mbps")?;
            }
        }
        LS_OPAQUE_TE_LINK_SUBTLV_TE_METRIC => {
            if subtlv_length != 4 {
                return invalid(ndo, " != 4");
            }
            nd_print!(ndo, ", Metric {}", get_be_u32(bp, at)?)?;
        }
        LS_OPAQUE_TE_LINK_SUBTLV_LINK_PROTECTION_TYPE => {
            // The protection capabilities in 1 byte and 3 reserved bytes.
            if subtlv_length != 4 {
                return invalid(ndo, " != 4");
            }
            let prot = u32::from(get_u8(bp, at)?);
            nd_print!(
                ndo,
                ", {}",
                bittok2str_or(GMPLS_LINK_PROT_VALUES, prot, "none")
            )?;
        }
        LS_OPAQUE_TE_LINK_SUBTLV_INTF_SW_CAP_DESCR => {
            if subtlv_length < 36 {
                return invalid(ndo, " < 36");
            }
            // The switching capability and the encoding in a byte each,
            // and 2 reserved bytes.
            let cap = tok2str(GMPLS_SWITCH_CAP_VALUES, get_u8(bp, at)?).unwrap_or("Unknown");
            nd_print!(ndo, "\n\t\tInterface Switching Capability: {cap}")?;
            let encoding = tok2str(GMPLS_ENCODING_VALUES, get_u8(bp, at + 1)?).unwrap_or("Unknown");
            nd_print!(
                ndo,
                "\n\t\tLSP Encoding: {encoding}\n\t\tMax LSP Bandwidth:"
            )?;
            for level in 0..8 {
                let bw = mbps(get_be_u32(bp, at + 4 + level * 4)?);
                nd_print!(ndo, "\n\t\t  priority level {level}: {bw} Mbps")?;
            }
        }
        LS_OPAQUE_TE_LINK_SUBTLV_LINK_TYPE => {
            if subtlv_length != 1 {
                return invalid(ndo, " != 1");
            }
            let link_type = get_u8(bp, at)?;
            let name =
                tok2str(LSA_OPAQUE_TE_TLV_LINK_TYPE_SUB_TLV_VALUES, link_type).unwrap_or("unknown");
            nd_print!(ndo, ", {name} ({link_type})")?;
        }
        LS_OPAQUE_TE_LINK_SUBTLV_SHARED_RISK_GROUP => {
            if !subtlv_length.is_multiple_of(4) {
                return invalid(ndo, " != N x 4");
            }
            let mut count_srlg = subtlv_length / 4;
            if count_srlg != 0 {
                nd_print!(ndo, "\n\t\t  Shared risk group: ")?;
            }
            // The original moves on over the groups here, and by the
            // length of the sub-TLV once more after it.
            while count_srlg > 0 {
                nd_print!(ndo, "{}", get_be_u32(bp, *tptr)?)?;
                *tptr += 4;
                count_srlg -= 1;
                if count_srlg > 0 {
                    nd_print!(ndo, ", ")?;
                }
            }
        }
        _ => {
            if ndo.vflag <= 1 && !print_unknown_data(ndo, bp, at, "\n\t\t", subtlv_length)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Prints the TLVs of a TE LSA of `ls_length` bytes at `tptr`. Returns
/// false where the original returns -1. print-ospf.c, ospf_te_lsa_print.
pub(crate) fn ospf_te_lsa_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    mut ls_length: u32,
) -> Result<bool, Stop> {
    while ls_length != 0 {
        if !ttest_len(bp, tptr, 4) {
            return Ok(false);
        }
        if ls_length < 4 {
            nd_print!(ndo, "\n\t    Remaining LS length {ls_length} < 4")?;
            return Ok(false);
        }
        let tlv_type = get_be_u16(bp, tptr)?;
        let mut tlv_length = u32::from(get_be_u16(bp, tptr + 2)?);
        tptr += 4;
        ls_length -= 4;

        let name = tok2str(LSA_OPAQUE_TE_TLV_VALUES, tlv_type).unwrap_or("unknown");
        nd_print!(ndo, "\n\t    {name} TLV ({tlv_type}), length: {tlv_length}")?;
        if tlv_length > ls_length {
            nd_print!(ndo, "\n\t    Bogus length {tlv_length} > {ls_length}")?;
            return Ok(false);
        }
        // Infinite loop protection.
        if tlv_type == 0 || tlv_length == 0 {
            return Ok(false);
        }
        match tlv_type {
            LS_OPAQUE_TE_TLV_LINK => {
                // The sub-TLVs use up the length of the TLV, so after them
                // the original moves on by nothing and keeps the length of
                // the LSA as it was.
                while tlv_length != 0 {
                    if tlv_length < 4 {
                        nd_print!(ndo, "\n\t    Remaining TLV length {tlv_length} < 4")?;
                        return Ok(false);
                    }
                    let subtlv_type = get_be_u16(bp, tptr)?;
                    let subtlv_length = u32::from(get_be_u16(bp, tptr + 2)?);
                    tptr += 4;
                    tlv_length -= 4;
                    // Infinite loop protection.
                    if subtlv_type == 0 || subtlv_length == 0 {
                        return invalid(ndo, "");
                    }
                    let name = tok2str(LSA_OPAQUE_TE_LINK_TLV_SUBTLV_VALUES, subtlv_type)
                        .unwrap_or("unknown");
                    nd_print!(
                        ndo,
                        "\n\t      {name} subTLV ({subtlv_type}), length: {subtlv_length}"
                    )?;
                    if tlv_length < subtlv_length {
                        nd_print!(
                            ndo,
                            "\n\t    Remaining TLV length {} < {}",
                            tlv_length + 4,
                            subtlv_length + 4
                        )?;
                        return Ok(false);
                    }
                    if !ttest_len(bp, tptr, subtlv_length as usize) {
                        return Ok(false);
                    }
                    if !te_link_subtlv_print(ndo, bp, &mut tptr, subtlv_type, subtlv_length)? {
                        return Ok(false);
                    }
                    let subtlv_length = pad4(subtlv_length);
                    if tlv_length < subtlv_length {
                        nd_print!(
                            ndo,
                            "\n\t    Remaining TLV length {} < {}",
                            tlv_length + 4,
                            subtlv_length + 4
                        )?;
                        return Ok(false);
                    }
                    tlv_length -= subtlv_length;
                    tptr += subtlv_length as usize;
                }
            }
            LS_OPAQUE_TE_TLV_ROUTER => {
                if tlv_length < 4 {
                    nd_print!(ndo, "\n\t    TLV length {tlv_length} < 4")?;
                    return Ok(false);
                }
                let address = get_ipaddr_string(ndo, bp, tptr)?;
                nd_print!(ndo, ", {address}")?;
            }
            _ => {
                if ndo.vflag <= 1 && !print_unknown_data(ndo, bp, tptr, "\n\t      ", tlv_length)? {
                    return Ok(false);
                }
            }
        }
        let tlv_length = pad4(tlv_length);
        if tlv_length > ls_length {
            nd_print!(
                ndo,
                "\n\t    Bogus padded length {tlv_length} > {ls_length}"
            )?;
            return Ok(false);
        }
        ls_length -= tlv_length;
        tptr += tlv_length as usize;
    }
    Ok(true)
}

/// Prints the LSA header at `lshp`, and returns the length of the LSA, or
/// None when it is shorter than the header. print-ospf.c, ospf_print_lshdr.
fn ospf_print_lshdr(ndo: &mut Netdissect, bp: &[u8], lshp: usize) -> Result<Option<u32>, Stop> {
    let ls_length = u32::from(get_be_u16(bp, lshp + Lsa::LENGTH)?);
    if ls_length < LSA_HDR_LEN as u32 {
        nd_print!(
            ndo,
            "\n\t    Bogus length {ls_length} < header ({LSA_HDR_LEN})"
        )?;
        return Ok(None);
    }
    let router = get_ipaddr_string(ndo, bp, lshp + Lsa::ROUTER)?;
    let seq = get_be_u32(bp, lshp + Lsa::SEQ)?;
    let age = get_be_u16(bp, lshp + Lsa::AGE)?;
    nd_print!(
        ndo,
        "\n\t  Advertising Router {router}, seq 0x{seq:08x}, age {age}s, length {}",
        ls_length - LSA_HDR_LEN as u32
    )?;
    let ls_type = get_u8(bp, lshp + Lsa::TYPE)?;
    let name = lsa_name(u32::from(ls_type));
    // The header of opaque LSAs has the opaque type and ID in place of
    // the LSA ID.
    if is_opaque(u32::from(ls_type)) {
        let opaque_type = get_u8(bp, lshp + Lsa::ID)?;
        let opaque_name = tok2str(LSA_OPAQUE_VALUES, opaque_type).unwrap_or("unknown");
        let opaque_id = get_be_u24(bp, lshp + Lsa::ID + 1)?;
        nd_print!(
            ndo,
            "\n\t    {name} LSA ({ls_type}), Opaque-Type {opaque_name} LSA ({opaque_type}), Opaque-ID {opaque_id}"
        )?;
    } else {
        let id = get_ipaddr_string(ndo, bp, lshp + Lsa::ID)?;
        nd_print!(ndo, "\n\t    {name} LSA ({ls_type}), LSA-ID: {id}")?;
    }
    let options = u32::from(get_u8(bp, lshp + Lsa::OPTIONS)?);
    nd_print!(
        ndo,
        "\n\t    Options: [{}]",
        bittok2str_or(OSPF_OPTION_VALUES, options, "none")
    )?;
    Ok(Some(ls_length))
}

/// Prints the metrics per topology of a link of a router LSA at `tos`.
/// All but the first metric have a valid topology ID. print-ospf.c,
/// ospf_print_tos_metrics.
fn ospf_print_tos_metrics(ndo: &mut Netdissect, bp: &[u8], mut tos: usize) -> PrintResult {
    let mut toscount = u32::from(get_u8(bp, tos + 1)?) + 1;
    let mut metric_count = 0;
    while toscount != 0 {
        let tos_type = u32::from(get_u8(bp, tos)?);
        let topology = if metric_count != 0 { tos_type } else { 0 };
        let name = tok2str(OSPF_TOPOLOGY_VALUES, topology).unwrap_or("Unknown");
        let metric = get_be_u16(bp, tos + 2)?;
        nd_print!(ndo, "\n\t\ttopology {name} ({topology}), metric {metric}")?;
        metric_count += 1;
        tos += Lsa::TOS;
        toscount -= 1;
    }
    Ok(())
}

/// Prints the metrics of a summary LSA from `lp` up to `ls_end`.
/// print-ospf.c, ospf_print_lsa.
fn summary_metrics_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut lp: usize,
    ls_end: usize,
) -> PrintResult {
    while lp < ls_end {
        let ul = get_be_u32(bp, lp)?;
        let topology = (ul & SLA_MASK_TOS) >> SLA_SHIFT_TOS;
        let name = tok2str(OSPF_TOPOLOGY_VALUES, topology).unwrap_or("Unknown");
        nd_print!(
            ndo,
            "\n\t\ttopology {name} ({topology}) metric {}",
            ul & SLA_MASK_METRIC
        )?;
        lp += 4;
    }
    Ok(())
}

/// Prints the TLVs of a router information LSA of `ls_length` bytes at
/// `tptr`. Returns false where the original gives up on the LSA.
/// print-ospf.c, ospf_print_lsa.
fn ri_lsa_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    ls_length: u32,
) -> Result<bool, Stop> {
    let mut remaining = ls_length;
    while remaining != 0 {
        tcheck_len_longjmp(bp, tptr, 4)?;
        if remaining < 4 {
            nd_print!(ndo, "\n\t    Remaining LS length {remaining} < 4")?;
            return Ok(false);
        }
        let tlv_type = get_be_u16(bp, tptr)?;
        let tlv_length = u32::from(get_be_u16(bp, tptr + 2)?);
        tptr += 4;
        remaining -= 4;

        let name = tok2str(LSA_OPAQUE_RI_TLV_VALUES, tlv_type).unwrap_or("unknown");
        nd_print!(
            ndo,
            "\n\t    {name} TLV ({tlv_type}), length: {tlv_length}, value: "
        )?;
        if tlv_length > remaining {
            nd_print!(
                ndo,
                "\n\t    Bogus length {tlv_length} > remaining LS length {remaining}"
            )?;
            return Ok(false);
        }
        tcheck_len_longjmp(bp, tptr, tlv_length as usize)?;
        match tlv_type {
            LS_OPAQUE_RI_TLV_CAP => {
                if tlv_length != 4 {
                    nd_print!(ndo, "\n\t    Bogus length {tlv_length} != 4")?;
                    return Ok(false);
                }
                let caps = get_be_u32(bp, tptr)?;
                nd_print!(
                    ndo,
                    "Capabilities: {}",
                    bittok2str_or(LSA_OPAQUE_RI_TLV_CAP_VALUES, caps, "Unknown")
                )?;
            }
            _ => {
                if ndo.vflag <= 1 && !print_unknown_data(ndo, bp, tptr, "\n\t      ", tlv_length)? {
                    return Ok(false);
                }
            }
        }
        let tlv_length = pad4(tlv_length);
        tptr += tlv_length as usize;
        // The padding may take the unsigned length of the original below
        // zero, and then the loop runs until the data ends.
        remaining = remaining.wrapping_sub(tlv_length);
    }
    Ok(true)
}

/// Prints the LSA at `lsap` and returns where it ends. print-ospf.c,
/// ospf_print_lsa.
fn ospf_print_lsa(ndo: &mut Netdissect, bp: &[u8], lsap: usize) -> Result<usize, Stop> {
    let Some(ls_length) = ospf_print_lshdr(ndo, bp, lsap)? else {
        return Err(Stop::Truncated);
    };
    let ls_end = lsap + ls_length as usize;
    let ls_length = ls_length - LSA_HDR_LEN as u32;
    let body = lsap + LSA_HDR_LEN;

    match get_u8(bp, lsap + Lsa::TYPE)? {
        LS_TYPE_ROUTER => {
            let flags = u32::from(get_u8(bp, body)?);
            nd_print!(
                ndo,
                "\n\t    Router LSA Options: [{}]",
                bittok2str_or(OSPF_RLA_FLAG_VALUES, flags, "none")
            )?;
            let rla_count = get_be_u16(bp, body + 2)?;
            let mut rlp = body + 4;
            tcheck_len_longjmp(bp, rlp, Lsa::RLALINK)?;
            for _ in 0..rla_count {
                tcheck_len_longjmp(bp, rlp, Lsa::RLALINK)?;
                let link_type = get_u8(bp, rlp + 8)?;
                let (id_label, data_label) = match link_type {
                    RLA_TYPE_VIRTUAL => ("Virtual Link: Neighbor Router-ID", "Interface Address"),
                    RLA_TYPE_ROUTER => ("Neighbor Router-ID", "Interface Address"),
                    RLA_TYPE_TRANSIT => ("Neighbor Network-ID", "Interface Address"),
                    RLA_TYPE_STUB => ("Stub Network", "Mask"),
                    _ => {
                        nd_print!(ndo, "\n\t      Unknown Router Link Type ({link_type})")?;
                        return Ok(ls_end);
                    }
                };
                let id = get_ipaddr_string(ndo, bp, rlp)?;
                let data = get_ipaddr_string(ndo, bp, rlp + 4)?;
                nd_print!(ndo, "\n\t      {id_label}: {id}, {data_label}: {data}")?;
                ospf_print_tos_metrics(ndo, bp, rlp + 8)?;
                let tos_count = usize::from(get_u8(bp, rlp + 9)?);
                rlp += Lsa::RLALINK + tos_count * Lsa::TOS;
            }
        }
        LS_TYPE_NETWORK => {
            let mask = get_ipaddr_string(ndo, bp, body)?;
            nd_print!(ndo, "\n\t    Mask {mask}\n\t    Connected Routers:")?;
            let mut ap = body + 4;
            while ap < ls_end {
                let router = get_ipaddr_string(ndo, bp, ap)?;
                nd_print!(ndo, "\n\t      {router}")?;
                ap += 4;
            }
        }
        LS_TYPE_SUM_IP => {
            tcheck_len_longjmp(bp, body, 4)?;
            let mask = get_ipaddr_string(ndo, bp, body)?;
            nd_print!(ndo, "\n\t    Mask {mask}")?;
            tcheck_len_longjmp(bp, body + 4, 4)?;
            summary_metrics_print(ndo, bp, body + 4, ls_end)?;
        }
        LS_TYPE_SUM_ABR => {
            tcheck_len_longjmp(bp, body + 4, 4)?;
            summary_metrics_print(ndo, bp, body + 4, ls_end)?;
        }
        LS_TYPE_ASE | LS_TYPE_NSSA => {
            tcheck_len_longjmp(bp, body, 4)?;
            let mask = get_ipaddr_string(ndo, bp, body)?;
            nd_print!(ndo, "\n\t    Mask {mask}")?;
            tcheck_len_longjmp(bp, body + 4, 4)?;
            let mut almp = body + 4;
            while almp < ls_end {
                let ul = get_be_u32(bp, almp)?;
                let topology = (ul & ASLA_MASK_TOS) >> ASLA_SHIFT_TOS;
                let name = tok2str(OSPF_TOPOLOGY_VALUES, topology).unwrap_or("Unknown");
                let metric_type = if ul & ASLA_FLAG_EXTERNAL != 0 { 2 } else { 1 };
                nd_print!(
                    ndo,
                    "\n\t\ttopology {name} ({topology}), type {metric_type}, metric"
                )?;
                if ul & ASLA_MASK_METRIC == 0x00ff_ffff {
                    nd_print!(ndo, " infinite")?;
                } else {
                    nd_print!(ndo, " {}", ul & ASLA_MASK_METRIC)?;
                }
                if get_be_u32(bp, almp + 4)? != 0 {
                    let forward = get_ipaddr_string(ndo, bp, almp + 4)?;
                    nd_print!(ndo, ", forward {forward}")?;
                }
                if get_be_u32(bp, almp + 8)? != 0 {
                    let tag = get_ipaddr_string(ndo, bp, almp + 8)?;
                    nd_print!(ndo, ", tag {tag}")?;
                }
                almp += Lsa::ASLAMETRIC;
            }
        }
        LS_TYPE_GROUP => {
            // The multicast extensions of July 1991.
            let mut mcp = body;
            while mcp < ls_end {
                match get_be_u32(bp, mcp)? {
                    MCLA_VERTEX_ROUTER => {
                        let id = get_ipaddr_string(ndo, bp, mcp + 4)?;
                        nd_print!(ndo, "\n\t    Router Router-ID {id}")?;
                    }
                    MCLA_VERTEX_NETWORK => {
                        let id = get_ipaddr_string(ndo, bp, mcp + 4)?;
                        nd_print!(ndo, "\n\t    Network Designated Router {id}")?;
                    }
                    vtype => nd_print!(ndo, "\n\t    unknown VertexType ({vtype})")?,
                }
                mcp += Lsa::MCLA;
            }
        }
        LS_TYPE_OPAQUE_LL | LS_TYPE_OPAQUE_AL | LS_TYPE_OPAQUE_DW => {
            let printed = match get_u8(bp, lsap + Lsa::ID)? {
                LS_OPAQUE_TYPE_RI => ri_lsa_print(ndo, bp, body, ls_length)?,
                LS_OPAQUE_TYPE_GRACE => ospf_grace_lsa_print(ndo, bp, body, ls_length)?,
                LS_OPAQUE_TYPE_TE => ospf_te_lsa_print(ndo, bp, body, ls_length)?,
                _ => ndo.vflag > 1 || print_unknown_data(ndo, bp, body, "\n\t    ", ls_length)?,
            };
            if !printed {
                return Ok(ls_end);
            }
        }
        _ => {}
    }
    // An extra hex dump from -vv on.
    if ndo.vflag > 1 {
        print_unknown_data(ndo, bp, body, "\n\t    ", ls_length)?;
    }
    Ok(ls_end)
}

/// Prints the link-local signaling data after the OSPF data, RFC 4813.
/// print-ospf.c, ospf_decode_lls.
fn ospf_decode_lls(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let options = match get_u8(bp, Hdr::TYPE)? {
        OSPF_TYPE_HELLO => get_u8(bp, Hdr::HELLO_OPTIONS)?,
        OSPF_TYPE_DD => get_u8(bp, Hdr::DB_OPTIONS)?,
        _ => return Ok(()),
    };
    if options & OSPF_OPTION_L == 0 {
        return Ok(());
    }
    let mut length2 = u32::from(get_be_u16(bp, Hdr::LEN)?);
    let mut dptr = length2 as usize;
    let dataend = length as usize;
    if get_be_u16(bp, Hdr::AUTHTYPE)? == OSPF_AUTH_MD5 {
        let auth_length = get_u8(bp, Hdr::AUTHDATA + 3)?;
        dptr += usize::from(auth_length);
        length2 += u32::from(auth_length);
    }
    if length2 >= length {
        return nd_print!(ndo, "\n\t[LLS truncated]");
    }
    nd_print!(ndo, "\n\t  LLS: checksum: 0x{:04x}", get_be_u16(bp, dptr)?)?;
    dptr += 2;
    nd_print!(ndo, ", length: {}", get_be_u16(bp, dptr)?)?;
    dptr += 2;
    while dptr < dataend {
        let lls_type = get_be_u16(bp, dptr)?;
        let name = tok2str(OSPF_LLS_TLV_VALUES, lls_type).unwrap_or("Unknown TLV");
        nd_print!(ndo, "\n\t    {name} ({lls_type})")?;
        dptr += 2;
        let mut lls_len = get_be_u16(bp, dptr)?;
        nd_print!(ndo, ", length: {lls_len}")?;
        dptr += 2;
        match lls_type {
            OSPF_LLS_EO => {
                if lls_len != 4 {
                    nd_print!(ndo, " [should be 4]")?;
                    lls_len = 4;
                }
                let flags = get_be_u32(bp, dptr)?;
                nd_print!(
                    ndo,
                    "\n\t      Options: 0x{flags:08x} [{}]",
                    bittok2str_or(OSPF_LLS_EO_OPTIONS, flags, "?")
                )?;
            }
            OSPF_LLS_MD5 => {
                if lls_len != 20 {
                    nd_print!(ndo, " [should be 20]")?;
                    lls_len = 20;
                }
                nd_print!(
                    ndo,
                    "\n\t      Sequence number: 0x{:08x}",
                    get_be_u32(bp, dptr)?
                )?;
            }
            _ => {}
        }
        dptr += usize::from(lls_len);
    }
    Ok(())
}

/// Prints the body of an OSPFv2 packet that ends at `dataend`.
/// print-ospf.c, ospf_decode_v2.
fn ospf_decode_v2(ndo: &mut Netdissect, bp: &[u8], dataend: usize) -> PrintResult {
    match get_u8(bp, Hdr::TYPE)? {
        OSPF_TYPE_HELLO => {
            let options = u32::from(get_u8(bp, Hdr::HELLO_OPTIONS)?);
            nd_print!(
                ndo,
                "\n\tOptions [{}]",
                bittok2str_or(OSPF_OPTION_VALUES, options, "none")
            )?;
            let helloint = get_be_u16(bp, Hdr::HELLO_HELLOINT)?;
            let deadint = get_be_u32(bp, Hdr::HELLO_DEADINT)?;
            let mask = get_ipaddr_string(ndo, bp, Hdr::HELLO_MASK)?;
            let priority = get_u8(bp, Hdr::HELLO_PRIORITY)?;
            nd_print!(
                ndo,
                "\n\t  Hello Timer {helloint}s, Dead Timer {deadint}s, Mask {mask}, Priority {priority}"
            )?;
            if get_be_u32(bp, Hdr::HELLO_DR)? != 0 {
                let dr = get_ipaddr_string(ndo, bp, Hdr::HELLO_DR)?;
                nd_print!(ndo, "\n\t  Designated Router {dr}")?;
            }
            if get_be_u32(bp, Hdr::HELLO_BDR)? != 0 {
                let bdr = get_ipaddr_string(ndo, bp, Hdr::HELLO_BDR)?;
                nd_print!(ndo, ", Backup Designated Router {bdr}")?;
            }
            let mut ap = Hdr::HELLO_NEIGHBOR;
            if ap < dataend {
                nd_print!(ndo, "\n\t  Neighbor List:")?;
            }
            while ap < dataend {
                let neighbor = get_ipaddr_string(ndo, bp, ap)?;
                nd_print!(ndo, "\n\t    {neighbor}")?;
                ap += 4;
            }
        }
        OSPF_TYPE_DD => {
            let options = u32::from(get_u8(bp, Hdr::DB_OPTIONS)?);
            nd_print!(
                ndo,
                "\n\tOptions [{}]",
                bittok2str_or(OSPF_OPTION_VALUES, options, "none")
            )?;
            let flags = u32::from(get_u8(bp, Hdr::DB_FLAGS)?);
            nd_print!(
                ndo,
                ", DD Flags [{}]",
                bittok2str_or(OSPF_DD_FLAG_VALUES, flags, "none")
            )?;
            let mtu = get_be_u16(bp, Hdr::DB_IFMTU)?;
            if mtu != 0 {
                nd_print!(ndo, ", MTU: {mtu}")?;
            }
            nd_print!(ndo, ", Sequence: 0x{:08x}", get_be_u32(bp, Hdr::DB_SEQ)?)?;
            let mut lshp = Hdr::DB_LSHDR;
            while lshp < dataend && ospf_print_lshdr(ndo, bp, lshp)?.is_some() {
                lshp += LSA_HDR_LEN;
            }
        }
        OSPF_TYPE_LS_REQ => {
            let mut lsrp = Hdr::LSR;
            while lsrp < dataend {
                tcheck_len_longjmp(bp, lsrp, Lsa::LSR)?;
                let router = get_ipaddr_string(ndo, bp, lsrp + 8)?;
                let ls_type = get_be_u32(bp, lsrp)?;
                let name = lsa_name(ls_type);
                nd_print!(
                    ndo,
                    "\n\t  Advertising Router: {router}, {name} LSA ({ls_type})"
                )?;
                // The request of an opaque LSA has the opaque type and ID
                // in place of the LSA ID.
                if is_opaque(ls_type) {
                    let opaque_type = get_u8(bp, lsrp + 4)?;
                    let opaque_name = tok2str(LSA_OPAQUE_VALUES, opaque_type).unwrap_or("unknown");
                    let opaque_id = get_be_u24(bp, lsrp + 5)?;
                    nd_print!(
                        ndo,
                        ", Opaque-Type: {opaque_name} LSA ({opaque_type}), Opaque-ID: {opaque_id}"
                    )?;
                } else {
                    let id = get_ipaddr_string(ndo, bp, lsrp + 4)?;
                    nd_print!(ndo, ", LSA-ID: {id}")?;
                }
                lsrp += Lsa::LSR;
            }
        }
        OSPF_TYPE_LS_UPDATE => {
            let mut lsap = Hdr::LSU_LSA;
            let lsa_count_max = get_be_u32(bp, Hdr::LSU_COUNT)?;
            let plural = if lsa_count_max != 1 { "s" } else { "" };
            nd_print!(ndo, ", {lsa_count_max} LSA{plural}")?;
            for lsa_count in 1..=lsa_count_max {
                nd_print!(ndo, "\n\t  LSA #{lsa_count}")?;
                lsap = ospf_print_lsa(ndo, bp, lsap)?;
            }
        }
        OSPF_TYPE_LS_ACK => {
            let mut lshp = Hdr::LSA_LSHDR;
            while lshp < dataend {
                ospf_print_lshdr(ndo, bp, lshp)?;
                lshp += LSA_HDR_LEN;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Prints an OSPF packet of `length` bytes. print-ospf.c, ospf_print.
pub fn ospf_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ospf2";
    let mut bp = bp;
    let mut length = length;
    // The original strips the MD5 trailer before anything else, from the
    // length and from the captured data.
    if get_be_u16(bp, Hdr::AUTHTYPE)? == OSPF_AUTH_MD5 {
        length = length.wrapping_sub(OSPF_AUTH_MD5_LEN);
        let end = bp.len().saturating_sub(OSPF_AUTH_MD5_LEN as usize);
        bp = bp.get(..end).unwrap_or_default();
    }

    let ospf_type = get_u8(bp, Hdr::TYPE)?;
    let version = get_u8(bp, Hdr::VERSION)?;
    let Some(name) = tok2str(TYPE2STR, ospf_type) else {
        return nd_print!(
            ndo,
            "OSPFv{version}, unknown LS-type {ospf_type}, length {length}"
        );
    };
    nd_print!(ndo, "OSPFv{version}, {name}, length {length}")?;
    if ndo.vflag == 0 {
        return Ok(());
    }

    let ospf_len = get_be_u16(bp, Hdr::LEN)?;
    if length != u32::from(ospf_len) {
        nd_print!(ndo, " [len {ospf_len}]")?;
    }
    let dataend = if length > u32::from(ospf_len) {
        usize::from(ospf_len)
    } else {
        length as usize
    };

    let router = get_ipaddr_string(ndo, bp, Hdr::ROUTERID)?;
    nd_print!(ndo, "\n\tRouter-ID {router}")?;
    if get_be_u32(bp, Hdr::AREAID)? != 0 {
        let area = get_ipaddr_string(ndo, bp, Hdr::AREAID)?;
        nd_print!(ndo, ", Area {area}")?;
    } else {
        nd_print!(ndo, ", Backbone Area")?;
    }

    tcheck_len_longjmp(bp, Hdr::AUTHDATA, OSPF_AUTH_SIZE)?;
    let authtype = get_be_u16(bp, Hdr::AUTHTYPE)?;
    let auth_name = tok2str(OSPF_AUTHTYPE_VALUES, authtype).unwrap_or("unknown");
    nd_print!(ndo, ", Authentication Type: {auth_name} ({authtype})")?;
    match authtype {
        OSPF_AUTH_NONE => {}
        OSPF_AUTH_SIMPLE => {
            nd_print!(ndo, "\n\tSimple text password: ")?;
            nd_printjnp(ndo, bp, Hdr::AUTHDATA, OSPF_AUTH_SIMPLE_LEN)?;
        }
        OSPF_AUTH_MD5 => {
            let key_id = get_u8(bp, Hdr::AUTHDATA + 2)?;
            let auth_length = get_u8(bp, Hdr::AUTHDATA + 3)?;
            let seq = get_be_u32(bp, Hdr::AUTHDATA + 4)?;
            nd_print!(
                ndo,
                "\n\tKey-ID: {key_id}, Auth-Length: {auth_length}, Crypto Sequence Number: 0x{seq:08x}"
            )?;
        }
        _ => return Ok(()),
    }

    if version == 2 {
        ospf_decode_v2(ndo, bp, dataend)?;
        if length > u32::from(ospf_len) {
            ospf_decode_lls(ndo, bp, length)?;
        }
    } else {
        nd_print!(ndo, " ospf [version {version}]")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as an OSPF packet of `length` bytes at verbosity
    /// `vflag`, with the mark of a cut that the caller of the original adds.
    fn print(data: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = ospf_print(&mut ndo, data, length) {
                nd_print_trunc(&mut ndo).expect("output");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// The main header of an OSPFv2 packet of `len` bytes from router
    /// 1.1.1.1 in the backbone area with `authtype` and `authdata`.
    fn header(ospf_type: u8, len: u16, authtype: u16, authdata: [u8; 8]) -> Vec<u8> {
        let mut data = vec![2, ospf_type];
        data.extend_from_slice(&len.to_be_bytes());
        data.extend_from_slice(&[1, 1, 1, 1, 0, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&authtype.to_be_bytes());
        data.extend_from_slice(&authdata);
        data
    }

    /// An LSA header of type `ls_type` with `id` and `length`.
    fn lsa_header(ls_type: u8, id: [u8; 4], length: u16) -> Vec<u8> {
        let mut data = vec![0, 5, 0x02, ls_type];
        data.extend_from_slice(&id);
        data.extend_from_slice(&[2, 2, 2, 2, 0x80, 0, 0, 1, 0, 0]);
        data.extend_from_slice(&length.to_be_bytes());
        data
    }

    const ROUTER: &str = "\n\tRouter-ID 1.1.1.1, Backbone Area";

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-ospf.c");
        let header = read("ospf.h");
        let defines = c_constants(&[&header, &source]);
        let constants = module_constants(include_str!("print_ospf.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 77);
        assert_eq!(c_struct_size(&header, "tos_metric") as usize, Lsa::TOS);
        assert_eq!(c_struct_size(&header, "tos_link") as usize, Lsa::TOS);
        let tables = [
            (values(OSPF_OPTION_VALUES), "ospf_option_values"),
            (values(OSPF_AUTHTYPE_VALUES), "ospf_authtype_values"),
            (values(OSPF_RLA_FLAG_VALUES), "ospf_rla_flag_values"),
            (values(TYPE2STR), "type2str"),
            (values(LSA_VALUES), "lsa_values"),
            (values(OSPF_DD_FLAG_VALUES), "ospf_dd_flag_values"),
            (values(LSA_OPAQUE_VALUES), "lsa_opaque_values"),
            (values(LSA_OPAQUE_TE_TLV_VALUES), "lsa_opaque_te_tlv_values"),
            (
                values(LSA_OPAQUE_TE_LINK_TLV_SUBTLV_VALUES),
                "lsa_opaque_te_link_tlv_subtlv_values",
            ),
            (
                values(LSA_OPAQUE_GRACE_TLV_VALUES),
                "lsa_opaque_grace_tlv_values",
            ),
            (
                values(LSA_OPAQUE_GRACE_TLV_REASON_VALUES),
                "lsa_opaque_grace_tlv_reason_values",
            ),
            (
                values(LSA_OPAQUE_TE_TLV_LINK_TYPE_SUB_TLV_VALUES),
                "lsa_opaque_te_tlv_link_type_sub_tlv_values",
            ),
            (values(LSA_OPAQUE_RI_TLV_VALUES), "lsa_opaque_ri_tlv_values"),
            (
                values(LSA_OPAQUE_RI_TLV_CAP_VALUES),
                "lsa_opaque_ri_tlv_cap_values",
            ),
            (values(OSPF_LLS_TLV_VALUES), "ospf_lls_tlv_values"),
            (values(OSPF_LLS_EO_OPTIONS), "ospf_lls_eo_options"),
            (values(OSPF_TOPOLOGY_VALUES), "ospf_topology_values"),
        ];
        for (ours, name) in tables {
            assert_eq!(ours, c_table_values(&source, name, &defines), "{name}");
        }
    }

    #[test]
    fn a_hello_prints_the_timers_and_the_neighbors_from_v() {
        let mut data = header(1, 48, 0, [0; 8]);
        // Mask 255.255.255.0, hello 10s, the options E and O, priority 1,
        // dead 40s, a DR, no BDR and one neighbor.
        data.extend_from_slice(&[255, 255, 255, 0, 0, 10, 0x42, 1, 0, 0, 0, 40]);
        data.extend_from_slice(&[3, 3, 3, 3, 0, 0, 0, 0, 4, 4, 4, 4]);
        assert_eq!(print(&data, 48, 0), "OSPFv2, Hello, length 48");
        assert_eq!(
            print(&data, 48, 1),
            format!(
                "OSPFv2, Hello, length 48{ROUTER}, Authentication Type: none (0)\
                 \n\tOptions [External, Opaque]\
                 \n\t  Hello Timer 10s, Dead Timer 40s, Mask 255.255.255.0, Priority 1\
                 \n\t  Designated Router 3.3.3.3\
                 \n\t  Neighbor List:\
                 \n\t    4.4.4.4"
            )
        );
    }

    #[test]
    fn an_unknown_type_and_another_version_stop_early() {
        let data = header(9, 24, 0, [0; 8]);
        assert_eq!(print(&data, 24, 1), "OSPFv2, unknown LS-type 9, length 24");
        let mut data = header(5, 24, 0, [0; 8]);
        data.splice(0..1, [3]);
        assert_eq!(
            print(&data, 24, 1),
            format!(
                "OSPFv3, LS-Ack, length 24{ROUTER}, Authentication Type: none (0) ospf [version 3]"
            )
        );
    }

    #[test]
    fn md5_strips_the_trailer_and_lls_follows_the_hello() {
        // Key 1, 16 bytes of digest, sequence 7, and the LLS option.
        let mut data = header(1, 44, 2, [0, 0, 1, 16, 0, 0, 0, 7]);
        data.extend_from_slice(&[255, 255, 255, 0, 0, 10, 0x10, 0, 0, 0, 0, 40]);
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&[0xaa; 16]);
        // The LLS block with its checksum and length, then the extended
        // options with the resync bit and an MD5 TLV of a wrong length.
        data.extend_from_slice(&[0x12, 0x34, 0, 5, 0, 1, 0, 4, 0, 0, 0, 1]);
        data.extend_from_slice(&[0, 2, 0, 4, 0, 0, 0, 9]);
        data.extend_from_slice(&[0; 20]);
        data.extend_from_slice(&[0xbb; 16]);
        // The MD5 TLV runs 20 bytes on, and 4 zero bytes before the
        // stripped trailer make a TLV of type 0.
        assert_eq!(data.len(), 116);
        assert_eq!(
            print(&data, 116, 1),
            format!(
                "OSPFv2, Hello, length 100 [len 44]{ROUTER}, Authentication Type: MD5 (2)\
                 \n\tKey-ID: 1, Auth-Length: 16, Crypto Sequence Number: 0x00000007\
                 \n\tOptions [LLS]\
                 \n\t  Hello Timer 10s, Dead Timer 40s, Mask 255.255.255.0, Priority 0\
                 \n\t  LLS: checksum: 0x1234, length: 5\
                 \n\t    Extended Options (1), length: 4\
                 \n\t      Options: 0x00000001 [LSDB resync]\
                 \n\t    MD5 Authentication (2), length: 4 [should be 20]\
                 \n\t      Sequence number: 0x00000009\
                 \n\t    Unknown TLV (0), length: 0"
            )
        );
    }

    #[test]
    fn a_te_lsa_prints_bandwidths_in_single_precision() {
        // A link TLV with the maximum bandwidth of 1e9 bytes per second,
        // a link type of a wrong length, and a router TLV after it.
        let mut te = vec![0, 2, 0, 16, 0, 6, 0, 4];
        te.extend_from_slice(&1.0e9_f32.to_bits().to_be_bytes());
        te.extend_from_slice(&[0, 1, 0, 4, 0, 0, 0, 0]);
        let mut lsa = lsa_header(10, [1, 0, 0, 5], 20 + 20);
        lsa.extend_from_slice(&te);
        let mut data = header(4, 0, 0, [0; 8]);
        data.extend_from_slice(&[0, 0, 0, 1]);
        data.extend_from_slice(&lsa);
        let len = u16::try_from(data.len()).expect("length");
        data.splice(2..4, len.to_be_bytes());
        let out = print(&data, u32::from(len), 1);
        let lsa_text = "\n\t  LSA #1\
             \n\t  Advertising Router 2.2.2.2, seq 0x80000001, age 5s, length 20\
             \n\t    Area Local Opaque LSA (10), Opaque-Type Traffic Engineering LSA (1), Opaque-ID 5\
             \n\t    Options: [External]\
             \n\t    Link TLV (2), length: 16\
             \n\t      Maximum Bandwidth subTLV (6), length: 4, 8000.000 Mbps\
             \n\t      Link Type subTLV (1), length: 4 != 1 (invalid)";
        assert_eq!(
            out,
            format!(
                "OSPFv2, LS-Update, length {len}{ROUTER}, Authentication Type: none (0), 1 LSA{lsa_text}"
            )
        );
    }

    #[test]
    fn grace_tlvs_print_and_a_bad_length_ends_the_lsa() {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = 1;
            // A period of 120 s, the reason of a software restart padded
            // to 4 bytes, and an interface address of a wrong length.
            let data = [
                0, 1, 0, 4, 0, 0, 0, 120, 0, 2, 0, 1, 1, 0, 0, 0, 0, 3, 0, 2, 10, 0,
            ];
            let printed = ospf_grace_lsa_print(&mut ndo, &data, 0, 24).expect("printed");
            assert!(!printed);
        }
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "\n\t    Grace Period TLV (1), length 4, value: 120s\
             \n\t    Graceful restart Reason TLV (2), length 1, value: Software Restart (1)\
             \n\t    IPv4 interface address TLV (3), length 2, value: \
             \n\t    Bogus length 2 != 4"
        );
    }

    #[test]
    fn a_router_lsa_prints_its_links_and_topologies() {
        // The ABR flag, one stub link with two metrics.
        let mut body = vec![0x01, 0, 0, 1];
        body.extend_from_slice(&[10, 0, 0, 0, 255, 255, 255, 0, 3, 1, 0, 10, 1, 0, 0, 20]);
        let mut lsa = lsa_header(1, [2, 2, 2, 2], 20 + 20);
        lsa.extend_from_slice(&body);
        let mut data = header(4, 0, 0, [0; 8]);
        data.extend_from_slice(&[0, 0, 0, 1]);
        data.extend_from_slice(&lsa);
        let len = u16::try_from(data.len()).expect("length");
        data.splice(2..4, len.to_be_bytes());
        assert_eq!(
            print(&data, u32::from(len), 1),
            format!(
                "OSPFv2, LS-Update, length {len}{ROUTER}, Authentication Type: none (0), 1 LSA\
                 \n\t  LSA #1\
                 \n\t  Advertising Router 2.2.2.2, seq 0x80000001, age 5s, length 20\
                 \n\t    Router LSA (1), LSA-ID: 2.2.2.2\
                 \n\t    Options: [External]\
                 \n\t    Router LSA Options: [ABR]\
                 \n\t      Stub Network: 10.0.0.0, Mask: 255.255.255.0\
                 \n\t\ttopology default (0), metric 10\
                 \n\t\ttopology multicast (1), metric 20"
            )
        );
        // A second LSA that the data does not have ends in a cut.
        let mut more = data.clone();
        more.splice(24..28, [0, 0, 0, 2]);
        assert!(print(&more, u32::from(len), 1).ends_with("metric 20\n\t  LSA #2 [|ospf2]"));
    }
}
