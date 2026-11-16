// Copyright (c) 1992, 1993, 1994, 1995, 1996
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
// Original code by Matt Thomas, Digital Equipment Corporation
//
// Extensively modified by Hannes Gredler (hannes@gredler.at) for more
// complete IS-IS & CLNP support.
//
// specification:
//
// CLNP: ISO 8473 (respective ITU version is at https://www.itu.int/rec/T-REC-X.233/en/)
// ES-IS: ISO 9542
// IS-IS: ISO 10589

//! OSI network layer protocols, CLNP, ES-IS and IS-IS, after
//! print-isoclns.c.

#![deny(clippy::indexing_slicing)]

mod isis;

use crate::addrtoname::{LinkAddr, get_etheraddr_string, get_isonsap_string, get_linkaddr_string};
use crate::checksum::create_osi_cksum;
use crate::extract::{after, get_be_u16, get_bytes, get_u8};
use crate::netdissect::{
    Goto, MAC_ADDR_LEN, Netdissect, PrintResult, Stop, nd_print, tcheck, trunc_here,
};
use crate::nlpid::{
    NLPID_CLNP, NLPID_ESIS, NLPID_IP, NLPID_IP6, NLPID_ISIS, NLPID_NULLNS, NLPID_PPP, NLPID_Q933,
    NLPID_VALUES,
};
use crate::print_fr::q933_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ppp::ppp_print;
use crate::util_print::{
    bittok2str, nd_print_protocol_caps, nd_print_trunc, print_unknown_data, tok2str,
};

pub const ESIS_VERSION: u8 = 1;
pub const CLNP_VERSION: u8 = 1;

pub const ESIS_PDU_TYPE_MASK: u8 = 0x1F;
pub const CLNP_PDU_TYPE_MASK: u8 = 0x1F;
pub const CLNP_FLAG_MASK: u8 = 0xE0;

pub const ESIS_OPTION_PROTOCOLS: u8 = 129;
pub const ESIS_OPTION_QOS_MAINTENANCE: u8 = 195;
pub const ESIS_OPTION_SECURITY: u8 = 197;
pub const ESIS_OPTION_ES_CONF_TIME: u8 = 198;
pub const ESIS_OPTION_PRIORITY: u8 = 205;
pub const ESIS_OPTION_ADDRESS_MASK: u8 = 225;
pub const ESIS_OPTION_SNPA_MASK: u8 = 226;

/// print-isoclns.c, esis_option_values.
pub const ESIS_OPTION_VALUES: &[(u8, &str)] = &[
    (ESIS_OPTION_PROTOCOLS, "Protocols supported"),
    (ESIS_OPTION_QOS_MAINTENANCE, "QoS Maintenance"),
    (ESIS_OPTION_SECURITY, "Security"),
    (ESIS_OPTION_ES_CONF_TIME, "ES Configuration Time"),
    (ESIS_OPTION_PRIORITY, "Priority"),
    (ESIS_OPTION_ADDRESS_MASK, "Address Mask"),
    (ESIS_OPTION_SNPA_MASK, "SNPA Mask"),
];

pub const CLNP_OPTION_DISCARD_REASON: u8 = 193;
pub const CLNP_OPTION_QOS_MAINTENANCE: u8 = 195;
pub const CLNP_OPTION_SECURITY: u8 = 197;
pub const CLNP_OPTION_SOURCE_ROUTING: u8 = 200;
pub const CLNP_OPTION_ROUTE_RECORDING: u8 = 203;
pub const CLNP_OPTION_PADDING: u8 = 204;
pub const CLNP_OPTION_PRIORITY: u8 = 205;

/// print-isoclns.c, clnp_option_values.
pub const CLNP_OPTION_VALUES: &[(u8, &str)] = &[
    (CLNP_OPTION_DISCARD_REASON, "Discard Reason"),
    (CLNP_OPTION_PRIORITY, "Priority"),
    (CLNP_OPTION_QOS_MAINTENANCE, "QoS Maintenance"),
    (CLNP_OPTION_SECURITY, "Security"),
    (CLNP_OPTION_SOURCE_ROUTING, "Source Routing"),
    (CLNP_OPTION_ROUTE_RECORDING, "Route Recording"),
    (CLNP_OPTION_PADDING, "Padding"),
];

/// print-isoclns.c, clnp_option_rfd_class_values.
pub const CLNP_OPTION_RFD_CLASS_VALUES: &[(u8, &str)] = &[
    (0x0, "General"),
    (0x8, "Address"),
    (0x9, "Source Routeing"),
    (0xa, "Lifetime"),
    (0xb, "PDU Discarded"),
    (0xc, "Reassembly"),
];

/// print-isoclns.c, clnp_option_rfd_general_values.
pub const CLNP_OPTION_RFD_GENERAL_VALUES: &[(u8, &str)] = &[
    (0x0, "Reason not specified"),
    (0x1, "Protocol procedure error"),
    (0x2, "Incorrect checksum"),
    (0x3, "PDU discarded due to congestion"),
    (0x4, "Header syntax error (cannot be parsed)"),
    (0x5, "Segmentation needed but not permitted"),
    (0x6, "Incomplete PDU received"),
    (0x7, "Duplicate option"),
];

/// print-isoclns.c, clnp_option_rfd_address_values.
pub const CLNP_OPTION_RFD_ADDRESS_VALUES: &[(u8, &str)] = &[
    (0x0, "Destination address unreachable"),
    (0x1, "Destination address unknown"),
];

/// print-isoclns.c, clnp_option_rfd_source_routeing_values.
pub const CLNP_OPTION_RFD_SOURCE_ROUTEING_VALUES: &[(u8, &str)] = &[
    (0x0, "Unspecified source routeing error"),
    (0x1, "Syntax error in source routeing field"),
    (0x2, "Unknown address in source routeing field"),
    (0x3, "Path not acceptable"),
];

/// print-isoclns.c, clnp_option_rfd_lifetime_values.
pub const CLNP_OPTION_RFD_LIFETIME_VALUES: &[(u8, &str)] = &[
    (0x0, "Lifetime expired while data unit in transit"),
    (0x1, "Lifetime expired during reassembly"),
];

/// print-isoclns.c, clnp_option_rfd_pdu_discard_values.
pub const CLNP_OPTION_RFD_PDU_DISCARD_VALUES: &[(u8, &str)] = &[
    (0x0, "Unsupported option not specified"),
    (0x1, "Unsupported protocol version"),
    (0x2, "Unsupported security option"),
    (0x3, "Unsupported source routeing option"),
    (0x4, "Unsupported recording of route option"),
];

/// print-isoclns.c, clnp_option_rfd_reassembly_values.
pub const CLNP_OPTION_RFD_REASSEMBLY_VALUES: &[(u8, &str)] = &[(0x0, "Reassembly interference")];

/// The tables of the reasons in each of the 16 error classes.
/// print-isoclns.c, clnp_option_rfd_error_class.
const CLNP_OPTION_RFD_ERROR_CLASS: [Option<&[(u8, &str)]>; 16] = [
    Some(CLNP_OPTION_RFD_GENERAL_VALUES),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(CLNP_OPTION_RFD_ADDRESS_VALUES),
    Some(CLNP_OPTION_RFD_SOURCE_ROUTEING_VALUES),
    Some(CLNP_OPTION_RFD_LIFETIME_VALUES),
    Some(CLNP_OPTION_RFD_PDU_DISCARD_VALUES),
    Some(CLNP_OPTION_RFD_REASSEMBLY_VALUES),
    None,
    None,
    None,
];

pub const CLNP_OPTION_OPTION_QOS_MASK: u8 = 0x3f;
pub const CLNP_OPTION_SCOPE_MASK: u8 = 0xc0;
pub const CLNP_OPTION_SCOPE_SA_SPEC: u8 = 0x40;
pub const CLNP_OPTION_SCOPE_DA_SPEC: u8 = 0x80;
pub const CLNP_OPTION_SCOPE_GLOBAL: u8 = 0xc0;

/// print-isoclns.c, clnp_option_scope_values.
pub const CLNP_OPTION_SCOPE_VALUES: &[(u8, &str)] = &[
    (CLNP_OPTION_SCOPE_SA_SPEC, "Source Address Specific"),
    (CLNP_OPTION_SCOPE_DA_SPEC, "Destination Address Specific"),
    (CLNP_OPTION_SCOPE_GLOBAL, "Globally unique"),
];

/// print-isoclns.c, clnp_option_sr_rr_values.
pub const CLNP_OPTION_SR_RR_VALUES: &[(u8, &str)] = &[(0x0, "partial"), (0x1, "complete")];

/// print-isoclns.c, clnp_option_sr_rr_string_values.
pub const CLNP_OPTION_SR_RR_STRING_VALUES: &[(u8, &str)] = &[
    (CLNP_OPTION_SOURCE_ROUTING, "source routing"),
    (
        CLNP_OPTION_ROUTE_RECORDING,
        "recording of route in progress",
    ),
];

/// print-isoclns.c, clnp_option_qos_global_values.
pub const CLNP_OPTION_QOS_GLOBAL_VALUES: &[(u8, &str)] = &[
    (0x20, "reserved"),
    (0x10, "sequencing vs. delay"),
    (0x08, "congested"),
    (0x04, "delay vs. cost"),
    (0x02, "error vs. delay"),
    (0x01, "error vs. cost"),
];

pub const CLNP_SEGMENT_PART: u8 = 0x80;
pub const CLNP_MORE_SEGMENTS: u8 = 0x40;
pub const CLNP_REQUEST_ER: u8 = 0x20;

/// print-isoclns.c, clnp_flag_values.
pub const CLNP_FLAG_VALUES: &[(u8, &str)] = &[
    (CLNP_SEGMENT_PART, "Segmentation permitted"),
    (CLNP_MORE_SEGMENTS, "more Segments"),
    (CLNP_REQUEST_ER, "request Error Report"),
];

pub const CLNP_PDU_ER: u8 = 1;
pub const CLNP_PDU_DT: u8 = 28;
pub const CLNP_PDU_MD: u8 = 29;
pub const CLNP_PDU_ERQ: u8 = 30;
pub const CLNP_PDU_ERP: u8 = 31;

/// print-isoclns.c, clnp_pdu_values.
pub const CLNP_PDU_VALUES: &[(u8, &str)] = &[
    (CLNP_PDU_ER, "Error Report"),
    (CLNP_PDU_MD, "MD"),
    (CLNP_PDU_DT, "Data"),
    (CLNP_PDU_ERQ, "Echo Request"),
    (CLNP_PDU_ERP, "Echo Response"),
];

/// The size of `struct clnp_header_t`, the fixed part of a CLNP header.
const CLNP_HEADER_SIZE: usize = 9;
/// The size of `struct clnp_segment_header_t`.
const CLNP_SEGMENT_HEADER_SIZE: usize = 6;

pub const ESIS_PDU_REDIRECT: u8 = 6;
pub const ESIS_PDU_ESH: u8 = 2;
pub const ESIS_PDU_ISH: u8 = 4;

/// print-isoclns.c, esis_pdu_values.
pub const ESIS_PDU_VALUES: &[(u8, &str)] = &[
    (ESIS_PDU_REDIRECT, "redirect"),
    (ESIS_PDU_ESH, "ESH"),
    (ESIS_PDU_ISH, "ISH"),
];

/// The size of `struct esis_header_t`.
const ESIS_HEADER_SIZE: usize = 9;

/// Prints an OSI packet, which starts with its NLPID.
/// print-isoclns.c, isoclns_print.
pub fn isoclns_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "isoclns";
    let nlpid = get_u8(p, 0)?;
    if ndo.eflag != 0 {
        let name = tok2str(NLPID_VALUES, nlpid).unwrap_or("Unknown");
        nd_print!(ndo, "OSI NLPID {name} (0x{nlpid:02x}): ")?;
    }
    let sep = if ndo.eflag != 0 { "" } else { ", " };
    match nlpid {
        NLPID_CLNP => {
            if !clnp_print(ndo, p, length)? {
                print_unknown_data(ndo, p, 0, "\n\t", length)?;
            }
            Ok(())
        }
        NLPID_ESIS => esis_print(ndo, p, length),
        NLPID_ISIS => {
            if !isis::isis_print(ndo, p, length)? {
                print_unknown_data(ndo, p, 0, "\n\t", length)?;
            }
            Ok(())
        }
        NLPID_NULLNS => nd_print!(ndo, "{sep}length: {length}"),
        NLPID_Q933 => q933_print(ndo, after(p, 1), length.wrapping_sub(1)),
        NLPID_IP => ip_print(ndo, after(p, 1), length.wrapping_sub(1)),
        NLPID_IP6 => ip6_print(ndo, after(p, 1), length.wrapping_sub(1)),
        NLPID_PPP => {
            ppp_print(ndo, after(p, 1), length.wrapping_sub(1))?;
            Ok(())
        }
        _ => {
            if ndo.eflag == 0 {
                nd_print!(ndo, "OSI NLPID 0x{nlpid:02x} unknown")?;
            }
            nd_print!(ndo, "{sep}length: {length}")?;
            if length > 1 {
                print_unknown_data(ndo, p, 0, "\n\t", length)?;
            }
            Ok(())
        }
    }
}

/// Prints `data` from `offset` to the end of the capture as hexadecimal
/// pairs in capitals, after a length indicator that is too small.
fn print_rest_caps(ndo: &mut Netdissect, data: &[u8], offset: usize) -> PrintResult {
    let rest: String = after(data, offset)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    nd_print!(ndo, "{rest}")
}

/// The name of a PDU type, or `unknown (<type>)`.
fn clnp_pdu_name(pdu_type: u8) -> String {
    tok2str(CLNP_PDU_VALUES, pdu_type)
        .map_or_else(|| format!("unknown ({pdu_type})"), str::to_owned)
}

/// Prints a CLNP packet and returns false where the original returns 0,
/// for a header that it cannot decode. print-isoclns.c, clnp_print.
fn clnp_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> Result<bool, Stop> {
    match clnp_body(ndo, pptr, length) {
        Ok(decoded) => Ok(decoded),
        Err(Goto::Trunc) => {
            nd_print_trunc(ndo)?;
            Ok(true)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The body of `clnp_print`.
fn clnp_body(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> Result<bool, Goto> {
    ndo.protocol = "clnp";
    tcheck(pptr, 0, CLNP_HEADER_SIZE)?;
    let li = u32::from(get_u8(pptr, 1)?);
    let mut li_remaining = li;
    if ndo.eflag == 0 {
        nd_print_protocol_caps(ndo)?;
    }

    let version = get_u8(pptr, 2)?;
    if version != CLNP_VERSION {
        nd_print!(ndo, "version {version} packet not supported")?;
        return Ok(false);
    }
    if li > length {
        nd_print!(ndo, " length indicator({li}) > PDU size ({length})!")?;
        return Ok(false);
    }
    if li < CLNP_HEADER_SIZE as u32 {
        nd_print!(ndo, " length indicator {li} < min PDU size:")?;
        print_rest_caps(ndo, pptr, 0)?;
        return Ok(false);
    }

    let type_byte = get_u8(pptr, 4)?;
    let clnp_pdu_type = type_byte & CLNP_PDU_TYPE_MASK;
    let clnp_flags = type_byte & CLNP_FLAG_MASK;
    let mut off = CLNP_HEADER_SIZE;
    li_remaining -= CLNP_HEADER_SIZE as u32;

    // The destination address and then the source address, each after
    // its length.
    let mut addresses = [(0, 0); 2];
    for address in &mut addresses {
        if li_remaining < 1 {
            nd_print!(ndo, "li < size of fixed part of CLNP header and addresses")?;
            return Ok(false);
        }
        let address_length = get_u8(pptr, off)?;
        off += 1;
        li_remaining -= 1;
        if li_remaining < u32::from(address_length) {
            nd_print!(ndo, "li < size of fixed part of CLNP header and addresses")?;
            return Ok(false);
        }
        tcheck(pptr, off, address_length.into())?;
        *address = (off, usize::from(address_length));
        off += usize::from(address_length);
        li_remaining -= u32::from(address_length);
    }
    let [
        (dest_address, dest_address_length),
        (source_address, source_address_length),
    ] = addresses;
    let source = get_isonsap_string(pptr, source_address, source_address_length)?;
    let dest = get_isonsap_string(pptr, dest_address, dest_address_length)?;

    let sep = if ndo.eflag != 0 { "" } else { ", " };
    if ndo.vflag < 1 {
        let name = clnp_pdu_name(clnp_pdu_type);
        nd_print!(ndo, "{sep}{source} > {dest}, {name}, length {length}")?;
        return Ok(true);
    }
    nd_print!(ndo, "{sep}length {length}")?;

    let lifetime = get_u8(pptr, 3)?;
    let cksum = get_be_u16(pptr, 7)?;
    nd_print!(
        ndo,
        "\n\t{} PDU, hlen: {li}, v: {version}, lifetime: {}.{}s, Segment PDU length: {}, checksum: 0x{cksum:04x}",
        clnp_pdu_name(clnp_pdu_type),
        lifetime / 2,
        (lifetime % 2) * 5,
        get_be_u16(pptr, 5)?
    )?;
    osi_print_cksum(ndo, pptr, cksum, 7, li)?;

    let flags = bittok2str(CLNP_FLAG_VALUES, clnp_flags.into());
    nd_print!(ndo, "\n\tFlags [{}]", flags.as_deref().unwrap_or("none"))?;
    nd_print!(
        ndo,
        "\n\tsource address (length {source_address_length}): {source}\
         \n\tdest   address (length {dest_address_length}): {dest}"
    )?;

    if clnp_flags & CLNP_SEGMENT_PART != 0 {
        if li_remaining < CLNP_SEGMENT_HEADER_SIZE as u32 {
            nd_print!(
                ndo,
                "li < size of fixed part of CLNP header, addresses, and segment part"
            )?;
            return Ok(false);
        }
        tcheck(pptr, off, CLNP_SEGMENT_HEADER_SIZE)?;
        nd_print!(
            ndo,
            "\n\tData Unit ID: 0x{:04x}, Segment Offset: {}, Total PDU Length: {}",
            get_be_u16(pptr, off)?,
            get_be_u16(pptr, off + 2)?,
            get_be_u16(pptr, off + 4)?
        )?;
        off += CLNP_SEGMENT_HEADER_SIZE;
        li_remaining -= CLNP_SEGMENT_HEADER_SIZE as u32;
    }

    while li_remaining != 0 {
        if li_remaining < 2 {
            nd_print!(ndo, ", bad opts/li")?;
            return Ok(false);
        }
        let op = get_u8(pptr, off)?;
        let opli = get_u8(pptr, off + 1)?;
        off += 2;
        li_remaining -= 2;
        if u32::from(opli) > li_remaining {
            nd_print!(ndo, ", opt ({op}) too long")?;
            return Ok(false);
        }
        tcheck(pptr, off, opli.into())?;
        li_remaining -= u32::from(opli);
        let name = tok2str(CLNP_OPTION_VALUES, op).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t  {name} Option #{op}, length {opli}, value: ")?;
        if !clnp_option_print(ndo, pptr, off, op, opli)? {
            return Ok(false);
        }
        if ndo.vflag > 1 {
            print_unknown_data(ndo, pptr, off, "\n\t  ", opli.into())?;
        }
        off += usize::from(opli);
    }

    // An Error Report and, for no reason the original gives, an Echo
    // Response print a CLNP header in their data as the original packet.
    if (clnp_pdu_type == CLNP_PDU_ER || clnp_pdu_type == CLNP_PDU_ERP)
        && get_u8(pptr, off)? == NLPID_CLNP
    {
        nd_print!(ndo, "\n\t-----original packet-----\n\t")?;
        clnp_print(ndo, after(pptr, off), length - li)?;
        return Ok(true);
    }
    // The dump of the data of any other PDU.
    let header_bytes = off as u32;
    if length > header_bytes {
        nd_print!(
            ndo,
            "\n\t  undecoded non-header data, length {}",
            length - li
        )?;
        print_unknown_data(ndo, pptr, off, "\n\t  ", length - header_bytes)?;
    }
    Ok(true)
}

/// Prints the value of the CLNP option `op` of `opli` bytes at `tptr`,
/// which the caller checked to be in the capture. Returns false where the
/// option is too short to decode. print-isoclns.c, clnp_print.
fn clnp_option_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    tptr: usize,
    op: u8,
    opli: u8,
) -> Result<bool, Goto> {
    let tlen = usize::from(opli);
    let bad_len = |ndo: &mut Netdissect| -> Result<bool, Goto> {
        nd_print!(ndo, ", bad opt len")?;
        Ok(false)
    };
    match op {
        // The two options share the format.
        CLNP_OPTION_ROUTE_RECORDING | CLNP_OPTION_SOURCE_ROUTING => {
            if tlen < 2 {
                return bad_len(ndo);
            }
            let kind = tok2str(CLNP_OPTION_SR_RR_VALUES, get_u8(pptr, tptr)?).unwrap_or("Unknown");
            let option = tok2str(CLNP_OPTION_SR_RR_STRING_VALUES, op)
                .map_or_else(|| format!("Unknown Option {op}"), str::to_owned);
            nd_print!(ndo, "{kind} {option}")?;
            let nsap_offset = usize::from(get_u8(pptr, tptr + 1)?);
            if nsap_offset == 0 {
                nd_print!(ndo, " Bad NSAP offset (0)")?;
                return Ok(true);
            }
            // The offset counts from 1.
            let nsap_offset = nsap_offset - 1;
            if nsap_offset > tlen {
                nd_print!(ndo, " Bad NSAP offset (past end of option)")?;
                return Ok(true);
            }
            let tptr = tptr + nsap_offset;
            let mut tlen = tlen - nsap_offset;
            // The original never moves to the next address, so it prints
            // the first one for every address in the list.
            while tlen > 0 {
                let address_length = usize::from(get_u8(pptr, tptr)?);
                if tlen < address_length + 1 {
                    nd_print!(ndo, "\n\t    NSAP address goes past end of option")?;
                    break;
                }
                if address_length > 0 {
                    let address = get_isonsap_string(pptr, tptr + 1, address_length)?;
                    nd_print!(
                        ndo,
                        "\n\t    NSAP address (length {address_length}): {address}"
                    )?;
                }
                tlen -= address_length + 1;
            }
        }
        CLNP_OPTION_PRIORITY => {
            if tlen < 1 {
                return bad_len(ndo);
            }
            nd_print!(ndo, "0x{:x}", get_u8(pptr, tptr)? & 0x0f)?;
        }
        CLNP_OPTION_QOS_MAINTENANCE => {
            if tlen < 1 {
                return bad_len(ndo);
            }
            let qos = get_u8(pptr, tptr)?;
            let scope = qos & CLNP_OPTION_SCOPE_MASK;
            let format = tok2str(CLNP_OPTION_SCOPE_VALUES, scope).unwrap_or("Reserved");
            nd_print!(ndo, "\n\t    Format Code: {format}")?;
            if scope == CLNP_OPTION_SCOPE_GLOBAL {
                let flags = bittok2str(
                    CLNP_OPTION_QOS_GLOBAL_VALUES,
                    (qos & CLNP_OPTION_OPTION_QOS_MASK).into(),
                );
                nd_print!(
                    ndo,
                    "\n\t    QoS Flags [{}]",
                    flags.as_deref().unwrap_or("none")
                )?;
            }
        }
        CLNP_OPTION_SECURITY => {
            if tlen < 2 {
                return bad_len(ndo);
            }
            let scope = get_u8(pptr, tptr)? & CLNP_OPTION_SCOPE_MASK;
            let format = tok2str(CLNP_OPTION_SCOPE_VALUES, scope).unwrap_or("Reserved");
            let level = get_u8(pptr, tptr + 1)?;
            nd_print!(ndo, "\n\t    Format Code: {format}, Security-Level {level}")?;
        }
        CLNP_OPTION_DISCARD_REASON => {
            if tlen < 1 {
                return bad_len(ndo);
            }
            let rfd_error = get_u8(pptr, tptr)?;
            let major = rfd_error >> 4;
            let minor = rfd_error & 0x0f;
            let class = tok2str(CLNP_OPTION_RFD_CLASS_VALUES, major).unwrap_or("Unknown");
            let reason = CLNP_OPTION_RFD_ERROR_CLASS
                .get(usize::from(major))
                .copied()
                .flatten()
                .and_then(|table| tok2str(table, minor))
                .unwrap_or("Unknown");
            nd_print!(
                ndo,
                "\n\t    Class: {class} Error (0x{major:x}), {reason} (0x{minor:x})"
            )?;
        }
        CLNP_OPTION_PADDING => nd_print!(ndo, "padding data")?,
        _ => {
            print_unknown_data(ndo, pptr, tptr, "\n\t  ", opli.into())?;
        }
    }
    Ok(true)
}

/// Prints an ES-IS packet. print-isoclns.c, esis_print.
fn esis_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> PrintResult {
    trunc_here(ndo, |ndo| esis_body(ndo, pptr, length))
}

/// The body of `esis_print`.
fn esis_body(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> Result<(), Goto> {
    ndo.protocol = "esis";
    if ndo.eflag == 0 {
        nd_print!(ndo, "ES-IS")?;
    }
    if length <= 2 {
        let text = if ndo.qflag != 0 {
            "bad pkt!"
        } else {
            "no header at all!"
        };
        nd_print!(ndo, "{text}")?;
        return Ok(());
    }

    tcheck(pptr, 0, ESIS_HEADER_SIZE)?;
    let mut li = u32::from(get_u8(pptr, 1)?);
    let nlpid = get_u8(pptr, 0)?;
    if nlpid != NLPID_ESIS {
        nd_print!(ndo, " nlpid 0x{nlpid:02x} packet not supported")?;
        return Ok(());
    }
    let version = get_u8(pptr, 2)?;
    if version != ESIS_VERSION {
        nd_print!(ndo, " version {version} packet not supported")?;
        return Ok(());
    }
    if li > length {
        nd_print!(ndo, " length indicator({li}) > PDU size ({length})!")?;
        return Ok(());
    }
    if li < ESIS_HEADER_SIZE as u32 + 2 {
        nd_print!(ndo, " length indicator {li} < min PDU size:")?;
        print_rest_caps(ndo, pptr, 0)?;
        return Ok(());
    }

    let esis_pdu_type = get_u8(pptr, 4)? & ESIS_PDU_TYPE_MASK;
    let sep = if ndo.eflag != 0 { "" } else { ", " };
    let name = tok2str(ESIS_PDU_VALUES, esis_pdu_type);
    if ndo.vflag < 1 {
        let name = name.map_or_else(|| format!("unknown type ({esis_pdu_type})"), str::to_owned);
        nd_print!(ndo, "{sep}{name}, length {length}")?;
        return Ok(());
    }
    let name = name.map_or_else(|| format!("unknown type: {esis_pdu_type}"), str::to_owned);
    nd_print!(ndo, "{sep}length {length}\n\t{name} ({esis_pdu_type})")?;

    // The original also prints "unsupported" after a version other than
    // 1, which the check above has already turned away.
    let cksum = get_be_u16(pptr, 7)?;
    nd_print!(ndo, ", v: {version}, checksum: 0x{cksum:04x}")?;
    osi_print_cksum(ndo, pptr, cksum, 7, li)?;
    nd_print!(
        ndo,
        ", holding time: {}s, length indicator: {li}",
        get_be_u16(pptr, 5)?
    )?;
    if ndo.vflag > 1 {
        print_unknown_data(ndo, pptr, 0, "\n\t", ESIS_HEADER_SIZE as u32)?;
    }

    let mut off = ESIS_HEADER_SIZE;
    li -= ESIS_HEADER_SIZE as u32;

    match esis_pdu_type {
        ESIS_PDU_REDIRECT => {
            // The destination, the SNPA and the network entity title,
            // each after its length.
            let mut fields = [(0, 0); 3];
            for (i, field) in fields.iter_mut().enumerate() {
                tcheck(pptr, off, 1)?;
                if li < 1 {
                    nd_print!(ndo, ", bad redirect/li")?;
                    return Ok(());
                }
                let field_length = get_u8(pptr, off)?;
                off += 1;
                // The original leaves the length byte of the title out of
                // the count.
                if i < 2 {
                    li -= 1;
                }
                tcheck(pptr, off, field_length.into())?;
                if li < u32::from(field_length) {
                    nd_print!(ndo, ", bad redirect/li")?;
                    return Ok(());
                }
                *field = (off, usize::from(field_length));
                off += usize::from(field_length);
                li -= u32::from(field_length);
                if i == 0 {
                    let dst = get_isonsap_string(
                        pptr,
                        off - usize::from(field_length),
                        field_length.into(),
                    )?;
                    nd_print!(ndo, "\n\t  {dst}")?;
                }
            }
            let [_, (snpa, snpal), (neta, netal)] = fields;
            let snpa_text = if snpal == MAC_ADDR_LEN {
                get_etheraddr_string(ndo, pptr, snpa)?
            } else {
                get_linkaddr_string(ndo, pptr, snpa, LinkAddr::Other, snpal)?
            };
            nd_print!(ndo, "\n\t  SNPA (length: {snpal}): {snpa_text}")?;
            if netal != 0 {
                let net = get_isonsap_string(pptr, neta, netal)?;
                nd_print!(ndo, "\n\t  NET (length: {netal}) {net}")?;
            }
        }
        ESIS_PDU_ESH => {
            tcheck(pptr, off, 1)?;
            if li < 1 {
                nd_print!(ndo, ", bad esh/li")?;
                return Ok(());
            }
            let mut source_address_number = get_u8(pptr, off)?;
            off += 1;
            li -= 1;
            nd_print!(
                ndo,
                "\n\t  Number of Source Addresses: {source_address_number}"
            )?;
            while source_address_number > 0 {
                tcheck(pptr, off, 1)?;
                if li < 1 {
                    nd_print!(ndo, ", bad esh/li")?;
                    return Ok(());
                }
                let source_address_length = get_u8(pptr, off)?;
                off += 1;
                li -= 1;
                tcheck(pptr, off, source_address_length.into())?;
                if li < u32::from(source_address_length) {
                    nd_print!(ndo, ", bad esh/li")?;
                    return Ok(());
                }
                let net = get_isonsap_string(pptr, off, source_address_length.into())?;
                nd_print!(ndo, "\n\t  NET (length: {source_address_length}): {net}")?;
                off += usize::from(source_address_length);
                li -= u32::from(source_address_length);
                source_address_number -= 1;
            }
        }
        ESIS_PDU_ISH => {
            tcheck(pptr, off, 1)?;
            if li < 1 {
                nd_print!(ndo, ", bad ish/li")?;
                return Ok(());
            }
            let source_address_length = get_u8(pptr, off)?;
            off += 1;
            li -= 1;
            tcheck(pptr, off, source_address_length.into())?;
            if li < u32::from(source_address_length) {
                nd_print!(ndo, ", bad ish/li")?;
                return Ok(());
            }
            let net = get_isonsap_string(pptr, off, source_address_length.into())?;
            nd_print!(ndo, "\n\t  NET (length: {source_address_length}): {net}")?;
            off += usize::from(source_address_length);
            li -= u32::from(source_address_length);
        }
        _ => {
            let available = pptr.len().saturating_sub(off);
            if ndo.vflag <= 1 && available > 0 {
                let available = u32::try_from(available).unwrap_or(u32::MAX);
                print_unknown_data(ndo, pptr, off, "\n\t  ", available)?;
            }
            return Ok(());
        }
    }

    while li != 0 {
        if li < 2 {
            nd_print!(ndo, ", bad opts/li")?;
            return Ok(());
        }
        let op = get_u8(pptr, off)?;
        let mut opli = get_u8(pptr, off + 1)?;
        off += 2;
        li -= 2;
        if u32::from(opli) > li {
            nd_print!(ndo, ", opt ({op}) too long")?;
            return Ok(());
        }
        li -= u32::from(opli);
        let name = tok2str(ESIS_OPTION_VALUES, op).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t  {name} Option #{op}, length {opli}, value: ")?;
        match op {
            ESIS_OPTION_ES_CONF_TIME => {
                if opli == 2 {
                    tcheck(pptr, off, 2)?;
                    nd_print!(ndo, "{}s", get_be_u16(pptr, off)?)?;
                } else {
                    nd_print!(ndo, "(bad length)")?;
                }
            }
            ESIS_OPTION_PROTOCOLS => {
                // The original counts the length down to zero here, so the
                // dump below prints nothing and the next option starts
                // at the list of identifiers again.
                for i in 0..usize::from(opli) {
                    let nlpid = get_u8(pptr, off + i)?;
                    let name = tok2str(NLPID_VALUES, nlpid).unwrap_or("unknown");
                    nd_print!(ndo, "{name} (0x{nlpid:02x})")?;
                    if i + 1 < usize::from(opli) {
                        nd_print!(ndo, ", ")?;
                    }
                }
                opli = 0;
            }
            // QoS maintenance, security, priority and the masks have no
            // decoder in the original either.
            _ => {
                print_unknown_data(ndo, pptr, off, "\n\t  ", opli.into())?;
            }
        }
        if ndo.vflag > 1 {
            print_unknown_data(ndo, pptr, off, "\n\t  ", opli.into())?;
        }
        off += usize::from(opli);
    }
    Ok(())
}

/// Prints whether the checksum at `checksum_offset` of the `length`
/// bytes from the start of `pptr` is right, or that it cannot be checked.
/// print-isoclns.c, osi_print_cksum.
fn osi_print_cksum(
    ndo: &mut Netdissect,
    pptr: &[u8],
    checksum: u16,
    checksum_offset: usize,
    length: u32,
) -> PrintResult {
    let length = length as usize;
    // A zero checksum is not checked, nor one outside the capture or
    // outside the length.
    if checksum == 0
        || pptr.len() < checksum_offset + 2
        || checksum_offset > length
        || pptr.len() < length
    {
        return nd_print!(ndo, " (unverified)");
    }
    let calculated = create_osi_cksum(get_bytes(pptr, 0, length)?, checksum_offset);
    if checksum == calculated {
        nd_print!(ndo, " (correct)")
    } else {
        nd_print!(ndo, " (incorrect should be 0x{calculated:04x})")
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-isoclns.c");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_isoclns.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables = [
            (values(ESIS_OPTION_VALUES), "esis_option_values"),
            (values(CLNP_OPTION_VALUES), "clnp_option_values"),
            (
                values(CLNP_OPTION_RFD_CLASS_VALUES),
                "clnp_option_rfd_class_values",
            ),
            (
                values(CLNP_OPTION_RFD_GENERAL_VALUES),
                "clnp_option_rfd_general_values",
            ),
            (
                values(CLNP_OPTION_RFD_ADDRESS_VALUES),
                "clnp_option_rfd_address_values",
            ),
            (
                values(CLNP_OPTION_RFD_SOURCE_ROUTEING_VALUES),
                "clnp_option_rfd_source_routeing_values",
            ),
            (
                values(CLNP_OPTION_RFD_LIFETIME_VALUES),
                "clnp_option_rfd_lifetime_values",
            ),
            (
                values(CLNP_OPTION_RFD_PDU_DISCARD_VALUES),
                "clnp_option_rfd_pdu_discard_values",
            ),
            (
                values(CLNP_OPTION_RFD_REASSEMBLY_VALUES),
                "clnp_option_rfd_reassembly_values",
            ),
            (values(CLNP_OPTION_SCOPE_VALUES), "clnp_option_scope_values"),
            (values(CLNP_OPTION_SR_RR_VALUES), "clnp_option_sr_rr_values"),
            (
                values(CLNP_OPTION_SR_RR_STRING_VALUES),
                "clnp_option_sr_rr_string_values",
            ),
            (
                values(CLNP_OPTION_QOS_GLOBAL_VALUES),
                "clnp_option_qos_global_values",
            ),
            (values(CLNP_FLAG_VALUES), "clnp_flag_values"),
            (values(CLNP_PDU_VALUES), "clnp_pdu_values"),
            (values(ESIS_PDU_VALUES), "esis_pdu_values"),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }

        // The tables of the reasons in each error class, in the order of
        // the class numbers.
        let start = source
            .find("*clnp_option_rfd_error_class[] = {")
            .expect("the array");
        let body = &source[start..];
        let body = &body[body.find('{').expect("open") + 1..body.find("};").expect("close")];
        let names: Vec<&str> = body.split(',').map(str::trim).collect();
        assert_eq!(names.len(), CLNP_OPTION_RFD_ERROR_CLASS.len());
        for (name, class) in names.iter().zip(CLNP_OPTION_RFD_ERROR_CLASS) {
            match class {
                None => assert_eq!(*name, "NULL"),
                Some(class) => {
                    let (table, _) = tables.iter().find(|(_, n)| n == name).expect(name);
                    assert_eq!(*table, values(class), "{name}");
                }
            }
        }
    }

    /// The output of isoclns_print with -n for `packet` of `length` bytes,
    /// with the reason where the whole packet stops.
    fn osi(packet: &[u8], length: u32, vflag: u32, eflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.eflag = eflag;
            if let Err(stop) = isoclns_print(&mut ndo, packet, length) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn len(packet: &[u8]) -> u32 {
        u32::try_from(packet.len()).expect("a small packet")
    }

    #[test]
    fn nlpids() {
        assert_eq!(osi(&[0, 1, 2, 3, 4], 5, 0, 0), ", length: 5");
        assert_eq!(
            osi(&[0, 1, 2, 3, 4], 5, 0, 1),
            "OSI NLPID NULL (0x00): length: 5"
        );
        assert_eq!(
            osi(&[0x55, 1, 2], 3, 0, 0),
            "OSI NLPID 0x55 unknown, length: 3\n\t0x0000:  5501 02"
        );
        assert_eq!(osi(&[0x55], 1, 0, 1), "OSI NLPID Unknown (0x55): length: 1");
        assert_eq!(osi(&[], 0, 0, 0), " [Truncated]");
    }

    #[test]
    fn clnp_headers() {
        // A Data PDU from 49.02 to 49.0001 with 4 bytes of data.
        let mut packet = vec![
            0x81, 16, 1, 20, 0x1c, 0, 20, 0, 0, 3, 0x49, 0, 1, 2, 0x49, 2,
        ];
        packet.extend([0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            osi(&packet, 20, 0, 0),
            "CLNP, 49.02 > 49.0001, Data, length 20"
        );
        assert_eq!(
            osi(&packet, 20, 0, 1),
            "OSI NLPID CLNP (0x81): 49.02 > 49.0001, Data, length 20"
        );
        assert_eq!(
            osi(&packet, 20, 1, 0),
            "CLNP, length 20\
             \n\tData PDU, hlen: 16, v: 1, lifetime: 10.0s, Segment PDU length: 20, checksum: 0x0000 (unverified)\
             \n\tFlags [none]\
             \n\tsource address (length 2): 49.02\
             \n\tdest   address (length 3): 49.0001\
             \n\t  undecoded non-header data, length 4\
             \n\t  0x0000:  dead beef"
        );

        // The header checks dump the packet.
        let mut bad = packet.clone();
        bad[2] = 2;
        assert_eq!(
            osi(&bad[..9], 9, 0, 0),
            "CLNPversion 2 packet not supported\n\t0x0000:  8110 0214 1c00 1400 00"
        );
        assert_eq!(
            osi(&packet[..9], 9, 0, 0),
            "CLNP length indicator(16) > PDU size (9)!\n\t0x0000:  8110 0114 1c00 1400 00"
        );
        let mut bad = packet.clone();
        bad[1] = 5;
        assert_eq!(
            osi(&bad[..10], 10, 0, 0),
            "CLNP length indicator 5 < min PDU size:810501141C0014000003\n\t0x0000:  8105 0114 1c00 1400 0003"
        );
        let mut bad = packet.clone();
        bad[1] = 12;
        assert_eq!(
            osi(&bad, 20, 0, 0),
            "CLNPli < size of fixed part of CLNP header and addresses\
             \n\t0x0000:  810c 0114 1c00 1400 0003 4900 0102 4902\
             \n\t0x0010:  dead beef"
        );
        // A cut header and a cut address end at the label trunc.
        assert_eq!(osi(&packet[..8], 20, 0, 0), " [|clnp]");
        assert_eq!(osi(&packet[..12], 20, 0, 0), "CLNP [|clnp]");
    }

    #[test]
    fn clnp_options_and_error_reports() {
        let mut packet = vec![0x81, 45, 1, 21, 0x81, 0, 54, 0, 0, 1, 0x0a, 1, 0x0b];
        // The segment part.
        packet.extend([0, 7, 0, 0, 0, 64]);
        // Priority, QoS, two discard reasons, a source route and an
        // option without a decoder.
        packet.extend([0xcd, 1, 0x0e]);
        packet.extend([0xc3, 1, 0xe5]);
        packet.extend([0xc1, 1, 0xa1]);
        packet.extend([0xc1, 1, 0x23]);
        packet.extend([0xc8, 8, 1, 3, 2, 0x49, 1, 2, 0x49, 2]);
        packet.extend([7, 2, 0xaa, 0xbb]);
        assert_eq!(packet.len(), 45);
        // The original packet has a length indicator below the minimum.
        packet.extend([0x81, 5, 1, 0, 0, 0, 0, 0, 0]);
        let expected = "CLNP, length 54\
             \n\tError Report PDU, hlen: 45, v: 1, lifetime: 10.5s, Segment PDU length: 54, checksum: 0x0000 (unverified)\
             \n\tFlags [Segmentation permitted]\
             \n\tsource address (length 1): 0b\
             \n\tdest   address (length 1): 0a\
             \n\tData Unit ID: 0x0007, Segment Offset: 0, Total PDU Length: 64\
             \n\t  Priority Option #205, length 1, value: 0xe\
             \n\t  QoS Maintenance Option #195, length 1, value: \
             \n\t    Format Code: Globally unique\
             \n\t    QoS Flags [reserved, delay vs. cost, error vs. cost]\
             \n\t  Discard Reason Option #193, length 1, value: \
             \n\t    Class: Lifetime Error (0xa), Lifetime expired during reassembly (0x1)\
             \n\t  Discard Reason Option #193, length 1, value: \
             \n\t    Class: Unknown Error (0x2), Unknown (0x3)\
             \n\t  Source Routing Option #200, length 8, value: complete source routing\
             \n\t    NSAP address (length 2): 49.01\
             \n\t    NSAP address (length 2): 49.01\
             \n\t  Unknown Option #7, length 2, value: \n\t  0x0000:  aabb\
             \n\t-----original packet-----\
             \n\tCLNP length indicator 5 < min PDU size:810501000000000000";
        assert_eq!(osi(&packet, 54, 1, 0), expected);

        // An Echo Response with other data dumps it.
        packet[4] = 0x9f;
        packet[45] = 0x82;
        let out = osi(&packet, 54, 1, 0);
        assert!(
            out.ends_with(
                "\n\t  undecoded non-header data, length 9\
                 \n\t  0x0000:  8205 0100 0000 0000 00"
            ),
            "{out}"
        );

        // An Error Report ending with its options reads past the capture.
        assert!(osi(&packet[..45], 45, 1, 0).ends_with("aabb [Truncated]"));

        // -vv dumps every option after its value.
        let out = osi(&packet[..45], 54, 2, 0);
        assert!(out.contains("value: 0xe\n\t  0x0000:  0e\n"), "{out}");

        // An option longer than the rest of the header, and a cut one.
        let mut short = packet[..19].to_vec();
        short[1] = 21;
        short.extend([0xcd, 3, 1]);
        assert!(osi(&short, 22, 1, 0).contains(", opt (205) too long\n\t0x0000:  8115 0115 9f00"));
        short[1] = 22;
        short[20] = 1;
        assert!(osi(&short[..21], 22, 1, 0).ends_with("Total PDU Length: 64 [|clnp]"));
    }

    #[test]
    fn source_routes() {
        // The value of a source route option of `value.len()` bytes.
        fn route(value: &[u8]) -> String {
            let li = 11 + 2 + value.len();
            let mut packet = vec![0x81, li as u8, 1, 0, 0x1c, 0, 0, 0, 0, 0, 0, 0xc8];
            packet.push(value.len() as u8);
            packet.extend(value);
            let out = osi(&packet, len(&packet), 1, 0);
            let start = out.find("value: ").expect("an option") + 7;
            out[start..]
                .split("\n\t0x0000")
                .next()
                .expect("text")
                .to_owned()
        }
        assert_eq!(route(&[0, 0]), "partial source routing Bad NSAP offset (0)");
        assert_eq!(
            route(&[2, 4]),
            "Unknown source routing Bad NSAP offset (past end of option)"
        );
        assert_eq!(route(&[1, 3]), "complete source routing");
        assert_eq!(
            route(&[1, 3, 2, 0x49]),
            "complete source routing\n\t    NSAP address goes past end of option"
        );
        assert_eq!(route(&[1, 3, 0, 0]), "complete source routing");
        assert_eq!(route(&[1]), ", bad opt len");
    }

    /// An ES-IS packet of `pdu_type` with `body` after the fixed header,
    /// the right checksum and the length indicator `li`, or the length of
    /// the packet. A length indicator past the end leaves the checksum 0.
    fn esis(pdu_type: u8, body: &[u8], li: Option<u8>) -> Vec<u8> {
        let mut packet = vec![0x82, 0, 1, 0, pdu_type, 0, 30, 0, 0];
        packet.extend(body);
        packet[1] = li.unwrap_or(packet.len() as u8);
        if let Some(covered) = packet.get(..usize::from(packet[1])) {
            let checksum = create_osi_cksum(covered, 7);
            packet[7..9].copy_from_slice(&checksum.to_be_bytes());
        }
        packet
    }

    #[test]
    fn esis_hellos() {
        let body = [3, 0x49, 0, 1, 0xc6, 2, 0, 60, 0x81, 2, 0xcc, 0x8e, 5, 0];
        let packet = esis(4, &body, None);
        let checksum = u16::from_be_bytes([packet[7], packet[8]]);
        assert_eq!(osi(&packet, 23, 0, 0), "ES-IS, ISH, length 23");
        // The length of the protocols option counts down to zero, so the
        // next option starts at the identifiers.
        assert_eq!(
            osi(&packet, 23, 1, 0),
            format!(
                "ES-IS, length 23\
                 \n\tISH (4), v: 1, checksum: 0x{checksum:04x} (correct), holding time: 30s, length indicator: 23\
                 \n\t  NET (length: 3): 49.0001\
                 \n\t  ES Configuration Time Option #198, length 2, value: 60s\
                 \n\t  Protocols supported Option #129, length 2, value: IPv4 (0xcc), IPv6 (0x8e), opt (204) too long"
            )
        );
        let mut bad = packet.clone();
        bad[9] = 4;
        assert!(osi(&bad, 23, 1, 0).contains(" (incorrect should be 0x"));
        assert!(osi(&bad, 23, 2, 0).contains("length indicator: 23\n\t0x0000:  8217 0100 0400 1e"));

        let packet = esis(2, &[2, 1, 0x0a, 2, 0x49, 0x02], None);
        assert_eq!(
            osi(&packet, 15, 1, 1),
            format!(
                "OSI NLPID ES-IS (0x82): length 15\
                 \n\tESH (2), v: 1, checksum: 0x{:04x} (correct), holding time: 30s, length indicator: 15\
                 \n\t  Number of Source Addresses: 2\
                 \n\t  NET (length: 1): 0a\
                 \n\t  NET (length: 2): 49.02",
                u16::from_be_bytes([packet[7], packet[8]])
            )
        );
        let packet = esis(2, &[2, 1, 0x0a, 2, 0x49], Some(13));
        assert!(osi(&packet, 15, 1, 0).ends_with("NET (length: 1): 0a [|esis]"));
        let packet = esis(2, &[2, 1, 0x0a, 2, 0x49, 0x02], Some(14));
        assert!(osi(&packet, 15, 1, 0).ends_with("NET (length: 1): 0a, bad esh/li"));
        let packet = esis(4, &[3, 0x49, 0, 1], Some(12));
        assert!(osi(&packet, 13, 1, 0).ends_with("length indicator: 12, bad ish/li"));
    }

    #[test]
    fn esis_redirects_and_options() {
        // The length byte of the title is left out of the count, so one
        // byte of the length indicator is left over.
        let packet = esis(6, &[2, 0x49, 1, 2, 0xaa, 0xbb, 1, 0x0a], None);
        let out = osi(&packet, 17, 1, 0);
        assert!(
            out.ends_with(
                "length indicator: 17\
                 \n\t  49.01\
                 \n\t  SNPA (length: 2): aa:bb\
                 \n\t  NET (length: 1) 0a, bad opts/li"
            ),
            "{out}"
        );
        let packet = esis(6, &[1, 0x49, 6, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0], None);
        let out = osi(&packet, 19, 1, 0);
        assert!(
            out.ends_with("\n\t  49\n\t  SNPA (length: 6): 00:11:22:33:44:55, bad opts/li"),
            "{out}"
        );
        let packet = esis(6, &[1, 0x49, 0, 0], None);
        assert!(osi(&packet, 13, 1, 0).ends_with("SNPA (length: 0): <empty>, bad opts/li"));
        let packet = esis(6, &[1, 0x49, 0, 0], Some(12));
        assert!(osi(&packet, 13, 1, 0).ends_with("\n\t  49, bad redirect/li"));
        let packet = esis(6, &[1, 0x49, 3, 1], None);
        assert!(osi(&packet, 13, 1, 0).ends_with("\n\t  49 [|esis]"));

        // Options of an ISH, with -vv dumps after their values.
        let body = [1, 0x0a, 0xc6, 1, 9, 0xc5, 2, 0xab, 0xcd];
        let packet = esis(4, &body, None);
        assert!(osi(&packet, 18, 1, 0).ends_with(
            "\n\t  ES Configuration Time Option #198, length 1, value: (bad length)\
             \n\t  Security Option #197, length 2, value: \n\t  0x0000:  abcd"
        ));
        assert!(osi(&packet, 18, 2, 0).ends_with(
            "\n\t  ES Configuration Time Option #198, length 1, value: (bad length)\n\t  0x0000:  09\
             \n\t  Security Option #197, length 2, value: \n\t  0x0000:  abcd\n\t  0x0000:  abcd"
        ));
        let packet = esis(4, &[1, 0x0a, 0xc6, 2, 0], Some(15));
        assert!(osi(&packet, 15, 1, 0).ends_with("value:  [|esis]"));
        let packet = esis(4, &[1, 0x0a, 0xc6, 3, 0], None);
        assert!(osi(&packet, 14, 1, 0).ends_with(", opt (198) too long"));
        let packet = esis(4, &[1, 0x0a, 0x81, 2, 0xcc], Some(15));
        assert!(osi(&packet, 15, 1, 0).ends_with("value: IPv4 (0xcc),  [Truncated]"));
    }

    #[test]
    fn esis_headers() {
        assert_eq!(osi(&[0x82, 9], 2, 0, 0), "ES-ISno header at all!");
        assert_eq!(osi(&[0x82, 9, 1, 0, 4, 0, 0, 0], 12, 0, 0), "ES-IS [|esis]");
        let packet = esis(4, &[1, 0x0a], None);
        let mut bad = packet.clone();
        bad[2] = 2;
        assert_eq!(osi(&bad, 11, 1, 0), "ES-IS version 2 packet not supported");
        assert_eq!(
            osi(&packet, 10, 1, 0),
            "ES-IS length indicator(11) > PDU size (10)!"
        );
        let mut bad = packet.clone();
        bad[1] = 10;
        assert_eq!(
            osi(&bad, 11, 1, 0),
            format!(
                "ES-IS length indicator 10 < min PDU size:820A010004001E{:02X}{:02X}010A",
                bad[7], bad[8]
            )
        );
        let packet = esis(9, &[1, 2, 3], None);
        assert_eq!(osi(&packet, 12, 0, 0), "ES-IS, unknown type (9), length 12");
        assert!(osi(&packet, 12, 1, 0).ends_with("length indicator: 12\n\t  0x0000:  0102 03"));
        assert!(osi(&packet, 12, 1, 0).contains("\n\tunknown type: 9 (9), v: 1"));
    }
}
