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
// Hacked version of print-ether.c  Larry Lile <lile@stdio.com>
//
// Further tweaked to more closely resemble print-fddi.c
//	Guy Harris <guy@alum.mit.edu>

//! Token Ring, IEEE 802.5. print-token.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_be_u16, get_bytes, get_u8};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_llc::llc_print;
use crate::util_print::nd_print_trunc;

const TOKEN_HDRLEN: u32 = 14;

// The offsets in struct token_header.
const TOKEN_AC: usize = 0;
const TOKEN_FC: usize = 1;
const TOKEN_DHOST: usize = 2;
const TOKEN_SHOST: usize = 8;
const TOKEN_RCF: usize = 14;
const TOKEN_RSEG: usize = 16;

/// The frame type of a frame with an LLC header.
const TOKEN_FC_LLC: u8 = 1;

const BROADCAST_INDICATOR: [&str; 8] = [
    "Non-Broadcast",
    "Non-Broadcast",
    "Non-Broadcast",
    "Non-Broadcast",
    "All-routes",
    "All-routes",
    "Single-route",
    "Single-route",
];

const DIRECTION: [&str; 2] = ["Forward", "Backward"];

const LARGEST_FRAME: [&str; 8] = [
    "516", "1500", "2052", "4472", "8144", "11407", "17800", "??",
];

/// Picks the entry of a table that a masked field indexes.
fn entry(table: &[&'static str], index: u16) -> &'static str {
    table.get(usize::from(index)).copied().unwrap_or_default()
}

/// print-token.c, token_hdr_print.
fn token_hdr_print(
    ndo: &mut Netdissect,
    trp: &[u8],
    length: u32,
    fsrc: &[u8; 6],
    fdst: &[u8; 6],
) -> PrintResult {
    let srcname = get_etheraddr_string(ndo, fsrc, 0)?;
    let dstname = get_etheraddr_string(ndo, fdst, 0)?;
    if ndo.qflag == 0 {
        let (ac, fc) = (get_u8(trp, TOKEN_AC)?, get_u8(trp, TOKEN_FC)?);
        nd_print!(ndo, "{ac:02x} {fc:02x} ")?;
    }
    nd_print!(ndo, "{srcname} > {dstname}, length {length}: ")
}

fn mac(trp: &[u8], offset: usize) -> Result<[u8; 6], Stop> {
    let mut addr = [0; 6];
    addr.copy_from_slice(get_bytes(trp, offset, 6)?);
    Ok(addr)
}

/// Prints a Token Ring frame and returns the length of its headers.
/// print-token.c, token_print.
pub fn token_print(
    ndo: &mut Netdissect,
    p: &[u8],
    mut length: u32,
    mut caplen: u32,
) -> Result<u32, Stop> {
    ndo.protocol = "token-ring";
    let trp = p;
    let mut hdr_len = TOKEN_HDRLEN;
    let mut route_len = 0;
    if caplen < TOKEN_HDRLEN {
        nd_print_trunc(ndo)?;
        return Ok(hdr_len);
    }

    let dstmac = mac(trp, TOKEN_DHOST)?;
    let mut srcmac = mac(trp, TOKEN_SHOST)?;
    if srcmac[0] & 0x80 != 0 {
        // The frame is source-routed. The bit goes from the address.
        srcmac[0] &= 0x7f;
        if ndo.eflag != 0 {
            token_hdr_print(ndo, trp, length, &srcmac, &dstmac)?;
        }
        if caplen < TOKEN_HDRLEN + 2 {
            nd_print_trunc(ndo)?;
            return Ok(hdr_len);
        }
        let rcf = get_be_u16(trp, TOKEN_RCF)?;
        route_len = u32::from((rcf & 0x1f00) >> 8);
        hdr_len += route_len;
        if caplen < hdr_len {
            nd_print_trunc(ndo)?;
            return Ok(hdr_len);
        }
        // A routing field shorter than 2 bytes has no segments.
        let segments = route_len.saturating_sub(2) as usize / 2;
        if ndo.vflag != 0 {
            nd_print!(
                ndo,
                "{} ",
                entry(&BROADCAST_INDICATOR, (rcf & 0xE000) >> 13)
            )?;
            nd_print!(ndo, "{}", entry(&DIRECTION, (rcf & 0x0080) >> 7))?;
            for seg in 0..segments {
                let rseg = get_be_u16(trp, TOKEN_RSEG + 2 * seg)?;
                nd_print!(ndo, " [{}:{}]", (rseg & 0xfff0) >> 4, rseg & 0x000f)?;
            }
        } else {
            nd_print!(ndo, "rt = {rcf:x}")?;
            for seg in 0..segments {
                nd_print!(ndo, ":{:x}", get_be_u16(trp, TOKEN_RSEG + 2 * seg)?)?;
            }
        }
        nd_print!(ndo, " ({}) ", entry(&LARGEST_FRAME, (rcf & 0x0070) >> 4))?;
    } else if ndo.eflag != 0 {
        token_hdr_print(ndo, trp, length, &srcmac, &dstmac)?;
    }
    let src = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: &srcmac,
    };
    let dst = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: &dstmac,
    };

    // The MAC header and the routing information go.
    length = length.wrapping_sub(hdr_len);
    let p = after(p, hdr_len as usize);
    caplen = caplen.wrapping_sub(hdr_len);

    if (get_u8(trp, TOKEN_FC)? & 0xC0) >> 6 == TOKEN_FC_LLC {
        let llc = llc_print(ndo, p, length, caplen, Some(&src), Some(&dst))?;
        if !llc.printed && ndo.suppress_default_print == 0 {
            nd_default_print(ndo, p, caplen)?;
        }
        hdr_len += llc.len;
    } else {
        // The original does not dissect MAC frames.
        if ndo.eflag == 0 {
            let total = length.wrapping_add(TOKEN_HDRLEN).wrapping_add(route_len);
            token_hdr_print(ndo, trp, total, &srcmac, &dstmac)?;
        }
        if ndo.suppress_default_print == 0 {
            nd_default_print(ndo, p, caplen)?;
        }
    }
    Ok(hdr_len)
}

/// The printer of the link type IEEE802. print-token.c, token_if_print.
pub fn token_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "token-ring";
    let hdr_len = token_print(ndo, p, h.len, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdr_len);
    Ok(())
}
