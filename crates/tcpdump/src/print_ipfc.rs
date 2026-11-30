// Copyright (c) 1991, 1992, 1993, 1994, 1995, 1996, 1997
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
// specification: RFC 2625

//! IP over Fibre Channel of RFC 2625. print-ipfc.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, tcheck_len_longjmp};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_llc::llc_print;

const IPFC_HDRLEN: u32 = 16;

/// The offsets of the MAC addresses in the lower 48 bits of the network
/// addresses of struct ipfc_header, as RFC 2625 has them.
const DHOST_MAC: usize = 2;
const SHOST_MAC: usize = 10;

/// print-ipfc.c, ipfc_hdr_print.
fn ipfc_hdr_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    let srcname = get_etheraddr_string(ndo, p, SHOST_MAC)?;
    let dstname = get_etheraddr_string(ndo, p, DHOST_MAC)?;
    nd_print!(ndo, "{srcname} > {dstname}, length {length}: ")
}

/// Prints a frame and returns the length of its headers. print-ipfc.c,
/// ipfc_print.
fn ipfc_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> Result<u32, Stop> {
    ndo.protocol = "ipfc";
    tcheck_len_longjmp(p, 0, IPFC_HDRLEN as usize)?;
    if ndo.eflag != 0 {
        ipfc_hdr_print(ndo, p, length)?;
    }
    let src = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: after(p, SHOST_MAC),
    };
    let dst = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: after(p, DHOST_MAC),
    };
    // The lengths are unsigned in the original and wrap around the same.
    let length = length.wrapping_sub(IPFC_HDRLEN);
    let caplen = caplen.wrapping_sub(IPFC_HDRLEN);
    let payload = after(p, IPFC_HDRLEN as usize);
    let llc = llc_print(ndo, payload, length, caplen, Some(&src), Some(&dst))?;
    if !llc.printed && ndo.suppress_default_print == 0 {
        nd_default_print(ndo, payload, caplen)?;
    }
    Ok(IPFC_HDRLEN.wrapping_add(llc.len))
}

/// The printer for `DLT_IP_OVER_FC`. print-ipfc.c, ipfc_if_print.
pub fn ipfc_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ipfc";
    let hdrlen = ipfc_print(ndo, p, h.len, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}
