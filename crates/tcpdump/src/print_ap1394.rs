// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 2000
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

//! IP over IEEE 1394 (FireWire) with the header of Apple. print-ap1394.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{LinkAddr, get_linkaddr_string};
use crate::extract::{after, get_be_u16, tcheck_len_longjmp};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, Truncated, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ether::{ETHERTYPE_VALUES, ethertype_print};
use crate::util_print::tok2str;

const FIREWIRE_EUI64_LEN: usize = 8;
const FIREWIRE_HDRLEN: u32 = 18;

/// The offsets of the fields of struct firewire_header.
mod field {
    pub const DHOST: usize = 0;
    pub const SHOST: usize = 8;
    pub const TYPE: usize = 16;
}

/// print-ap1394.c, fwaddr_string.
fn fwaddr_string(ndo: &Netdissect, data: &[u8], offset: usize) -> Result<String, Truncated> {
    get_linkaddr_string(ndo, data, offset, LinkAddr::Other, FIREWIRE_EUI64_LEN)
}

/// print-ap1394.c, ap1394_hdr_print.
fn ap1394_hdr_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let shost = fwaddr_string(ndo, bp, field::SHOST)?;
    let dhost = fwaddr_string(ndo, bp, field::DHOST)?;
    nd_print!(ndo, "{shost} > {dhost}")?;
    let firewire_type = get_be_u16(bp, field::TYPE)?;
    let name = tok2str(ETHERTYPE_VALUES, firewire_type);
    if ndo.qflag == 0 {
        let name = name.unwrap_or("Unknown");
        nd_print!(ndo, ", ethertype {name} (0x{firewire_type:04x})")?;
    } else {
        match name {
            Some(name) => nd_print!(ndo, ", {name}")?,
            None => nd_print!(ndo, ", Unknown Ethertype (0x{firewire_type:04x})")?,
        }
    }
    nd_print!(ndo, ", length {length}: ")
}

/// The printer for `DLT_APPLE_IP_OVER_IEEE1394`. print-ap1394.c,
/// ap1394_if_print.
pub fn ap1394_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ap1394";
    tcheck_len_longjmp(p, 0, FIREWIRE_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(FIREWIRE_HDRLEN);
    if ndo.eflag != 0 {
        ap1394_hdr_print(ndo, p, h.len)?;
    }
    // The lengths are unsigned in the original and wrap around the same.
    let length = h.len.wrapping_sub(FIREWIRE_HDRLEN);
    let caplen = h.caplen.wrapping_sub(FIREWIRE_HDRLEN);
    let payload = after(p, FIREWIRE_HDRLEN as usize);
    let ether_type = get_be_u16(p, field::TYPE)?;
    let src = LladdrInfo {
        addr_string: fwaddr_string,
        addr: after(p, field::SHOST),
    };
    let dst = LladdrInfo {
        addr_string: fwaddr_string,
        addr: after(p, field::DHOST),
    };
    if !ethertype_print(
        ndo,
        ether_type,
        payload,
        length,
        caplen,
        Some(&src),
        Some(&dst),
    )? {
        if ndo.eflag == 0 {
            ap1394_hdr_print(ndo, p, length.wrapping_add(FIREWIRE_HDRLEN))?;
        }
        if ndo.suppress_default_print == 0 {
            nd_default_print(ndo, payload, caplen)?;
        }
    }
    Ok(())
}
