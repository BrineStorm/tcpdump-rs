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

//! The link-layer header of the Symantec Enterprise Firewall.
//! print-symantec.c.

#![deny(clippy::indexing_slicing)]

use crate::ethertype::MAX_ETHERNET_LENGTH_VAL;
use crate::extract::{after, get_be_u16, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ether::{ETHERTYPE_VALUES, ethertype_print};
use crate::util_print::tok2str;

/// The size of struct symantec_header.
const SYMANTEC_HDRLEN: u32 = 44;

/// The offset of the Ethernet type in struct symantec_header.
const ETHER_TYPE: usize = 6;

/// print-symantec.c, symantec_hdr_print.
fn symantec_hdr_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let etype = get_be_u16(bp, ETHER_TYPE)?;
    if etype <= MAX_ETHERNET_LENGTH_VAL {
        nd_print!(ndo, "invalid ethertype {etype}")?;
    } else {
        let name = tok2str(ETHERTYPE_VALUES, etype);
        if ndo.qflag == 0 {
            let name = name.unwrap_or("Unknown");
            nd_print!(ndo, "ethertype {name} (0x{etype:04x})")?;
        } else {
            match name {
                Some(name) => nd_print!(ndo, "{name}")?,
                None => nd_print!(ndo, "Unknown Ethertype (0x{etype:04x})")?,
            }
        }
    }
    nd_print!(ndo, ", length {length}: ")
}

/// The printer for `DLT_SYMANTEC_FIREWALL`. print-symantec.c,
/// symantec_if_print.
pub fn symantec_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "symantec";
    tcheck_len_longjmp(p, 0, SYMANTEC_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(SYMANTEC_HDRLEN);
    if ndo.eflag != 0 {
        symantec_hdr_print(ndo, p, h.len)?;
    }
    // The lengths are unsigned in the original and wrap around the same.
    let length = h.len.wrapping_sub(SYMANTEC_HDRLEN);
    let caplen = h.caplen.wrapping_sub(SYMANTEC_HDRLEN);
    let payload = after(p, SYMANTEC_HDRLEN as usize);
    let ether_type = get_be_u16(p, ETHER_TYPE)?;
    // A length in place of the type has no printer either.
    if ether_type <= MAX_ETHERNET_LENGTH_VAL
        || !ethertype_print(ndo, ether_type, payload, length, caplen, None, None)?
    {
        if ndo.eflag == 0 {
            symantec_hdr_print(ndo, p, length.wrapping_add(SYMANTEC_HDRLEN))?;
        }
        if ndo.suppress_default_print == 0 {
            nd_default_print(ndo, payload, caplen)?;
        }
    }
    Ok(())
}
