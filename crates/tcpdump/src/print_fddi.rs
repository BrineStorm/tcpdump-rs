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

//! FDDI. print-fddi.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_bytes, get_u8};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_llc::llc_print;
use crate::util_print::nd_print_trunc;

const FDDI_HDRLEN: u32 = 13;

// The offsets in struct fddi_header.
const FDDI_FC: usize = 0;
const FDDI_DHOST: usize = 1;
const FDDI_SHOST: usize = 7;

const FDDIFC_VOID: u8 = 0x40;
const FDDIFC_NRT: u8 = 0x80;
const FDDIFC_RT: u8 = 0xc0;
const FDDIFC_SMT_INFO: u8 = 0x41;
const FDDIFC_SMT_NSA: u8 = 0x4F;
const FDDIFC_MAC_BEACON: u8 = 0xc2;
const FDDIFC_MAC_CLAIM: u8 = 0xc3;
const FDDIFC_LLC_ASYNC: u8 = 0x50;
const FDDIFC_LLC_SYNC: u8 = 0xd0;
const FDDIFC_IMP_ASYNC: u8 = 0x60;
const FDDIFC_IMP_SYNC: u8 = 0xe0;
const FDDIFC_SMT: u8 = 0x40;
const FDDIFC_MAC: u8 = 0xc0;
/// The class, length and format bits.
const FDDIFC_CLFF: u8 = 0xF0;
/// The control bits.
const FDDIFC_ZZZZ: u8 = 0x0F;

/// print-fddi.c, print_fddi_fc.
fn print_fddi_fc(ndo: &mut Netdissect, fc: u8) -> PrintResult {
    let z = fc & FDDIFC_ZZZZ;
    match fc {
        FDDIFC_VOID => nd_print!(ndo, "void "),
        FDDIFC_NRT => nd_print!(ndo, "nrt "),
        FDDIFC_RT => nd_print!(ndo, "rt "),
        FDDIFC_SMT_INFO => nd_print!(ndo, "info "),
        FDDIFC_SMT_NSA => nd_print!(ndo, "nsa "),
        FDDIFC_MAC_BEACON => nd_print!(ndo, "beacon "),
        FDDIFC_MAC_CLAIM => nd_print!(ndo, "claim "),
        _ => match fc & FDDIFC_CLFF {
            FDDIFC_MAC => nd_print!(ndo, "mac{z:x} "),
            FDDIFC_SMT => nd_print!(ndo, "smt{z:x} "),
            FDDIFC_LLC_ASYNC => nd_print!(ndo, "async{z:x} "),
            FDDIFC_LLC_SYNC => nd_print!(ndo, "sync{z:x} "),
            FDDIFC_IMP_ASYNC => nd_print!(ndo, "imp_async{z:x} "),
            FDDIFC_IMP_SYNC => nd_print!(ndo, "imp_sync{z:x} "),
            _ => nd_print!(ndo, "{fc:02x} "),
        },
    }
}

/// The address at `offset` in canonical form. print-fddi.c,
/// extract_fddi_addrs. The original swaps the bits of each byte on some
/// systems, though not on Linux, whose build makes the expected outputs.
fn fddi_addr(fddip: &[u8], offset: usize) -> Result<[u8; 6], Stop> {
    let mut addr = [0; 6];
    addr.copy_from_slice(get_bytes(fddip, offset, 6)?);
    Ok(addr)
}

/// print-fddi.c, fddi_hdr_print.
fn fddi_hdr_print(
    ndo: &mut Netdissect,
    fddip: &[u8],
    length: u32,
    fsrc: &[u8; 6],
    fdst: &[u8; 6],
) -> PrintResult {
    let srcname = get_etheraddr_string(ndo, fsrc, 0)?;
    let dstname = get_etheraddr_string(ndo, fdst, 0)?;
    if ndo.qflag == 0 {
        print_fddi_fc(ndo, get_u8(fddip, FDDI_FC)?)?;
    }
    nd_print!(ndo, "{srcname} > {dstname}, length {length}: ")
}

/// Prints an FDDI frame and returns the length of its headers.
/// print-fddi.c, fddi_print.
pub fn fddi_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> Result<u32, Stop> {
    ndo.protocol = "fddi";
    let fddip = p;
    if caplen < FDDI_HDRLEN {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let fc = get_u8(fddip, FDDI_FC)?;
    let dstmac = fddi_addr(fddip, FDDI_DHOST)?;
    let srcmac = fddi_addr(fddip, FDDI_SHOST)?;
    if ndo.eflag != 0 {
        fddi_hdr_print(ndo, fddip, length, &srcmac, &dstmac)?;
    }
    let src = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: &srcmac,
    };
    let dst = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: &dstmac,
    };

    let length = length.wrapping_sub(FDDI_HDRLEN);
    let p = after(p, FDDI_HDRLEN as usize);
    let caplen = caplen.wrapping_sub(FDDI_HDRLEN);

    let llc_hdrlen = match fc & FDDIFC_CLFF {
        FDDIFC_LLC_ASYNC => {
            let llc = llc_print(ndo, p, length, caplen, Some(&src), Some(&dst))?;
            if !llc.printed && ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, caplen)?;
            }
            llc.len
        }
        FDDIFC_SMT => {
            nd_print!(ndo, "<SMT printer not yet implemented>")?;
            0
        }
        _ => {
            // The original cannot dissect the other kinds of frames.
            if ndo.eflag == 0 {
                let total = length.wrapping_add(FDDI_HDRLEN);
                fddi_hdr_print(ndo, fddip, total, &srcmac, &dstmac)?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, caplen)?;
            }
            0
        }
    };
    Ok(FDDI_HDRLEN + llc_hdrlen)
}

/// The printer of the link type FDDI. print-fddi.c, fddi_if_print.
pub fn fddi_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "fddi";
    let hdr_len = fddi_print(ndo, p, h.len, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdr_len);
    Ok(())
}
