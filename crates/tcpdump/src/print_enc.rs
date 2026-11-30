//	$OpenBSD: print-enc.c,v 1.7 2002/02/19 19:39:40 millert Exp $
//
// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996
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

//! The encapsulation interface of OpenBSD for IPsec. print-enc.c.

#![deny(clippy::indexing_slicing)]

use crate::af::{
    BSD_AFNUM_INET, BSD_AFNUM_INET6_BSD, BSD_AFNUM_INET6_DARWIN, BSD_AFNUM_INET6_FREEBSD,
};
use crate::extract::{after, get_be_u32, get_bytes, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;

const ENC_HDRLEN: u32 = 12;

/// The packet was encrypted, with ESP in transport mode.
const M_CONF: u32 = 0x0400;
/// The packet was authenticated, with AH.
const M_AUTH: u32 = 0x0800;

/// The offsets of the fields of struct enchdr.
mod field {
    pub const AF: usize = 0;
    pub const SPI: usize = 4;
    pub const FLAGS: usize = 8;
}

/// The 32 bits at `offset` as an integer of the machine. The expected
/// outputs come from a little-endian machine.
fn host_u32(p: &[u8], offset: usize) -> u32 {
    let mut bytes = [0; 4];
    if let Ok(field) = get_bytes(p, offset, 4) {
        bytes.copy_from_slice(field);
    }
    u32::from_le_bytes(bytes)
}

/// Prints a flag that `flags` has and takes it out, with a comma after
/// it or the end of the list when it was the last one. print-enc.c,
/// ENC_PRINT_TYPE.
fn enc_print_type(ndo: &mut Netdissect, flags: &mut u32, flag: u32, name: &str) -> PrintResult {
    if *flags & flag != 0 {
        let end = if *flags == flag { "): " } else { "," };
        nd_print!(ndo, "{name}{end}")?;
        *flags &= !flag;
    }
    Ok(())
}

/// The printer for `DLT_ENC`. print-enc.c, enc_if_print.
pub fn enc_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "enc";
    tcheck_len_longjmp(p, 0, ENC_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(ENC_HDRLEN);

    // The address family and the flags are in the byte order of the
    // machine that captured the packet. A family with any of the upper 16
    // bits set comes from a machine of the other order.
    let mut af = host_u32(p, field::AF);
    let mut flags = host_u32(p, field::FLAGS);
    if af & 0xffff_0000 != 0 {
        af = af.swap_bytes();
        flags = flags.swap_bytes();
    }
    if flags == 0 {
        nd_print!(ndo, "(unprotected): ")?;
    } else {
        nd_print!(ndo, "(")?;
    }
    enc_print_type(ndo, &mut flags, M_AUTH, "authentic")?;
    enc_print_type(ndo, &mut flags, M_CONF, "confidential")?;
    nd_print!(ndo, "SPI 0x{:08x}: ", get_be_u32(p, field::SPI)?)?;

    let length = h.len.wrapping_sub(ENC_HDRLEN);
    let payload = after(p, ENC_HDRLEN as usize);
    match af {
        BSD_AFNUM_INET => ip_print(ndo, payload, length),
        BSD_AFNUM_INET6_BSD | BSD_AFNUM_INET6_FREEBSD | BSD_AFNUM_INET6_DARWIN => {
            ip6_print(ndo, payload, length)
        }
        _ => Ok(()),
    }
}
