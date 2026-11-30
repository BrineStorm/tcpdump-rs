// Copyright (c) 1988, 1989, 1990, 1991, 1993, 1994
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

//! The IPv6 fragment header, after print-frag6.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, Stop, nd_print};
use crate::print_ip6::{IP6_FRAG_LEN, IP6_HDRLEN, IP6_PLEN};

/// The offsets of the fields of `struct ip6_frag`.
const IP6F_OFFLG: usize = 2;
const IP6F_IDENT: usize = 4;
// The value below is a define of ip6.h, a test compares it.
pub(crate) const IP6F_OFF_MASK: u16 = 0xfff8;

/// Prints the fragment header `bp`, which starts `offset` bytes after the
/// IPv6 header `ip6`. Returns the length of the header for the first
/// fragment and `None` for a later one, whose payload has no header to
/// print. print-frag6.c, frag6_print.
pub fn frag6_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    ip6: &[u8],
    offset: usize,
) -> Result<Option<usize>, Stop> {
    ndo.protocol = "frag6";
    nd_print!(ndo, "frag (")?;
    if ndo.vflag != 0 {
        nd_print!(ndo, "0x{:08x}:", get_be_u32(bp, IP6F_IDENT)?)?;
    } else {
        tcheck_len_longjmp(bp, IP6F_IDENT, 4)?;
    }
    let off = get_be_u16(bp, IP6F_OFFLG)? & IP6F_OFF_MASK;
    nd_print!(ndo, "{off}|")?;
    let datagram = IP6_HDRLEN as usize + usize::from(get_be_u16(ip6, IP6_PLEN)?);
    match datagram.checked_sub(offset + IP6_FRAG_LEN) {
        Some(rest) => nd_print!(ndo, "{rest})")?,
        None => nd_print!(ndo, "[length < 0] (invalid))")?,
    }
    if off != 0 {
        return Ok(None);
    }
    nd_print!(ndo, " ")?;
    Ok(Some(IP6_FRAG_LEN))
}
