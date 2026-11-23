//	$OpenBSD: print-carp.c,v 1.6 2009/10/27 23:59:55 deraadt Exp $
//
// Copyright (c) 2000 William C. Fenner.
//                All rights reserved.
//
// Kevin Steves <ks@hp.se> July 2000
// Modified to:
// - print version, type string and packet length
// - print IP address count if > 1 (-v)
// - verify checksum (-v)
// - print authentication string (-v)
//
// Copyright (c) 2011 Advanced Computing Technologies
// George V. Neille-Neil
//
// Modified to:
// - work correctly with CARP
// - compile into the latest tcpdump
// - print out the counter
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// The name of William C. Fenner may not be used to endorse or
// promote products derived from this software without specific prior
// written permission.  THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.

//! The Common Address Redundancy Protocol of OpenBSD, which shares the IP
//! protocol number of VRRP and is chosen with `-T carp`. print-carp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u64, get_bytes, get_u8};
use crate::in_cksum::in_cksum;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::nd_print_protocol_caps;

/// Prints a CARP message of `len` bytes sent with the TTL `ttl`.
/// print-carp.c, carp_print.
pub fn carp_print(ndo: &mut Netdissect, bp: &[u8], len: u32, ttl: u8) -> PrintResult {
    ndo.protocol = "carp";
    nd_print_protocol_caps(ndo)?;
    let first = get_u8(bp, 0)?;
    let version = (first & 0xf0) >> 4;
    let ty = first & 0x0f;
    let type_s = if ty == 1 { "advertise" } else { "unknown" };
    nd_print!(ndo, "v{version}-{type_s} {len}: ")?;
    if ttl != 255 {
        nd_print!(ndo, "[ttl={ttl}!] ")?;
    }
    if version != 2 || ty != 1 {
        return Ok(());
    }
    nd_print!(
        ndo,
        "vhid={} advbase={} advskew={} authlen={} ",
        get_u8(bp, 1)?,
        get_u8(bp, 5)?,
        get_u8(bp, 2)?,
        get_u8(bp, 3)?
    )?;
    if ndo.vflag != 0 {
        // The sum covers the whole message when it was all captured.
        if let Ok(data) = get_bytes(bp, 0, len as usize)
            && in_cksum(&[data]) != 0
        {
            nd_print!(ndo, " (bad carp cksum {:x}!)", get_be_u16(bp, 6)?)?;
        }
    }
    nd_print!(ndo, "counter={}", get_be_u64(bp, 8)?)
}
