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

//! The IPv6 Routing header, after print-rt6.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ip6addr_string;
use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, Stop, nd_print};
use crate::util_print::{nd_print_invalid, nd_print_protocol_caps};

// The values below are defines of ip6.h, a test compares them.
pub const IPV6_RTHDR_TYPE_0: u8 = 0;
pub const IPV6_RTHDR_TYPE_2: u8 = 2;
pub const IPV6_RTHDR_TYPE_4: u8 = 4;

/// The offset of the addresses in a header of type 0 or 2,
/// `ip6r0_addr`, and of the segments of type 4, `srh_segments`.
const ADDRS_OFFSET: usize = 8;

/// Prints the addresses or segments of a header whose length field is
/// `len`, and the end of the header.
fn addresses_print(ndo: &mut Netdissect, bp: &[u8], len: u8) -> Result<u32, Stop> {
    for i in 0..usize::from(len >> 1) {
        let addr = get_ip6addr_string(ndo, bp, ADDRS_OFFSET + 16 * i)?;
        nd_print!(ndo, ", [{i}]{addr}")?;
    }
    nd_print!(ndo, ") ")?;
    Ok((u32::from(len) + 1) << 3)
}

/// Prints `RT6` with the fields of the header. Returns the length of the
/// header, or `None` when it is invalid. print-rt6.c, rt6_print.
pub fn rt6_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<Option<u32>, Stop> {
    ndo.protocol = "rt6";
    nd_print_protocol_caps(ndo)?;
    let len = get_u8(bp, 1)?;
    nd_print!(ndo, " (len={len}")?;
    let rtype = get_u8(bp, 2)?;
    nd_print!(ndo, ", type={rtype}")?;
    if rtype == IPV6_RTHDR_TYPE_0 {
        nd_print!(ndo, " [Deprecated]")?;
    }
    nd_print!(ndo, ", segleft={}", get_u8(bp, 3)?)?;

    match rtype {
        IPV6_RTHDR_TYPE_0 | IPV6_RTHDR_TYPE_2 => {
            let reserved = get_be_u32(bp, 4)?;
            if reserved != 0 || ndo.vflag != 0 {
                nd_print!(ndo, ", rsv=0x{reserved:x}")?;
            }
            if len % 2 == 1 {
                nd_print!(ndo, " [length {len}]")?;
            } else {
                return addresses_print(ndo, bp, len).map(Some);
            }
        }
        IPV6_RTHDR_TYPE_4 => {
            nd_print!(ndo, ", last-entry={}", get_u8(bp, 4)?)?;
            let flags = get_u8(bp, 5)?;
            if flags != 0 || ndo.vflag != 0 {
                nd_print!(ndo, ", flags=0x{flags:x}")?;
            }
            nd_print!(ndo, ", tag={:x}", get_be_u16(bp, 6)?)?;
            if len % 2 == 1 {
                nd_print!(ndo, " (invalid length {len})")?;
            } else {
                return addresses_print(ndo, bp, len).map(Some);
            }
        }
        _ => nd_print!(ndo, " (unknown type)")?,
    }
    nd_print_invalid(ndo)?;
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, read, rust_constants};

    #[test]
    fn constants_match_the_original() {
        let source = read("ip6.h");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_rt6.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }

    /// The output of rt6_print with -n and the given level of -v, and
    /// its result.
    fn rt6(bp: &[u8], vflag: u32) -> (String, Result<Option<u32>, Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            result = rt6_print(&mut ndo, bp);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    const ADDR: [u8; 16] = [0x22, 0, 0, 0, 0, 0, 2, 0x10, 0, 2, 0, 0, 0, 0, 0, 4];

    #[test]
    fn type_0_and_2() {
        // ipv6-routing-header.out.
        let mut bp = vec![58, 2, 0, 1, 0, 0, 0, 0];
        bp.extend(ADDR);
        let (text, result) = rt6(&bp, 1);
        assert_eq!(
            text,
            "RT6 (len=2, type=0 [Deprecated], segleft=1, rsv=0x0, [0]2200::210:2:0:0:4) "
        );
        assert_eq!(result.expect("printed"), Some(24));
        // The reserved field shows without -v when it is set.
        let (text, _) = rt6(&bp, 0);
        assert_eq!(
            text,
            "RT6 (len=2, type=0 [Deprecated], segleft=1, [0]2200::210:2:0:0:4) "
        );
        bp[2] = 2;
        bp[7] = 0xab;
        let (text, _) = rt6(&bp, 0);
        assert_eq!(
            text,
            "RT6 (len=2, type=2, segleft=1, rsv=0xab, [0]2200::210:2:0:0:4) "
        );
        bp[1] = 3;
        let (text, result) = rt6(&bp, 0);
        assert_eq!(
            text,
            "RT6 (len=3, type=2, segleft=1, rsv=0xab [length 3] (invalid)"
        );
        assert_eq!(result.expect("printed"), None);
    }

    #[test]
    fn segment_routing() {
        let mut bp = vec![58, 2, 4, 0, 0, 0, 0, 0x1f];
        bp.extend(ADDR);
        let (text, result) = rt6(&bp, 0);
        assert_eq!(
            text,
            "RT6 (len=2, type=4, segleft=0, last-entry=0, tag=1f, [0]2200::210:2:0:0:4) "
        );
        assert_eq!(result.expect("printed"), Some(24));
        bp[5] = 0x80;
        let (text, _) = rt6(&bp, 0);
        assert!(
            text.contains(", last-entry=0, flags=0x80, tag=1f,"),
            "{text}"
        );
        bp[1] = 1;
        let (text, result) = rt6(&bp, 1);
        assert_eq!(
            text,
            "RT6 (len=1, type=4, segleft=0, last-entry=0, flags=0x80, tag=1f (invalid length 1) \
             (invalid)"
        );
        assert_eq!(result.expect("printed"), None);
    }

    #[test]
    fn unknown_and_cut_headers() {
        let (text, result) = rt6(&[58, 0, 9, 0, 0, 0, 0, 0], 0);
        assert_eq!(
            text,
            "RT6 (len=0, type=9, segleft=0 (unknown type) (invalid)"
        );
        assert_eq!(result.expect("printed"), None);
        // hoobr_rt6_print.out.
        let (text, result) = rt6(&[0x30], 0);
        assert_eq!(text, "RT6");
        assert!(matches!(result, Err(Stop::Truncated)));
        // ipv6-rthdr-oobr.out, the addresses go past the captured data.
        let (text, result) = rt6(&[0, 48, 0, 48, 0, 0, 0, 0, 0x30], 0);
        assert_eq!(text, "RT6 (len=48, type=0 [Deprecated], segleft=48");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
