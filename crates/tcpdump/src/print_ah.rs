// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994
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

//! IPsec Authentication Header, RFC 4302. print-ah.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, Stop, nd_print};
use crate::util_print::nd_print_protocol_caps;

/// The fixed part of the header up to the ICV. ah.h, struct ah.
const AH_FIXED_LEN: usize = 12;

/// Prints the header at `bp` and returns its length, which the payload
/// follows. print-ah.c, ah_print.
pub fn ah_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<u32, Stop> {
    ndo.protocol = "ah";
    nd_print_protocol_caps(ndo)?;
    // The payload length counts 4-byte words minus 2, RFC 4302 2.2.
    let ah_len = get_u8(bp, 1)?;
    let ah_hdr_len = (u32::from(ah_len) + 2) * 4;
    nd_print!(ndo, "(")?;
    if ndo.vflag != 0 {
        nd_print!(ndo, "length={ah_len}({ah_hdr_len}-bytes),")?;
    }
    let reserved = get_be_u16(bp, 2)?;
    if reserved != 0 {
        nd_print!(ndo, "reserved=0x{reserved:x}[MustBeZero],")?;
    }
    let spi = get_be_u32(bp, 4)?;
    nd_print!(ndo, "spi=0x{spi:08x},")?;
    let seq = get_be_u32(bp, 8)?;
    nd_print!(ndo, "seq=0x{seq:x},")?;
    nd_print!(ndo, "icv=0x")?;
    for at in AH_FIXED_LEN..ah_hdr_len as usize {
        let byte = get_u8(bp, at)?;
        nd_print!(ndo, "{byte:02x}")?;
    }
    nd_print!(ndo, "): ")?;
    Ok(ah_hdr_len)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn print(data: &[u8], vflag: u32) -> (String, Result<u32, Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = ah_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn the_header_and_the_icv() {
        let header = [
            6, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x2a, 0xde, 0xad, 0xbe, 0xef,
        ];
        let (text, result) = print(&header, 0);
        assert_eq!(text, "AH(spi=0x00000100,seq=0x2a,icv=0xdeadbeef): ");
        assert!(matches!(result, Ok(16)));
        let (text, _) = print(&header, 1);
        assert_eq!(
            text,
            "AH(length=2(16-bytes),spi=0x00000100,seq=0x2a,icv=0xdeadbeef): "
        );
    }

    #[test]
    fn a_short_length_still_prints_the_fixed_part() {
        let header = [6, 0, 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 2];
        let (text, result) = print(&header, 1);
        assert_eq!(
            text,
            "AH(length=0(8-bytes),reserved=0x1234[MustBeZero],spi=0x00000001,seq=0x2,icv=0x): "
        );
        assert!(matches!(result, Ok(8)));
    }

    #[test]
    fn a_cut_icv_stops_the_packet() {
        let (text, result) = print(&[6, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0xab], 0);
        assert_eq!(text, "AH(spi=0x00000001,seq=0x2,icv=0xab");
        assert!(matches!(result, Err(Stop::Truncated)));
        for end in 0..12 {
            let header = [6, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
            assert!(matches!(print(&header[..end], 1).1, Err(Stop::Truncated)));
        }
    }
}
