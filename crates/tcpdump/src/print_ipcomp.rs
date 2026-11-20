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

//! The IP Payload Compression Protocol. print-ipcomp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_be_u16;
use crate::netdissect::{Netdissect, PrintResult, nd_print};

/// The offset of the compression parameter index in struct ipcomp.
const COMP_CPI: usize = 2;

/// Prints the header of a compressed payload. The port does not
/// decompress the payload, and neither does the original.
/// print-ipcomp.c, ipcomp_print.
pub fn ipcomp_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    ndo.protocol = "ipcomp";
    let cpi = get_be_u16(bp, COMP_CPI)?;
    nd_print!(ndo, "IPComp(cpi=0x{cpi:04x})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_struct_size, read};

    fn print(data: &[u8]) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = ipcomp_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn the_header_matches_the_original() {
        let size = c_struct_size(&read("print-ipcomp.c"), "ipcomp") as usize;
        assert_eq!(size, COMP_CPI + 2);
    }

    #[test]
    fn the_index_is_printed_and_a_cut_header_stops() {
        assert_eq!(print(&[4, 0, 0x12, 0x34]).0, "IPComp(cpi=0x1234)");
        let (out, result) = print(&[4, 0, 0x12]);
        assert_eq!(out, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
