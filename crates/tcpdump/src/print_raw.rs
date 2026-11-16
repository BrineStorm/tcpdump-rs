// Copyright (c) 1996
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

//! The link type without a header, `DLT_RAW`, `DLT_IPV4` and `DLT_IPV6`,
//! after print-raw.c.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print_ip::ipn_print;

/// The printer for a raw IPv4 or IPv6 packet. print-raw.c, raw_if_print.
pub fn raw_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "raw";
    if ndo.eflag != 0 {
        nd_print!(ndo, "ip: ")?;
    }
    ipn_print(ndo, p, h.len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::pcap::Timeval;
    use crate::util_print::nd_print_trunc;

    fn print(p: &[u8], eflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.eflag = eflag;
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: p.len() as u32,
            len: p.len() as u32,
        };
        if let Err(Stop::Truncated) = raw_if_print(&mut ndo, &h, p) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        assert_eq!(ndo.ll_hdr_len, 0);
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn the_version_chooses_the_printer() {
        assert_eq!(print(&[], 0), "truncated-ip 0");
        assert_eq!(print(&[0x50], 1), "ip: unknown ip 5");
        // A short IPv4 header is reported by the IP printer.
        assert_eq!(print(&[0x45, 0], 0), "IP  [length 2 < 20] (invalid)");
    }
}
