// Copyright (c) 1991, 1993, 1994, 1995, 1996, 1997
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

//! The 4-byte address family header of `DLT_NULL` and `DLT_LOOP`, after
//! print-null.c.

#![deny(clippy::indexing_slicing)]

use crate::af::*;
use crate::extract::{after, get_he_u32, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_atalk::atalk_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ipx::ipx_print;
use crate::print_isoclns::isoclns_print;
use crate::util_print::tok2str;

/// The length of the header.
const NULL_HDRLEN: u32 = 4;

/// Prints the address family and the length. print-null.c, null_hdr_print.
fn null_hdr_print(ndo: &mut Netdissect, family: u32, length: u32) -> PrintResult {
    let name = tok2str(BSD_AF_VALUES, family);
    if ndo.qflag == 0 {
        nd_print!(ndo, "AF {} ({family})", name.unwrap_or("Unknown"))?;
    } else {
        match name {
            Some(name) => nd_print!(ndo, "{name}")?,
            None => nd_print!(ndo, "Unknown AF {family}")?,
        }
    }
    nd_print!(ndo, ", length {length}: ")
}

/// The printer for `DLT_NULL` and `DLT_LOOP`. print-null.c, null_if_print.
pub fn null_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "null";
    tcheck_len_longjmp(p, 0, NULL_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(NULL_HDRLEN);
    // The family is in the byte order of the machine that wrote the file,
    // or in network order for DLT_LOOP. A value with bits in the upper
    // half is taken as swapped.
    let mut family = get_he_u32(p, 0)?;
    if family & 0xffff_0000 != 0 {
        family = family.swap_bytes();
    }
    if ndo.eflag != 0 {
        null_hdr_print(ndo, family, h.len)?;
    }
    let length = h.len.wrapping_sub(NULL_HDRLEN);
    let caplen = h.caplen.wrapping_sub(NULL_HDRLEN);
    let p = after(p, NULL_HDRLEN as usize);
    match family {
        BSD_AFNUM_INET => ip_print(ndo, p, length),
        BSD_AFNUM_INET6_BSD | BSD_AFNUM_INET6_FREEBSD | BSD_AFNUM_INET6_DARWIN => {
            ip6_print(ndo, p, length)
        }
        BSD_AFNUM_ISO => isoclns_print(ndo, p, length),
        BSD_AFNUM_APPLETALK => atalk_print(ndo, p, length),
        BSD_AFNUM_IPX => ipx_print(ndo, p, length),
        _ => {
            if ndo.eflag == 0 {
                null_hdr_print(ndo, family, length.wrapping_add(NULL_HDRLEN))?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, caplen)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_defines, read};
    use crate::util_print::nd_print_trunc;

    /// Prints a packet with the given options. Returns the output and the
    /// length of the link-layer header.
    fn print(p: &[u8], options: impl Fn(&mut Netdissect)) -> (String, u32) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        options(&mut ndo);
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: p.len() as u32,
            len: p.len() as u32,
        };
        if let Err(Stop::Truncated) = null_if_print(&mut ndo, &h, p) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        let hdrlen = ndo.ll_hdr_len;
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    #[test]
    fn header_length_matches_the_original() {
        let source = read("print-null.c");
        let defines = c_defines(&source);
        assert_eq!(defines.get("NULL_HDRLEN"), Some(&u64::from(NULL_HDRLEN)));
    }

    #[test]
    fn short_headers_are_cut() {
        assert_eq!(print(&[2, 0, 0], |_| {}), (" [|null]".into(), 0));
    }

    #[test]
    fn both_byte_orders_give_the_family() {
        // The order of the writer and the network order of DLT_LOOP. With
        // -e the IPv6 printer leaves out its name.
        let little = [24, 0, 0, 0, 0x60];
        let big = [0, 0, 0, 24, 0x60];
        for p in [little, big] {
            let (out, hdrlen) = print(&p, |ndo| ndo.eflag = 1);
            assert_eq!(out, "AF IPv6 (24), length 5:  [length 1 < 40] (invalid)");
            assert_eq!(hdrlen, 4);
        }
    }

    #[test]
    fn unknown_families_print_the_header_and_a_dump() {
        let p = [99, 0, 0, 0, 0x41];
        let dump = format!("\n\t0x0000: {:<40}  A", " 41");
        assert_eq!(
            print(&p, |_| {}).0,
            format!("AF Unknown (99), length 5: {dump}")
        );
        assert_eq!(
            print(&p, |ndo| ndo.qflag = 1).0,
            format!("Unknown AF 99, length 5: {dump}")
        );
        // With -q a known family is named alone.
        assert_eq!(
            print(&[16, 0, 0, 0], |ndo| {
                ndo.eflag = 1;
                ndo.qflag = 1;
            })
            .0,
            "Appletalk, length 4:  [|ddp 0]"
        );
    }
}
