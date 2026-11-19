// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996,
//	1997, 2000, 2011, 2012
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
//
// Copyright (c) 2011, 2016, Oracle and/or its affiliates. All rights reserved.

//! IP over InfiniBand (IPoIB). print-ipoib.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ether::{ETHERTYPE_VALUES, ethertype_print};
use crate::util_print::{nd_print_protocol_caps, nd_print_trunc, tok2str};

const IPOIB_HDRLEN: u32 = 44;
/// The offset of the Ethernet type in the header.
const ETHER_TYPE: usize = 40;

/// print-ipoib.c, ipoib_hdr_print.
fn ipoib_hdr_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let ether_type = get_be_u16(bp, ETHER_TYPE)?;
    let name = tok2str(ETHERTYPE_VALUES, ether_type).unwrap_or("Unknown");
    if ndo.qflag == 0 {
        nd_print!(ndo, ", ethertype {name} (0x{ether_type:04x})")?;
    } else {
        nd_print!(ndo, ", ethertype {name}")?;
    }
    nd_print!(ndo, ", length {length}: ")
}

/// The printer for `DLT_IPOIB`. print-ipoib.c, ipoib_if_print and
/// ipoib_print, which is never called with an encapsulating header.
pub fn ipoib_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ipoib";
    let (length, caplen) = (h.len, h.caplen);
    if caplen < IPOIB_HDRLEN {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return Ok(());
    }
    if length < IPOIB_HDRLEN {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(length);
        return Ok(());
    }
    if ndo.eflag != 0 {
        nd_print_protocol_caps(ndo)?;
        ipoib_hdr_print(ndo, p, length)?;
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(IPOIB_HDRLEN);
    let ether_type = get_be_u16(p, ETHER_TYPE)?;
    let payload = after(p, IPOIB_HDRLEN as usize);
    let caplen = caplen - IPOIB_HDRLEN;
    if !ethertype_print(
        ndo,
        ether_type,
        payload,
        length - IPOIB_HDRLEN,
        caplen,
        None,
        None,
    )? {
        // An unknown type is dumped raw.
        if ndo.eflag == 0 {
            ipoib_hdr_print(ndo, p, length)?;
        }
        if ndo.suppress_default_print == 0 {
            nd_default_print(ndo, payload, caplen)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, module_constants, read};

    fn print(data: &[u8], len: u32, eflag: u32) -> (String, PrintResult, u32) {
        let mut out = Vec::new();
        let result;
        let hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.eflag = eflag;
            let h = PacketHeader {
                caplen: data.len() as u32,
                len,
                ..PacketHeader::default()
            };
            result = ipoib_if_print(&mut ndo, &h, data);
            hdr_len = ndo.ll_hdr_len;
        }
        (String::from_utf8(out).expect("text"), result, hdr_len)
    }

    fn header(ether_type: u16) -> Vec<u8> {
        let mut data = vec![0; 40];
        data.extend(ether_type.to_be_bytes());
        data.extend([0, 0]);
        data
    }

    #[test]
    fn constants_match_the_original() {
        let source = read("print-ipoib.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_ipoib.rs"));
        assert_eq!(constants.len(), 2);
        assert_eq!(defines.get("IPOIB_HDRLEN"), Some(&u64::from(IPOIB_HDRLEN)));
    }

    #[test]
    fn unknown_types_are_dumped() {
        let mut data = header(0x1234);
        data.push(0xab);
        let (text, result, hdr_len) = print(&data, 45, 0);
        assert!(result.is_ok());
        assert_eq!(hdr_len, 44);
        assert!(
            text.starts_with(", ethertype Unknown (0x1234), length 45: \n\t0x0000:  ab "),
            "{text}"
        );
        let (text, _, _) = print(&data, 45, 1);
        assert!(
            text.starts_with("IPOIB, ethertype Unknown (0x1234), length 45: \n\t0x0000:  ab "),
            "{text}"
        );
    }

    #[test]
    fn short_frames() {
        let data = header(0x0800);
        let (text, result, hdr_len) = print(&data[..43], 50, 1);
        assert!(result.is_ok());
        assert_eq!((text.as_str(), hdr_len), (" [|ipoib]", 43));
        let (text, _, hdr_len) = print(&data, 40, 1);
        assert_eq!((text.as_str(), hdr_len), (" [|ipoib]", 40));
    }
}
