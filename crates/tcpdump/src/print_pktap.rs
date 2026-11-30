// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 2000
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

//! The PKTAP header of Darwin, which wraps a packet of another link type.
//! print-pktap.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_le_u32, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::pcap::dlt::pcap_datalink_val_to_name;
use crate::print::{lookup_printer, nd_default_print};
use crate::util_print::nd_print_invalid;

/// Nothing follows the header.
const PKT_REC_NONE: u32 = 0;
/// A packet follows the header.
const PKT_REC_PACKET: u32 = 1;

/// The offsets of the fields of struct pktap_header that the original
/// reads. All are little-endian.
struct Hdr;

impl Hdr {
    const PKT_LEN: usize = 0;
    const PKT_RECTYPE: usize = 4;
    const PKT_DLT: usize = 8;
    const SIZE: u32 = 108;
}

/// Prints the link type and the length of the header for -e.
/// print-pktap.c, pktap_header_print.
fn pktap_header_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let dlt = get_le_u32(bp, Hdr::PKT_DLT)?;
    let hdrlen = get_le_u32(bp, Hdr::PKT_LEN)?;
    let dltname = pcap_datalink_val_to_name(dlt).unwrap_or("UNKNOWN");
    if ndo.qflag == 0 {
        nd_print!(ndo, "DLT {dltname} ({dlt}) len {hdrlen}")?;
    } else {
        nd_print!(ndo, "{dltname}")?;
    }
    nd_print!(ndo, ", length {length}: ")
}

/// Prints the PKTAP header and the packet after it with the printer of
/// its link type. print-pktap.c, pktap_if_print.
pub fn pktap_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let mut caplen = h.caplen;
    let mut length = h.len;
    ndo.protocol = "pktap";
    if length < Hdr::SIZE {
        nd_print!(ndo, " (packet too short, {length} < {})", Hdr::SIZE)?;
        return nd_print_invalid(ndo);
    }
    let dlt = get_le_u32(p, Hdr::PKT_DLT)?;
    let mut hdrlen = get_le_u32(p, Hdr::PKT_LEN)?;
    if hdrlen < Hdr::SIZE {
        nd_print!(ndo, " (pkt_len too small, {hdrlen} < {})", Hdr::SIZE)?;
        return nd_print_invalid(ndo);
    }
    if hdrlen > length {
        nd_print!(ndo, " (pkt_len too big, {hdrlen} > {length})")?;
        return nd_print_invalid(ndo);
    }
    tcheck_len_longjmp(p, 0, hdrlen as usize)?;
    if ndo.eflag != 0 {
        pktap_header_print(ndo, p, length)?;
    }
    length -= hdrlen;
    caplen = caplen.wrapping_sub(hdrlen);
    let packet = after(p, hdrlen as usize);
    match get_le_u32(p, Hdr::PKT_RECTYPE)? {
        PKT_REC_NONE => nd_print!(ndo, "no data")?,
        PKT_REC_PACKET => match lookup_printer(dlt) {
            Some(printer) => {
                let nhdr = PacketHeader {
                    caplen,
                    len: length,
                    ..*h
                };
                printer.print(ndo, &nhdr, packet)?;
                hdrlen = hdrlen.wrapping_add(ndo.ll_hdr_len);
            }
            None => {
                if ndo.eflag == 0 {
                    pktap_header_print(ndo, p, length + hdrlen)?;
                }
                if ndo.suppress_default_print == 0 {
                    nd_default_print(ndo, packet, caplen)?;
                }
            }
        },
        _ => {}
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_struct_size, module_constants, read};

    fn print(data: &[u8], eflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.eflag = eflag;
            let len = u32::try_from(data.len()).expect("length");
            let h = PacketHeader {
                caplen: len,
                len,
                ..PacketHeader::default()
            };
            result = pktap_if_print(&mut ndo, &h, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// A header of 108 bytes with `hdrlen`, `rectype` and `dlt`.
    fn header(hdrlen: u32, rectype: u32, dlt: u32) -> Vec<u8> {
        let mut data = hdrlen.to_le_bytes().to_vec();
        data.extend_from_slice(&rectype.to_le_bytes());
        data.extend_from_slice(&dlt.to_le_bytes());
        data.resize(Hdr::SIZE as usize, 0);
        data
    }

    #[test]
    fn constants_and_the_header_size_match_the_original() {
        let source = read("print-pktap.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_pktap.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 2);
        assert_eq!(c_struct_size(&source, "pktap_header"), Hdr::SIZE);
    }

    #[test]
    fn bad_lengths_are_invalid() {
        assert_eq!(
            print(&[0; 20], 0).0,
            " (packet too short, 20 < 108) (invalid)"
        );
        assert_eq!(
            print(&header(0, 1, 1), 0).0,
            " (pkt_len too small, 0 < 108) (invalid)"
        );
        assert_eq!(
            print(&header(200, 1, 1), 0).0,
            " (pkt_len too big, 200 > 108) (invalid)"
        );
    }

    #[test]
    fn the_header_is_shown_with_e_and_for_an_unknown_link_type() {
        assert_eq!(
            print(&header(108, 0, 1), 1).0,
            "DLT EN10MB (1) len 108, length 108: no data"
        );
        let mut data = header(108, 1, 0xfff0);
        data.extend_from_slice(&[0xab, 0xcd]);
        let out = print(&data, 0).0;
        assert!(
            out.starts_with("DLT UNKNOWN (65520) len 108, length 110: \n\t0x0000:  abcd"),
            "{out}"
        );
    }

    #[test]
    fn the_packet_goes_to_the_printer_of_its_link_type() {
        // A cut PPP frame in HDLC framing.
        let mut data = header(108, 1, 50);
        data.push(0xff);
        assert_eq!(print(&data, 0).0, " [|ppp_hdlc]");
        // A header cut by the capture stops before the printer.
        let mut data = header(110, 1, 50);
        data.push(0xff);
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let h = PacketHeader {
            caplen: 109,
            len: 120,
            ..PacketHeader::default()
        };
        let result = pktap_if_print(&mut ndo, &h, &data);
        assert!(matches!(result, Err(Stop::Truncated)));
        drop(ndo);
        assert!(out.is_empty());
    }
}
