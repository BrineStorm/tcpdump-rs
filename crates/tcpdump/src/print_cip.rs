// Marko Kiiskila carnil@cs.tut.fi
//
// Tampere University of Technology - Telecommunications Laboratory
//
// Permission to use, copy, modify and distribute this
// software and its documentation is hereby granted,
// provided that both the copyright notice and this
// permission notice appear in all copies of the software,
// derivative works or modified versions, and any portions
// thereof, that both notices appear in supporting
// documentation, and that the use of this software is
// acknowledged in any publications resulting from using
// the software.
//
// TUT ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
// CONDITION AND DISCLAIMS ANY LIABILITY OF ANY KIND FOR
// ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS
// SOFTWARE.

//! Classical IP over ATM, as Linux captures it. print-cip.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_bytes;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ip::ip_print;
use crate::print_llc::llc_print;

/// The LLC and SNAP header of RFC 1483 for routed protocols, with an
/// EtherType after it. print-cip.c, rfcllc.
const RFCLLC: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];

/// Prints a frame, which starts with an LLC header or else is an IP
/// packet. print-cip.c, cip_if_print.
pub fn cip_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let caplen = h.caplen;
    let length = h.len;
    ndo.protocol = "cip";
    if ndo.eflag != 0 {
        // There is no MAC header, so the length is all there is to print.
        nd_print!(ndo, "{length}: ")?;
    }
    let llc_hdrlen = if get_bytes(p, 0, RFCLLC.len())? == RFCLLC {
        let llc = llc_print(ndo, p, length, caplen, None, None)?;
        if !llc.printed && ndo.suppress_default_print == 0 {
            nd_default_print(ndo, p, caplen)?;
        }
        llc.len
    } else {
        ip_print(ndo, p, length)?;
        0
    };
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(llc_hdrlen);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::read;

    fn print(data: &[u8], eflag: u32) -> (String, PrintResult, u32) {
        let mut out = Vec::new();
        let result;
        let hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.eflag = eflag;
            let h = PacketHeader {
                caplen: u32::try_from(data.len()).expect("length"),
                len: 100,
                ..PacketHeader::default()
            };
            result = cip_if_print(&mut ndo, &h, data);
            hdr_len = ndo.ll_hdr_len;
        }
        (String::from_utf8(out).expect("text"), result, hdr_len)
    }

    #[test]
    fn the_llc_header_matches_the_original() {
        let source = read("print-cip.c");
        let start = source.find("rfcllc[] = {").expect("rfcllc");
        let body = source.get(start..).expect("rfcllc");
        let body = body.get(..body.find("};").expect("end")).expect("end");
        let bytes: Vec<u8> = body
            .split("0x")
            .skip(1)
            .map(|byte| u8::from_str_radix(byte.get(..2).expect("byte"), 16).expect("hex"))
            .collect();
        assert_eq!(bytes, RFCLLC);
    }

    #[test]
    fn a_frame_shorter_than_the_llc_header_stops() {
        let (out, result, _) = print(&[0xaa, 0xaa, 0x03], 1);
        assert_eq!(out, "100: ");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn the_llc_header_is_counted_in_the_link_header() {
        // SNAP with the EtherType of IPv4, and an IPv4 header of an
        // experimental protocol.
        let mut data = vec![0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00];
        data.extend_from_slice(&[0x45, 0, 0, 20, 0, 0, 0, 0, 64, 253, 0, 0]);
        data.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        let (_, result, hdr_len) = print(&data, 0);
        assert!(result.is_ok());
        assert_eq!(hdr_len, 8);
        // A packet cut in the IPv4 header stops before the count.
        let (_, _, hdr_len) = print(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00], 0);
        assert_eq!(hdr_len, 0);
        let (_, _, hdr_len) = print(&[0x45, 0, 0, 20, 0, 0], 0);
        assert_eq!(hdr_len, 0);
    }
}
