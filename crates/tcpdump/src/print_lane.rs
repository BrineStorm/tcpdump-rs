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

//! The LAN Emulation of ATM. print-lane.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print_ether::ether_encap_print;
use crate::util_print::tok2str_or_else;

// The offsets in struct lane_controlhdr.
const LEC_HEADER: usize = 0;
const LEC_PROTO: usize = 2;
const LEC_VERS: usize = 3;
const LEC_OPCODE: usize = 4;

/// The size of the LE header in front of an Ethernet frame.
const LE_HEADER_LEN: u32 = 2;

const LECOP2STR: &[(u16, &str)] = &[
    (0x0001, "configure request"),
    (0x0101, "configure response"),
    (0x0002, "join request"),
    (0x0102, "join response"),
    (0x0003, "ready query"),
    (0x0103, "ready indication"),
    (0x0004, "register request"),
    (0x0104, "register response"),
    (0x0005, "unregister request"),
    (0x0105, "unregister response"),
    (0x0006, "ARP request"),
    (0x0106, "ARP response"),
    (0x0007, "flush request"),
    (0x0107, "flush response"),
    (0x0008, "NARP request"),
    (0x0009, "topology request"),
];

/// print-lane.c, lane_hdr_print.
fn lane_hdr_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    nd_print!(ndo, "lecid:{:x} ", get_be_u16(bp, 0)?)
}

/// Prints an LE control frame or an Ethernet frame after its LE header.
/// print-lane.c, lane_print.
pub fn lane_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> PrintResult {
    ndo.protocol = "lane";
    if get_be_u16(p, LEC_HEADER)? == 0xff00 {
        let opcode = get_be_u16(p, LEC_OPCODE)?;
        let op = tok2str_or_else(LECOP2STR, opcode, |v| format!("opcode-#{v}"));
        return nd_print!(
            ndo,
            "lec: proto {:x} vers {:x} {op}",
            get_u8(p, LEC_PROTO)?,
            get_u8(p, LEC_VERS)?
        );
    }
    tcheck_len_longjmp(p, 0, LE_HEADER_LEN as usize)?;
    // The frame after the LE header is taken for Ethernet.
    ether_encap_print(
        ndo,
        after(p, LE_HEADER_LEN as usize),
        length.wrapping_sub(LE_HEADER_LEN),
        caplen.wrapping_sub(LE_HEADER_LEN),
        Some((lane_hdr_print, p)),
    )?;
    Ok(())
}
