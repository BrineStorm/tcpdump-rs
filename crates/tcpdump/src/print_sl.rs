// Copyright (c) 1989, 1990, 1991, 1993, 1994, 1995, 1996, 1997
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

//! SLIP and compressed SLIP with the pseudo link-layer header of BPF.
//! print-sl.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;

/// The length of the pseudo link-layer header.
const SLIP_HDRLEN: u32 = 16;

const SLX_DIR: usize = 0;
const SLX_CHDR: usize = 1;

const SLIPDIR_IN: u8 = 0;
const SLIPDIR_OUT: u8 = 1;

// slcompress.h.
const TYPE_IP: u8 = 0x40;
const TYPE_UNCOMPRESSED_TCP: u8 = 0x70;
const TYPE_COMPRESSED_TCP: u8 = 0x80;

const NEW_C: u8 = 0x40;
const NEW_I: u8 = 0x20;
const NEW_S: u8 = 0x08;
const NEW_A: u8 = 0x04;
const NEW_W: u8 = 0x02;
const NEW_U: u8 = 0x01;

const SPECIAL_I: u8 = NEW_S | NEW_W | NEW_U;
const SPECIAL_D: u8 = NEW_S | NEW_A | NEW_W | NEW_U;
const SPECIALS_MASK: u8 = NEW_S | NEW_A | NEW_W | NEW_U;

/// The connections that compressed packets refer to, the statics
/// `lastlen` and `lastconn` of print-sl.c, kept for the whole run.
pub(crate) struct SlipState {
    /// The data length of the last packet of each connection, by
    /// direction.
    lastlen: [[u32; 256]; 2],
    lastconn: u8,
}

impl SlipState {
    pub(crate) fn new() -> Self {
        SlipState {
            lastlen: [[0; 256]; 2],
            lastconn: 255,
        }
    }

    fn lastlen(&self, dir: u8) -> u32 {
        self.lastlen
            .get(usize::from(dir))
            .and_then(|lens| lens.get(usize::from(self.lastconn)))
            .copied()
            .unwrap_or(0)
    }

    fn set_lastlen(&mut self, dir: u8, len: u32) {
        let conn = usize::from(self.lastconn);
        if let Some(last) = self
            .lastlen
            .get_mut(usize::from(dir))
            .and_then(|lens| lens.get_mut(conn))
        {
            *last = len;
        }
    }
}

/// The printer for `DLT_SLIP`. print-sl.c, sl_if_print.
pub fn sl_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "slip";
    tcheck_len_longjmp(p, 0, SLIP_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(SLIP_HDRLEN);
    let length = h.len.wrapping_sub(SLIP_HDRLEN);
    let ip = after(p, SLIP_HDRLEN as usize);
    if ndo.eflag != 0 {
        sliplink_print(ndo, p, ip, length)?;
    }
    match get_u8(ip, 0)? >> 4 {
        4 => ip_print(ndo, ip, length),
        6 => ip6_print(ndo, ip, length),
        version => nd_print!(ndo, "ip v{version}"),
    }
}

/// The printer for `DLT_SLIP_BSDOS`, whose header the original never
/// prints. print-sl.c, sl_bsdos_if_print.
pub fn sl_bsdos_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "slip_bsdos";
    tcheck_len_longjmp(p, 0, SLIP_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(SLIP_HDRLEN);
    let length = h.len.wrapping_sub(SLIP_HDRLEN);
    ip_print(ndo, after(p, SLIP_HDRLEN as usize), length)
}

/// Prints the direction and the type of the packet from the header `p`,
/// with the IP header `ip` after it. print-sl.c, sliplink_print.
fn sliplink_print(ndo: &mut Netdissect, p: &[u8], ip: &[u8], length: u32) -> PrintResult {
    let dir = get_u8(p, SLX_DIR)?;
    // A bogus direction gives no table of lengths.
    let known = match dir {
        SLIPDIR_IN => {
            nd_print!(ndo, "I ")?;
            true
        }
        SLIPDIR_OUT => {
            nd_print!(ndo, "O ")?;
            true
        }
        _ => {
            nd_print!(ndo, "Invalid direction {dir} ")?;
            false
        }
    };
    let chdr = get_u8(p, SLX_CHDR)?;
    match chdr & 0xf0 {
        TYPE_IP => nd_print!(ndo, "ip {}: ", length.wrapping_add(SLIP_HDRLEN))?,
        TYPE_UNCOMPRESSED_TCP => {
            // The connection number replaces the protocol of the IP header
            // copy that starts at SLX_CHDR.
            let conn = get_u8(p, SLX_CHDR + 9)?;
            ndo.sl.lastconn = conn;
            nd_print!(ndo, "utcp {conn}: ")?;
            if known {
                let data = length.wrapping_sub(tcp_ip_header_len(ip)?);
                ndo.sl.set_lastlen(dir, data);
            }
        }
        _ if !known => {}
        _ if chdr & TYPE_COMPRESSED_TCP != 0 => {
            compressed_sl_print(ndo, after(p, SLX_CHDR), ip, length, dir)?;
            nd_print!(ndo, ": ")?;
        }
        _ => nd_print!(ndo, "slip-{chdr}!: ")?,
    }
    Ok(())
}

/// The length in bytes of the IP header `ip` and the TCP header after it,
/// which the original checks are captured. print-sl.c, sliplink_print.
fn tcp_ip_header_len(ip: &[u8]) -> Result<u32, Stop> {
    tcheck_len_longjmp(ip, 0, 20)?;
    let ip_words = usize::from(get_u8(ip, 0)? & 0x0f);
    let tcp = ip_words * 4;
    tcheck_len_longjmp(ip, tcp, 20)?;
    let tcp_words = get_u8(ip, tcp + 12)? >> 4;
    Ok((u32::from(get_u8(ip, 0)? & 0x0f) + u32::from(tcp_words)) << 2)
}

/// Prints a changed field, one byte, or two after a zero byte, and
/// returns the offset after it. print-sl.c, print_sl_change.
fn print_sl_change(
    ndo: &mut Netdissect,
    name: &str,
    chdr: &[u8],
    cp: usize,
) -> Result<usize, Stop> {
    let (value, next) = match get_u8(chdr, cp)? {
        0 => (get_be_u16(chdr, cp + 1)?, cp + 3),
        // The C code leaves the pointer on a nonzero byte, so the next
        // field reads it again.
        value => (u16::from(value), cp),
    };
    nd_print!(ndo, " {name}{value}")?;
    Ok(next)
}

/// Prints the change of the window, which is signed in its two-byte form.
/// print-sl.c, print_sl_winchange.
fn print_sl_winchange(ndo: &mut Netdissect, chdr: &[u8], cp: usize) -> Result<usize, Stop> {
    let (value, next) = match get_u8(chdr, cp)? {
        0 => (get_be_u16(chdr, cp + 1)? as i16, cp + 3),
        // The same as in print_sl_change.
        value => (i16::from(value), cp),
    };
    if value >= 0 {
        nd_print!(ndo, " W+{value}")?;
    } else {
        nd_print!(ndo, " W{value}")?;
    }
    Ok(next)
}

/// Prints the compressed TCP header `chdr` of a packet in the direction
/// `dir`. print-sl.c, compressed_sl_print.
fn compressed_sl_print(
    ndo: &mut Netdissect,
    chdr: &[u8],
    ip: &[u8],
    length: u32,
    dir: u8,
) -> PrintResult {
    let flags = get_u8(chdr, 0)?;
    let mut cp = 1;
    if flags & NEW_C != 0 {
        let conn = get_u8(chdr, cp)?;
        ndo.sl.lastconn = conn;
        cp += 1;
        nd_print!(ndo, "ctcp {conn}")?;
    } else {
        nd_print!(ndo, "ctcp *")?;
    }
    // The TCP checksum.
    cp += 2;
    match flags & SPECIALS_MASK {
        SPECIAL_I => {
            let last = ndo.sl.lastlen(dir);
            nd_print!(ndo, " *SA+{last}")?;
        }
        SPECIAL_D => {
            let last = ndo.sl.lastlen(dir);
            nd_print!(ndo, " *S+{last}")?;
        }
        _ => {
            if flags & NEW_U != 0 {
                cp = print_sl_change(ndo, "U=", chdr, cp)?;
            }
            if flags & NEW_W != 0 {
                cp = print_sl_winchange(ndo, chdr, cp)?;
            }
            if flags & NEW_A != 0 {
                cp = print_sl_change(ndo, "A+", chdr, cp)?;
            }
            if flags & NEW_S != 0 {
                cp = print_sl_change(ndo, "S+", chdr, cp)?;
            }
        }
    }
    if flags & NEW_I != 0 {
        cp = print_sl_change(ndo, "I+", chdr, cp)?;
    }
    // The data length is what the uncompressed headers leave of the
    // packet, the compressed header takes `cp` bytes.
    let data = length.wrapping_sub(tcp_ip_header_len(ip)?);
    ndo.sl.set_lastlen(dir, data);
    nd_print!(ndo, " {data} ({cp})")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_constants, module_constants, read};
    use crate::util_print::nd_print_trunc;

    /// Prints the packets one after another with one state, a line each,
    /// with `-e` or without. Returns the output and the link-layer header
    /// length of the last packet.
    fn print_all(
        printer: crate::print::IfPrintFn,
        packets: &[Vec<u8>],
        eflag: u32,
    ) -> (String, u32) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.eflag = eflag;
        for p in packets {
            ndo.ll_hdr_len = 0;
            let h = PacketHeader {
                ts: Timeval { sec: 0, usec: 0 },
                caplen: p.len() as u32,
                len: p.len() as u32,
            };
            if let Err(Stop::Truncated) = printer(&mut ndo, &h, p) {
                nd_print_trunc(&mut ndo).expect("output");
            }
            nd_print!(ndo, "\n").expect("output");
        }
        let hdrlen = ndo.ll_hdr_len;
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    /// A packet with the pseudo header `head` and an IP header of version
    /// 3, which the printer names without decoding it. The IP and TCP
    /// headers are 20 bytes each, `data` bytes follow them.
    fn packet(head: &[u8], data: usize) -> Vec<u8> {
        let mut p = head.to_vec();
        p.resize(16, 0);
        p.push(0x35);
        p.resize(16 + 20 + 12, 0);
        p.push(0x50);
        p.resize(16 + 40 + data, 0);
        p
    }

    #[test]
    fn constants_match_the_original() {
        let source = read("print-sl.c");
        let header = read("slcompress.h");
        let defines = c_constants(&[&header, &source]);
        let constants = module_constants(include_str!("print_sl.rs"));
        assert_eq!(constants.len(), 14);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (name, value) in [
            ("SPECIAL_I", SPECIAL_I),
            ("SPECIAL_D", SPECIAL_D),
            ("SPECIALS_MASK", SPECIALS_MASK),
        ] {
            assert_eq!(defines.get(name), Some(&u64::from(value)), "{name}");
        }
    }

    #[test]
    fn the_header_is_printed_with_e() {
        let p = packet(&[0, TYPE_IP], 0);
        assert_eq!(
            print_all(sl_if_print, std::slice::from_ref(&p), 0),
            ("ip v3\n".into(), 16)
        );
        assert_eq!(print_all(sl_if_print, &[p], 1).0, "I ip 56: ip v3\n");
        let unknown = packet(&[1, 0x10], 0);
        assert_eq!(
            print_all(sl_if_print, &[unknown], 1).0,
            "O slip-16!: ip v3\n"
        );
    }

    #[test]
    fn a_bad_direction_stops_the_header() {
        let utcp = packet(&[7, TYPE_UNCOMPRESSED_TCP, 0, 0, 0, 0, 0, 0, 0, 0, 3], 0);
        let ctcp = packet(&[2, TYPE_COMPRESSED_TCP | SPECIAL_I], 0);
        let unknown = packet(&[255, 0x10], 0);
        assert_eq!(
            print_all(sl_if_print, &[utcp, ctcp, unknown], 1).0,
            "Invalid direction 7 utcp 3: ip v3\n\
             Invalid direction 2 ip v3\n\
             Invalid direction 255 ip v3\n"
        );
    }

    #[test]
    fn compressed_packets_use_the_last_lengths() {
        let packets = [
            // Connection 5 outbound with 10 bytes of data.
            packet(&[1, TYPE_UNCOMPRESSED_TCP, 0, 0, 0, 0, 0, 0, 0, 0, 5], 10),
            // The same connection, then a new one, then the other direction.
            packet(&[1, TYPE_COMPRESSED_TCP | SPECIAL_I], 20),
            packet(&[1, TYPE_COMPRESSED_TCP | NEW_C | SPECIAL_D, 5], 30),
            packet(&[0, TYPE_COMPRESSED_TCP | SPECIAL_I], 1),
        ];
        assert_eq!(
            print_all(sl_if_print, &packets, 1).0,
            "O utcp 5: ip v3\n\
             O ctcp * *SA+10 20 (3): ip v3\n\
             O ctcp 5 *S+20 30 (4): ip v3\n\
             I ctcp * *SA+0 1 (3): ip v3\n"
        );
    }

    #[test]
    /// A zero byte starts a two-byte change. A nonzero byte is the change,
    /// and print-sl.c reads it again for the next field.
    fn a_one_byte_change_is_read_again_by_the_next_field() {
        let long = TYPE_COMPRESSED_TCP | NEW_I | NEW_A | NEW_W | NEW_U;
        let short = TYPE_COMPRESSED_TCP | NEW_S | NEW_W;
        let packets = [
            packet(&[0, long, 0, 0, 0, 0x12, 0x34, 0, 0xff, 0xfe, 7, 1], 0),
            packet(&[0, short, 0, 0, 5, 0, 1, 0], 0),
            packet(&[0, short, 0, 0, 0, 0x7f, 0xff, 0x80], 0),
        ];
        assert_eq!(
            print_all(sl_if_print, &packets, 1).0,
            "I ctcp * U=4660 W-2 A+7 I+7 0 (9): ip v3\n\
             I ctcp * W+5 S+5 0 (3): ip v3\n\
             I ctcp * W+32767 S+128 0 (6): ip v3\n"
        );
    }

    #[test]
    fn damaged_packets_are_cut() {
        let full = packet(&[0, TYPE_COMPRESSED_TCP | SPECIAL_I], 0);
        let packets = [
            // The pseudo header, the IP version, the IP and TCP headers.
            full[..15].to_vec(),
            full[..16].to_vec(),
            full[..35].to_vec(),
            full[..55].to_vec(),
        ];
        assert_eq!(
            print_all(sl_if_print, &packets, 1).0,
            " [|slip]\n\
             I ctcp * *SA+0 [|slip]\n\
             I ctcp * *SA+0 [|slip]\n\
             I ctcp * *SA+0 [|slip]\n"
        );
        // Without -e only the IP version is read.
        let (out, hdrlen) = print_all(sl_if_print, &[full[..16].to_vec()], 0);
        assert_eq!((out.as_str(), hdrlen), (" [|slip]\n", 16));
    }

    #[test]
    fn the_bsdos_header_is_skipped() {
        let (out, hdrlen) = print_all(sl_bsdos_if_print, &[vec![0; 15]], 1);
        assert_eq!((out.as_str(), hdrlen), (" [|slip_bsdos]\n", 0));
    }
}
