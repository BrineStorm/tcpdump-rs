// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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

//! The tags of the Marvell Distributed Switch Architecture, with or without
//! an Ethernet type before them. print-dsa.c.
//!
//! The tag sits between the addresses and the type of an Ethernet frame. Its
//! four bytes have the mode, the device, the port, the VLAN and a few
//! bits whose meaning depends on the mode. The EDSA tag puts a
//! programmable Ethernet type and two reserved bytes before them.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print_ether::{ETHERTYPE_VALUES, ether_switch_tag_print};
use crate::util_print::tok2str;

const DSA_LEN: u32 = 4;
const EDSA_LEN: u32 = 8;

const DSA_MODE_TO_CPU: u8 = 0x0;
const DSA_MODE_FROM_CPU: u8 = 0x1;
const DSA_MODE_TO_SNIFFER: u8 = 0x2;
const DSA_MODE_FORWARD: u8 = 0x3;

const DSA_MODE_VALUES: &[(u8, &str)] = &[
    (DSA_MODE_TO_CPU, "To CPU"),
    (DSA_MODE_FROM_CPU, "From CPU"),
    (DSA_MODE_TO_SNIFFER, "To Sniffer"),
    (DSA_MODE_FORWARD, "Forward"),
];

const DSA_CODE_VALUES: &[(u8, &str)] = &[
    (0x0, "BPDU (MGMT) Trap"),
    (0x1, "Frame2Reg"),
    (0x2, "IGMP/MLD Trap"),
    (0x3, "Policy Trap"),
    (0x4, "ARP Mirror"),
    (0x5, "Policy Mirror"),
];

/// The fields of a DSA tag, the TOK macros of print-dsa.c.
struct Tag {
    mode: u8,
    tagged: bool,
    dev: u8,
    port: u8,
    /// The trunk bit of Forward and the Rx_Sniff bit of To_Sniffer, the
    /// same bit.
    trunk: bool,
    cfi: bool,
    pri: u8,
    vid: u16,
    code: u8,
}

impl Tag {
    fn read(p: &[u8]) -> Result<Tag, Stop> {
        let b0 = get_u8(p, 0)?;
        let b1 = get_u8(p, 1)?;
        let b2 = get_u8(p, 2)?;
        let b3 = get_u8(p, 3)?;
        Ok(Tag {
            mode: (b0 & 0xc0) >> 6,
            tagged: b0 & 0x20 != 0,
            dev: b0 & 0x1f,
            port: (b1 & 0xf8) >> 3,
            trunk: b1 & 0x04 != 0,
            cfi: b1 & 0x01 != 0,
            pri: (b2 & 0xe0) >> 5,
            vid: (u16::from(b2 & 0x0f) << 8) | u16::from(b3),
            code: (((b1 & 0x06) >> 1) << 1) | ((b2 & 0x10) >> 4),
        })
    }
}

/// print-dsa.c, tag_common_print.
fn tag_common_print(ndo: &mut Netdissect, p: &[u8]) -> PrintResult {
    let tag = Tag::read(p)?;
    let (dev, port) = (tag.dev, tag.port);
    if ndo.eflag != 0 {
        let mode = tok2str(DSA_MODE_VALUES, tag.mode).unwrap_or("unknown");
        nd_print!(ndo, "mode {mode}, ")?;
        match tag.mode {
            DSA_MODE_FORWARD => {
                let kind = if tag.trunk { "trunk" } else { "port" };
                nd_print!(ndo, "dev {dev}, {kind} {port}, ")?;
            }
            DSA_MODE_FROM_CPU => nd_print!(ndo, "target dev {dev}, port {port}, ")?,
            DSA_MODE_TO_CPU => {
                nd_print!(ndo, "source dev {dev}, port {port}, ")?;
                let code = tok2str(DSA_CODE_VALUES, tag.code).unwrap_or("reserved");
                nd_print!(ndo, "code {code}, ")?;
            }
            _ => {
                nd_print!(ndo, "source dev {dev}, port {port}, ")?;
                let sniff = if tag.trunk { "ingress" } else { "egress" };
                nd_print!(ndo, "{sniff} sniff, ")?;
            }
        }
        let tagged = if tag.tagged { "tagged" } else { "untagged" };
        nd_print!(ndo, "{tagged}, ")?;
        if tag.cfi {
            nd_print!(ndo, "CFI, ")?;
        }
        nd_print!(ndo, "VID {}, FPri {}, ", tag.vid, tag.pri)
    } else {
        match tag.mode {
            DSA_MODE_FORWARD => {
                let kind = if tag.trunk { "trunk" } else { "port" };
                nd_print!(ndo, "Forward {kind} {dev}.{port}, ")?;
            }
            DSA_MODE_FROM_CPU => nd_print!(ndo, "CPU > port {dev}.{port}, ")?,
            DSA_MODE_TO_CPU => nd_print!(ndo, "port {dev}.{port} > CPU, ")?,
            _ => {
                let sniff = if tag.trunk { "Rx" } else { "Tx" };
                nd_print!(ndo, "port {dev}.{port} > {sniff} Sniffer, ")?;
            }
        }
        let tagged = if tag.tagged { 't' } else { 'u' };
        nd_print!(ndo, "VLAN {}{tagged}, ", tag.vid)
    }
}

/// print-dsa.c, dsa_tag_print.
fn dsa_tag_print(ndo: &mut Netdissect, p: &[u8]) -> PrintResult {
    if ndo.eflag != 0 {
        nd_print!(ndo, "Marvell DSA ")?;
    } else {
        nd_print!(ndo, "DSA ")?;
    }
    tag_common_print(ndo, p)
}

/// print-dsa.c, edsa_tag_print.
fn edsa_tag_print(ndo: &mut Netdissect, p: &[u8]) -> PrintResult {
    let edsa_etype = get_be_u16(p, 0)?;
    if ndo.eflag != 0 {
        let name = tok2str(ETHERTYPE_VALUES, edsa_etype).unwrap_or("Unknown");
        nd_print!(ndo, "Marvell EDSA ethertype 0x{edsa_etype:04x} ({name}), ")?;
        nd_print!(ndo, "rsvd {} {}, ", get_u8(p, 2)?, get_u8(p, 3)?)?;
    } else {
        nd_print!(ndo, "EDSA 0x{edsa_etype:04x}, ")?;
    }
    tag_common_print(ndo, p.get(4..).unwrap_or_default())
}

/// The printer for `DLT_DSA_TAG_DSA`. print-dsa.c, dsa_if_print.
pub fn dsa_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "dsa";
    let hdrlen = ether_switch_tag_print(ndo, p, h.len, h.caplen, (dsa_tag_print, DSA_LEN))?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// The printer for `DLT_DSA_TAG_EDSA`. print-dsa.c, edsa_if_print.
pub fn edsa_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "edsa";
    let hdrlen = ether_switch_tag_print(ndo, p, h.len, h.caplen, (edsa_tag_print, EDSA_LEN))?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_constants, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints a frame with a switch tag `tag` and a type without a printer,
    /// with `-e` when `eflag`, through `if_print`.
    fn print(
        if_print: fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult,
        tag: &[u8],
        eflag: bool,
    ) -> String {
        let mut frame = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2];
        frame.extend_from_slice(tag);
        frame.extend([0x12, 0x34]);
        print_frame(if_print, &frame, eflag)
    }

    fn print_frame(
        if_print: fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult,
        frame: &[u8],
        eflag: bool,
    ) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.eflag = u32::from(eflag);
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: frame.len() as u32,
            len: frame.len() as u32,
        };
        if let Err(Stop::Truncated) = if_print(&mut ndo, &h, frame) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    const ADDRESSES: &str = "00:00:00:00:00:02 > 00:00:00:00:00:01, ";
    const UNKNOWN: &str = "ethertype Unknown (0x1234)";

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-dsa.c");
        let defines = c_constants(&[&source]);
        for (name, value) in [
            ("DSA_LEN", DSA_LEN.into()),
            ("EDSA_LEN", EDSA_LEN.into()),
            ("DSA_MODE_TO_CPU", u64::from(DSA_MODE_TO_CPU)),
            ("DSA_MODE_FROM_CPU", DSA_MODE_FROM_CPU.into()),
            ("DSA_MODE_TO_SNIFFER", DSA_MODE_TO_SNIFFER.into()),
            ("DSA_MODE_FORWARD", DSA_MODE_FORWARD.into()),
        ] {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(DSA_MODE_VALUES),
            c_table_values(&source, "dsa_mode_values", &defines)
        );
        assert_eq!(
            values(DSA_CODE_VALUES),
            c_table_values(&source, "dsa_code_values", &defines)
        );
    }

    #[test]
    fn forward_tags() {
        // Device 3, port 5, trunk, CFI, priority 6 and VLAN 2571.
        let tag = [0xe3, 0x2d, 0xda, 0x0b];
        assert_eq!(
            print(dsa_if_print, &tag, false),
            format!("DSA Forward trunk 3.5, VLAN 2571t, {ADDRESSES}{UNKNOWN}, length 18: ")
        );
        assert_eq!(
            print(dsa_if_print, &tag, true),
            format!(
                "{ADDRESSES}Marvell DSA mode Forward, dev 3, trunk 5, tagged, CFI, VID 2571, \
                 FPri 6, {UNKNOWN}, length 18: "
            )
        );
        assert_eq!(
            print(dsa_if_print, &[0xc0, 0x08, 0, 0], false),
            format!("DSA Forward port 0.1, VLAN 0u, {ADDRESSES}{UNKNOWN}, length 18: ")
        );
    }

    #[test]
    fn cpu_and_sniffer_tags() {
        let cases: [([u8; 4], &str, &str); 5] = [
            (
                [0x01, 0x14, 0, 0],
                "port 1.2 > CPU",
                "mode To CPU, source dev 1, port 2, code ARP Mirror",
            ),
            (
                [0x01, 0x16, 0x10, 0],
                "port 1.2 > CPU",
                "mode To CPU, source dev 1, port 2, code reserved",
            ),
            (
                [0x42, 0x08, 0, 0],
                "CPU > port 2.1",
                "mode From CPU, target dev 2, port 1",
            ),
            (
                [0x84, 0x3c, 0, 0],
                "port 4.7 > Rx Sniffer",
                "mode To Sniffer, source dev 4, port 7, ingress sniff",
            ),
            (
                [0x84, 0x38, 0, 0],
                "port 4.7 > Tx Sniffer",
                "mode To Sniffer, source dev 4, port 7, egress sniff",
            ),
        ];
        for (tag, short, long) in cases {
            assert_eq!(
                print(dsa_if_print, &tag, false),
                format!("DSA {short}, VLAN 0u, {ADDRESSES}{UNKNOWN}, length 18: ")
            );
            assert_eq!(
                print(dsa_if_print, &tag, true),
                format!(
                    "{ADDRESSES}Marvell DSA {long}, untagged, VID 0, FPri 0, \
                     {UNKNOWN}, length 18: "
                )
            );
        }
    }

    #[test]
    fn edsa_tags() {
        let tag = [0x08, 0x00, 1, 2, 0xc0, 0, 0, 0];
        assert_eq!(
            print(edsa_if_print, &tag, false),
            format!("EDSA 0x0800, Forward port 0.0, VLAN 0u, {ADDRESSES}{UNKNOWN}, length 22: ")
        );
        assert_eq!(
            print(edsa_if_print, &[0xda, 0xda, 0, 0, 0xc0, 0, 0, 0], true),
            format!(
                "{ADDRESSES}Marvell EDSA ethertype 0xdada (Unknown), rsvd 0 0, mode Forward, \
                 dev 0, port 0, untagged, VID 0, FPri 0, {UNKNOWN}, length 22: "
            )
        );
        assert!(
            print(edsa_if_print, &tag, true)
                .contains("Marvell EDSA ethertype 0x0800 (IPv4), rsvd 1 2, ")
        );
    }

    #[test]
    fn short_frames_are_truncated() {
        assert_eq!(print_frame(dsa_if_print, &[0; 17], false), " [|dsa]");
        assert_eq!(print_frame(edsa_if_print, &[0; 21], true), " [|edsa]");
    }
}
