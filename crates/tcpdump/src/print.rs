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
//
// Support for splitting captures into multiple files with a maximum
// file size:
//
// Copyright (c) 2001
//	Seth Webster <swebster@sst.ll.mit.edu>

//! The printing of one packet and the choice of the printer for a link type,
//! after print.c.

#![deny(clippy::indexing_slicing)]

use std::rc::Rc;

use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print_802_11::{
    ieee802_11_if_print, ieee802_11_radio_avs_if_print, ieee802_11_radio_if_print, prism_if_print,
};
use crate::print_802_15_4::{ieee802_15_4_if_print, ieee802_15_4_tap_if_print};
use crate::print_ap1394::ap1394_if_print;
use crate::print_arcnet::{arcnet_if_print, arcnet_linux_if_print};
use crate::print_ascii::{ascii_print, hex_and_ascii_print, hex_print};
use crate::print_atalk::ltalk_if_print;
use crate::print_atm::atm_if_print;
use crate::print_brcmtag::{brcm_tag_if_print, brcm_tag_prepend_if_print};
use crate::print_bt::bt_if_print;
use crate::print_chdlc::chdlc_if_print;
use crate::print_cip::cip_if_print;
use crate::print_dsa::{dsa_if_print, edsa_if_print};
use crate::print_enc::enc_if_print;
use crate::print_ether::{ether_if_print, netanalyzer_if_print, netanalyzer_transparent_if_print};
use crate::print_fddi::fddi_if_print;
use crate::print_fr::{fr_if_print, mfr_if_print};
use crate::print_ipfc::ipfc_if_print;
use crate::print_ipnet::ipnet_if_print;
use crate::print_ipoib::ipoib_if_print;
use crate::print_juniper::{
    juniper_atm1_if_print, juniper_atm2_if_print, juniper_chdlc_if_print, juniper_es_if_print,
    juniper_ether_if_print, juniper_frelay_if_print, juniper_ggsn_if_print, juniper_mfr_if_print,
    juniper_mlfr_if_print, juniper_mlppp_if_print, juniper_monitor_if_print, juniper_ppp_if_print,
    juniper_pppoe_atm_if_print, juniper_pppoe_if_print, juniper_services_if_print,
};
use crate::print_nflog::nflog_if_print;
use crate::print_null::null_if_print;
use crate::print_pflog::pflog_if_print;
use crate::print_pktap::pktap_if_print;
use crate::print_ppi::ppi_if_print;
use crate::print_ppp::{ppp_bsdos_if_print, ppp_hdlc_if_print, ppp_if_print};
use crate::print_pppoe::pppoe_if_print;
use crate::print_raw::raw_if_print;
use crate::print_sl::{sl_bsdos_if_print, sl_if_print};
use crate::print_sll::{sll_if_print, sll2_if_print};
use crate::print_sunatm::sunatm_if_print;
use crate::print_symantec::symantec_if_print;
use crate::print_token::token_if_print;
use crate::print_unsupported::unsupported_if_print;
use crate::print_usb::{usb_linux_48_byte_if_print, usb_linux_64_byte_if_print};
use crate::print_vsock::vsock_if_print;
use crate::util_print::{nd_print_trunc, ts_print};

/// The largest snapshot length that a packet header may give, from
/// netdissect.h.
pub const MAXIMUM_SNAPLEN: u32 = 262_144;

/// `DLT_USER2`, which Apple used for the PKTAP header. print.c,
/// lookup_printer.
const DLT_USER2: u32 = 149;
const DLT_PKTAP: u32 = 258;

/// The printers of the original by `DLT_` value, `printers[]` in print.c.
/// A name is in the table when dlt.h of libpcap defines its `DLT_` value,
/// with the value for Linux. maint/if_printers.py writes the table, and a
/// test compares it with the sources.
pub const IF_PRINTERS: &[(u32, &str)] = &[
    (0, "null_if_print"),                      // DLT_NULL
    (1, "ether_if_print"),                     // DLT_EN10MB
    (6, "token_if_print"),                     // DLT_IEEE802
    (7, "arcnet_if_print"),                    // DLT_ARCNET
    (8, "sl_if_print"),                        // DLT_SLIP
    (9, "ppp_if_print"),                       // DLT_PPP
    (10, "fddi_if_print"),                     // DLT_FDDI
    (11, "atm_if_print"),                      // DLT_ATM_RFC1483
    (12, "raw_if_print"),                      // DLT_RAW
    (15, "sl_bsdos_if_print"),                 // DLT_SLIP_BSDOS
    (16, "ppp_bsdos_if_print"),                // DLT_PPP_BSDOS
    (19, "cip_if_print"),                      // DLT_ATM_CLIP
    (50, "ppp_hdlc_if_print"),                 // DLT_PPP_SERIAL
    (51, "pppoe_if_print"),                    // DLT_PPP_ETHER
    (99, "symantec_if_print"),                 // DLT_SYMANTEC_FIREWALL
    (104, "chdlc_if_print"),                   // DLT_C_HDLC
    (105, "ieee802_11_if_print"),              // DLT_IEEE802_11
    (107, "fr_if_print"),                      // DLT_FRELAY
    (108, "null_if_print"),                    // DLT_LOOP
    (109, "enc_if_print"),                     // DLT_ENC
    (112, "chdlc_if_print"),                   // DLT_HDLC
    (113, "sll_if_print"),                     // DLT_LINUX_SLL
    (114, "ltalk_if_print"),                   // DLT_LTALK
    (117, "pflog_if_print"),                   // DLT_PFLOG
    (119, "prism_if_print"),                   // DLT_PRISM_HEADER
    (122, "ipfc_if_print"),                    // DLT_IP_OVER_FC
    (123, "sunatm_if_print"),                  // DLT_SUNATM
    (127, "ieee802_11_radio_if_print"),        // DLT_IEEE802_11_RADIO
    (129, "arcnet_linux_if_print"),            // DLT_ARCNET_LINUX
    (130, "juniper_mlppp_if_print"),           // DLT_JUNIPER_MLPPP
    (131, "juniper_mlfr_if_print"),            // DLT_JUNIPER_MLFR
    (132, "juniper_es_if_print"),              // DLT_JUNIPER_ES
    (133, "juniper_ggsn_if_print"),            // DLT_JUNIPER_GGSN
    (134, "juniper_mfr_if_print"),             // DLT_JUNIPER_MFR
    (135, "juniper_atm2_if_print"),            // DLT_JUNIPER_ATM2
    (136, "juniper_services_if_print"),        // DLT_JUNIPER_SERVICES
    (137, "juniper_atm1_if_print"),            // DLT_JUNIPER_ATM1
    (138, "ap1394_if_print"),                  // DLT_APPLE_IP_OVER_IEEE1394
    (163, "ieee802_11_radio_avs_if_print"),    // DLT_IEEE802_11_RADIO_AVS
    (164, "juniper_monitor_if_print"),         // DLT_JUNIPER_MONITOR
    (166, "ppp_if_print"),                     // DLT_PPP_PPPD
    (167, "juniper_pppoe_if_print"),           // DLT_JUNIPER_PPPOE
    (168, "juniper_pppoe_atm_if_print"),       // DLT_JUNIPER_PPPOE_ATM
    (178, "juniper_ether_if_print"),           // DLT_JUNIPER_ETHER
    (179, "juniper_ppp_if_print"),             // DLT_JUNIPER_PPP
    (180, "juniper_frelay_if_print"),          // DLT_JUNIPER_FRELAY
    (181, "juniper_chdlc_if_print"),           // DLT_JUNIPER_CHDLC
    (182, "mfr_if_print"),                     // DLT_MFR
    (189, "usb_linux_48_byte_if_print"),       // DLT_USB_LINUX
    (192, "ppi_if_print"),                     // DLT_PPI
    (195, "ieee802_15_4_if_print"),            // DLT_IEEE802_15_4
    (201, "bt_if_print"),                      // DLT_BLUETOOTH_HCI_H4_WITH_PHDR
    (220, "usb_linux_64_byte_if_print"),       // DLT_USB_LINUX_MMAPPED
    (226, "ipnet_if_print"),                   // DLT_IPNET
    (228, "raw_if_print"),                     // DLT_IPV4
    (229, "raw_if_print"),                     // DLT_IPV6
    (230, "ieee802_15_4_if_print"),            // DLT_IEEE802_15_4_NOFCS
    (239, "nflog_if_print"),                   // DLT_NFLOG
    (240, "netanalyzer_if_print"),             // DLT_NETANALYZER
    (241, "netanalyzer_transparent_if_print"), // DLT_NETANALYZER_TRANSPARENT
    (242, "ipoib_if_print"),                   // DLT_IPOIB
    (258, "pktap_if_print"),                   // DLT_PKTAP
    (271, "vsock_if_print"),                   // DLT_VSOCK
    (276, "sll2_if_print"),                    // DLT_LINUX_SLL2
    (281, "brcm_tag_if_print"),                // DLT_DSA_TAG_BRCM
    (282, "brcm_tag_prepend_if_print"),        // DLT_DSA_TAG_BRCM_PREPEND
    (283, "ieee802_15_4_tap_if_print"),        // DLT_IEEE802_15_4_TAP
    (284, "dsa_if_print"),                     // DLT_DSA_TAG_DSA
    (285, "edsa_if_print"),                    // DLT_DSA_TAG_EDSA
];

/// A printer for the link-layer header and what it contains.
pub type IfPrintFn = fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult;

/// The printers of the table that the port has, by name.
const PORTED: &[(&str, IfPrintFn)] = &[
    ("arcnet_if_print", arcnet_if_print),
    ("arcnet_linux_if_print", arcnet_linux_if_print),
    ("atm_if_print", atm_if_print),
    ("ltalk_if_print", ltalk_if_print),
    ("brcm_tag_if_print", brcm_tag_if_print),
    ("brcm_tag_prepend_if_print", brcm_tag_prepend_if_print),
    ("chdlc_if_print", chdlc_if_print),
    ("cip_if_print", cip_if_print),
    ("dsa_if_print", dsa_if_print),
    ("edsa_if_print", edsa_if_print),
    ("ether_if_print", ether_if_print),
    ("fr_if_print", fr_if_print),
    ("ieee802_11_if_print", ieee802_11_if_print),
    (
        "ieee802_11_radio_avs_if_print",
        ieee802_11_radio_avs_if_print,
    ),
    ("ieee802_11_radio_if_print", ieee802_11_radio_if_print),
    ("prism_if_print", prism_if_print),
    ("ieee802_15_4_if_print", ieee802_15_4_if_print),
    ("ieee802_15_4_tap_if_print", ieee802_15_4_tap_if_print),
    ("ipnet_if_print", ipnet_if_print),
    ("ipoib_if_print", ipoib_if_print),
    ("juniper_atm1_if_print", juniper_atm1_if_print),
    ("juniper_atm2_if_print", juniper_atm2_if_print),
    ("juniper_chdlc_if_print", juniper_chdlc_if_print),
    ("juniper_es_if_print", juniper_es_if_print),
    ("juniper_ether_if_print", juniper_ether_if_print),
    ("juniper_frelay_if_print", juniper_frelay_if_print),
    ("juniper_ggsn_if_print", juniper_ggsn_if_print),
    ("juniper_mfr_if_print", juniper_mfr_if_print),
    ("juniper_mlfr_if_print", juniper_mlfr_if_print),
    ("juniper_mlppp_if_print", juniper_mlppp_if_print),
    ("juniper_monitor_if_print", juniper_monitor_if_print),
    ("juniper_ppp_if_print", juniper_ppp_if_print),
    ("juniper_pppoe_if_print", juniper_pppoe_if_print),
    ("juniper_pppoe_atm_if_print", juniper_pppoe_atm_if_print),
    ("juniper_services_if_print", juniper_services_if_print),
    ("mfr_if_print", mfr_if_print),
    ("netanalyzer_if_print", netanalyzer_if_print),
    (
        "netanalyzer_transparent_if_print",
        netanalyzer_transparent_if_print,
    ),
    ("nflog_if_print", nflog_if_print),
    ("ap1394_if_print", ap1394_if_print),
    ("symantec_if_print", symantec_if_print),
    ("ipfc_if_print", ipfc_if_print),
    ("enc_if_print", enc_if_print),
    ("null_if_print", null_if_print),
    ("pktap_if_print", pktap_if_print),
    ("ppp_bsdos_if_print", ppp_bsdos_if_print),
    ("ppp_hdlc_if_print", ppp_hdlc_if_print),
    ("ppp_if_print", ppp_if_print),
    ("pppoe_if_print", pppoe_if_print),
    ("raw_if_print", raw_if_print),
    ("sl_bsdos_if_print", sl_bsdos_if_print),
    ("sl_if_print", sl_if_print),
    ("sll_if_print", sll_if_print),
    ("sll2_if_print", sll2_if_print),
    ("sunatm_if_print", sunatm_if_print),
    ("vsock_if_print", vsock_if_print),
    ("token_if_print", token_if_print),
    ("fddi_if_print", fddi_if_print),
    ("ppi_if_print", ppi_if_print),
    ("bt_if_print", bt_if_print),
    ("pflog_if_print", pflog_if_print),
    ("usb_linux_48_byte_if_print", usb_linux_48_byte_if_print),
    ("usb_linux_64_byte_if_print", usb_linux_64_byte_if_print),
];

/// The printer that `get_if_printer` chose.
#[derive(Clone, Copy)]
pub enum IfPrinter {
    Ported(IfPrintFn),
    /// A printer of the original that the port does not have yet.
    Missing(&'static str),
}

impl IfPrinter {
    pub(crate) fn print(self, ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
        match self {
            IfPrinter::Ported(f) => f(ndo, h, p),
            IfPrinter::Missing(name) => not_implemented(ndo, name),
        }
    }
}

/// Prints the line of a printer that the port does not have yet. The
/// original never prints it, so a test that needs the printer fails.
pub fn not_implemented(ndo: &mut Netdissect, name: &str) -> PrintResult {
    nd_print!(ndo, "** Not implemented: {name}")
}

/// Prints bytes that no printer knows as a dump. print.c, ndo_default_print.
pub fn nd_default_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    hex_and_ascii_print(ndo, "\n\t", p, length)
}

/// print.c, lookup_printer.
pub(crate) fn lookup_printer(dlt: u32) -> Option<IfPrinter> {
    let by_dlt = |dlt| IF_PRINTERS.iter().find(|(d, _)| *d == dlt);
    // Files written on OS X Mavericks give DLT_USER2 for PKTAP.
    let found = by_dlt(dlt).or_else(|| {
        if dlt == DLT_USER2 {
            by_dlt(DLT_PKTAP)
        } else {
            None
        }
    });
    let &(_, name) = found?;
    Some(match PORTED.iter().find(|(n, _)| *n == name) {
        Some((_, f)) => IfPrinter::Ported(*f),
        None => IfPrinter::Missing(name),
    })
}

/// The printer for a link type. print.c, get_if_printer.
pub fn get_if_printer(dlt: u32) -> IfPrinter {
    lookup_printer(dlt).unwrap_or(IfPrinter::Ported(unsupported_if_print))
}

/// Lets a write error through. The dumps get no more bytes than the packet
/// has and cannot be truncated.
fn written(result: PrintResult) -> PrintResult {
    match result {
        Ok(()) | Err(Stop::Truncated) => Ok(()),
        Err(stop) => Err(stop),
    }
}

/// Prints the bad fields of a packet header. Returns whether there were any.
fn print_invalid_header(ndo: &mut Netdissect, h: &PacketHeader) -> Result<bool, Stop> {
    let mut problems = Vec::new();
    if h.caplen == 0 {
        problems.push("caplen==0".to_owned());
    }
    if h.len == 0 {
        problems.push("len==0".to_owned());
    } else if h.len < h.caplen {
        problems.push(format!("len({}) < caplen({})", h.len, h.caplen));
    }
    if h.caplen > MAXIMUM_SNAPLEN {
        problems.push(format!("caplen({}) > {MAXIMUM_SNAPLEN}", h.caplen));
    }
    if h.len > MAXIMUM_SNAPLEN {
        problems.push(format!("len({}) > {MAXIMUM_SNAPLEN}", h.len));
    }
    if problems.is_empty() {
        return Ok(false);
    }
    // The first problem follows a colon, the others a comma.
    written(nd_print!(
        ndo,
        "[Invalid header: {}]\n",
        problems.join(", ")
    ))?;
    Ok(true)
}

/// Prints one packet with its number, time stamp and dumps. `sp` is the
/// captured part of the packet. A truncated packet ends with the marker,
/// and the other stops come back. print.c, pretty_print_packet.
pub fn pretty_print_packet(
    ndo: &mut Netdissect,
    printer: IfPrinter,
    h: &PacketHeader,
    sp: &[u8],
    packets_captured: u32,
) -> PrintResult {
    let printed = print_packet(ndo, printer, h, sp, packets_captured);
    // The part printed before a stop goes out as well.
    let written = ndo.write_pending();
    printed.and(written)
}

fn print_packet(
    ndo: &mut Netdissect,
    printer: IfPrinter,
    h: &PacketHeader,
    sp: &[u8],
    packets_captured: u32,
) -> PrintResult {
    if ndo.packet_number {
        written(nd_print!(ndo, "{packets_captured:5}  "))?;
    }
    if print_invalid_header(ndo, h)? {
        return Ok(());
    }
    written(ts_print(ndo, h.ts))?;

    ndo.protocol = "";
    ndo.ll_hdr_len = 0;
    // The printers see a copy that a printer inside may reach again past
    // the data it received.
    let packet: Rc<[u8]> = Rc::from(sp);
    ndo.packet = Rc::clone(&packet);
    ndo.snapends.clear();
    match printer.print(ndo, h, &packet) {
        Ok(()) => {}
        Err(Stop::Truncated) => {
            written(nd_print_trunc(ndo))?;
            ndo.ll_hdr_len = 0;
        }
        Err(stop) => return Err(stop),
    }
    let hdrlen = ndo.ll_hdr_len;

    // The dumps without the link-layer header start after it.
    let after_header = usize::try_from(hdrlen)
        .ok()
        .and_then(|n| sp.get(n..))
        .unwrap_or_default();
    let rest = h.caplen.wrapping_sub(hdrlen);
    if ndo.big_xflag > 0 {
        if ndo.big_xflag > 1 {
            written(hex_and_ascii_print(ndo, "\n\t", sp, h.caplen))?;
        } else if h.caplen > hdrlen {
            written(hex_and_ascii_print(ndo, "\n\t", after_header, rest))?;
        }
    } else if ndo.xflag > 0 {
        if ndo.xflag > 1 {
            written(hex_print(ndo, "\n\t", sp, h.caplen))?;
        } else if h.caplen > hdrlen {
            written(hex_print(ndo, "\n\t", after_header, rest))?;
        }
    } else if ndo.aflag > 0 {
        if ndo.aflag > 1 {
            written(ascii_print(ndo, sp, h.caplen))?;
        } else if h.caplen > hdrlen {
            written(ascii_print(ndo, after_header, rest))?;
        }
    }
    written(nd_print!(ndo, "\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    fn header(caplen: u32, len: u32) -> PacketHeader {
        PacketHeader {
            ts: Timeval {
                sec: 981_173_106,
                usec: 938_066,
            },
            caplen,
            len,
        }
    }

    /// Prints a packet the way the test suite runs the original, with
    /// `-# -tttt`, and with the options that `set` gives.
    fn pretty(printer: IfPrinter, h: &PacketHeader, sp: &[u8], set: fn(&mut Netdissect)) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.packet_number = true;
        ndo.tflag = 4;
        set(&mut ndo);
        pretty_print_packet(&mut ndo, printer, h, sp, 1).expect("output");
        String::from_utf8(out).expect("text")
    }

    /// A printer of a 4-byte link-layer header.
    fn header_of_4(ndo: &mut Netdissect, _: &PacketHeader, p: &[u8]) -> PrintResult {
        ndo.protocol = "four";
        ndo.ll_hdr_len = 4;
        nd_print!(ndo, "FOUR")?;
        if p.len() < 4 {
            return Err(Stop::Truncated);
        }
        Ok(())
    }

    const STAMP: &str = "    1  2001-02-03 04:05:06.938066 ";

    #[test]
    fn bad_headers_are_listed() {
        let printed = |h| pretty(IfPrinter::Ported(header_of_4), &h, b"", |_| {});
        let bad = |s: &str| format!("    1  [Invalid header: {s}]\n");
        assert_eq!(printed(header(0, 0)), bad("caplen==0, len==0"));
        assert_eq!(printed(header(0, 10)), bad("caplen==0"));
        assert_eq!(printed(header(10, 9)), bad("len(9) < caplen(10)"));
        assert_eq!(
            printed(header(262_145, 262_145)),
            bad("caplen(262145) > 262144, len(262145) > 262144")
        );
        assert_eq!(
            printed(header(262_145, 1)),
            bad("len(1) < caplen(262145), caplen(262145) > 262144")
        );
        assert_eq!(printed(header(1, 262_145)), bad("len(262145) > 262144"));
    }

    #[test]
    fn packets_are_printed_with_their_dumps() {
        let sp = b"abcdefgh";
        let h = header(8, 100);
        let four = IfPrinter::Ported(header_of_4);
        assert_eq!(pretty(four, &h, sp, |_| {}), format!("{STAMP}FOUR\n"));
        assert_eq!(
            pretty(four, &h, sp, |ndo| ndo.big_xflag = 1),
            format!("{STAMP}FOUR\n\t0x0000:  6566 6768{:30}  efgh\n", "")
        );
        assert_eq!(
            pretty(four, &h, sp, |ndo| ndo.big_xflag = 2),
            format!(
                "{STAMP}FOUR\n\t0x0000:  6162 6364 6566 6768{:20}  abcdefgh\n",
                ""
            )
        );
        assert_eq!(
            pretty(four, &h, sp, |ndo| ndo.xflag = 1),
            format!("{STAMP}FOUR\n\t0x0000:  6566 6768\n")
        );
        assert_eq!(
            pretty(four, &h, sp, |ndo| ndo.xflag = 2),
            format!("{STAMP}FOUR\n\t0x0000:  6162 6364 6566 6768\n")
        );
        assert_eq!(
            pretty(four, &h, sp, |ndo| ndo.aflag = 1),
            format!("{STAMP}FOUR\nefgh\n")
        );
        assert_eq!(
            pretty(four, &h, sp, |ndo| ndo.aflag = 2),
            format!("{STAMP}FOUR\nabcdefgh\n")
        );
        // -X wins over -x, and -x over -A.
        assert_eq!(
            pretty(four, &h, sp, |ndo| {
                ndo.xflag = 2;
                ndo.aflag = 2;
            }),
            format!("{STAMP}FOUR\n\t0x0000:  6162 6364 6566 6768\n")
        );
        // A packet no longer than the header has nothing to dump.
        assert_eq!(
            pretty(four, &header(4, 4), b"abcd", |ndo| ndo.xflag = 1),
            format!("{STAMP}FOUR\n")
        );
    }

    #[test]
    fn a_truncated_packet_is_dumped_from_its_start() {
        let h = header(3, 3);
        assert_eq!(
            pretty(IfPrinter::Ported(header_of_4), &h, b"abc", |ndo| ndo
                .xflag =
                1),
            format!("{STAMP}FOUR [|four]\n\t0x0000:  6162 63\n")
        );
    }

    #[test]
    fn unknown_link_types_are_dumped() {
        // The layout of unsupported-link-type-160.out.
        let sp = b"\x00\x01\x02 ~\x7f";
        assert_eq!(
            pretty(get_if_printer(160), &header(6, 6), sp, |_| {}),
            format!(
                "{STAMP}UNSUPPORTED\n\t0x0000:  0001 0220 7e7f{:25}  ....~.\n",
                ""
            )
        );
    }

    #[test]
    fn every_link_type_has_a_printer() {
        for &(dlt, name) in IF_PRINTERS {
            assert!(
                matches!(get_if_printer(dlt), IfPrinter::Ported(_)),
                "{name}"
            );
        }
        // Files written on OS X Mavericks give DLT_USER2 for PKTAP.
        assert!(matches!(get_if_printer(DLT_USER2), IfPrinter::Ported(_)));
        assert!(matches!(get_if_printer(147), IfPrinter::Ported(_)));
    }

    /// Reads `printers[]` of print.c and the `DLT_` values of dlt.h, like
    /// maint/if_printers.py.
    #[test]
    fn printer_table_matches_the_sources() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dlt_h = fs::read_to_string(root.join("upstream-libpcap/pcap/dlt.h")).expect("dlt.h");
        let mut defines = BTreeMap::new();
        for line in dlt_h.lines() {
            let mut words = line.split_whitespace();
            if let (Some("#define"), Some(name), Some(value)) =
                (words.next(), words.next(), words.next())
                && name.starts_with("DLT_")
            {
                defines.insert(name, value);
            }
        }
        let resolve = |name: &str| {
            let mut name = name.to_owned();
            while let Some(value) = defines.get(name.as_str()) {
                name = (*value).to_owned();
            }
            name.parse::<u32>().expect("a number")
        };
        let print_c = fs::read_to_string(root.join("upstream/print.c")).expect("print.c");
        let table = print_c.split("printers[]").nth(1).expect("printers[]");
        let table = table.split("{ NULL").next().expect("end of the table");
        let mut rows = Vec::new();
        for entry in table.split('{') {
            let Some((entry, _)) = entry.split_once('}') else {
                continue;
            };
            let (printer, name) = entry.split_once(',').expect("two fields");
            let name = name.trim();
            if defines.contains_key(name) {
                rows.push((resolve(name), printer.trim()));
            }
        }
        rows.sort_unstable();
        assert_eq!(rows, IF_PRINTERS);
        assert_eq!(resolve("DLT_USER2"), DLT_USER2);
        assert_eq!(resolve("DLT_PKTAP"), DLT_PKTAP);
    }
}
