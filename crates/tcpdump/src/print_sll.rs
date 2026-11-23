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

//! The Linux "cooked" capture headers of `DLT_LINUX_SLL` and
//! `DLT_LINUX_SLL2`, after print-sll.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_etheraddr_string, ieee8021q_tci_string};
use crate::ethertype::{ETHERTYPE_8021Q, MAX_ETHERNET_LENGTH_VAL};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_802_11::ieee802_11_radio_print;
use crate::print_ether::{ETHERTYPE_VALUES, ethertype_print};
use crate::print_ipx::ipx_print;
use crate::print_llc::llc_print;
use crate::util_print::{nd_print_trunc, tok2str};

/// The length of the SLL header.
const SLL_HDR_LEN: u32 = 16;
/// The offsets of the fields of `struct sll_header`.
const SLL_PKTTYPE: usize = 0;
const SLL_HATYPE: usize = 2;
const SLL_HALEN: usize = 4;
const SLL_ADDR: usize = 6;
const SLL_PROTOCOL: usize = 14;

/// The length of the SLL2 header.
const SLL2_HDR_LEN: u32 = 20;
/// The offsets of the fields of `struct sll2_header`.
const SLL2_PROTOCOL: usize = 0;
const SLL2_IF_INDEX: usize = 4;
const SLL2_HATYPE: usize = 8;
const SLL2_PKTTYPE: usize = 10;
const SLL2_HALEN: usize = 11;
const SLL2_ADDR: usize = 12;

/// The packet types of the field `sll_pkttype`.
pub const LINUX_SLL_HOST: u16 = 0;
pub const LINUX_SLL_BROADCAST: u16 = 1;
pub const LINUX_SLL_MULTICAST: u16 = 2;
pub const LINUX_SLL_OTHERHOST: u16 = 3;
pub const LINUX_SLL_OUTGOING: u16 = 4;

/// The values of `sll_protocol` that are not Ethernet types.
pub const LINUX_SLL_P_802_3: u16 = 0x0001;
pub const LINUX_SLL_P_802_2: u16 = 0x0004;

/// `ARPHRD_IEEE80211_RADIOTAP`, the address type of frames with a radiotap
/// header.
const ARPHRD_IEEE80211_RADIOTAP: u16 = 803;

/// print-sll.c, sll_pkttype_values.
pub const SLL_PKTTYPE_VALUES: &[(u16, &str)] = &[
    (LINUX_SLL_HOST, "In"),
    (LINUX_SLL_BROADCAST, "B"),
    (LINUX_SLL_MULTICAST, "M"),
    (LINUX_SLL_OTHERHOST, "P"),
    (LINUX_SLL_OUTGOING, "Out"),
];

/// The name of a packet type.
fn pkttype_name(pkttype: u16) -> &'static str {
    tok2str(SLL_PKTTYPE_VALUES, pkttype).unwrap_or("?")
}

/// The part of the header that sll_print and sll2_print share, the
/// link-layer address, the protocol and the length.
fn address_and_protocol_print(
    ndo: &mut Netdissect,
    halen: u16,
    header: &[u8],
    addr: usize,
    ether_type: u16,
    length: u32,
) -> PrintResult {
    // Only an address of 6 bytes is printed, as Ethernet.
    if usize::from(halen) == MAC_ADDR_LEN {
        let text = get_etheraddr_string(ndo, header, addr)?;
        nd_print!(ndo, "{text} ")?;
    }
    if ndo.qflag != 0 {
        return Ok(());
    }
    if ether_type <= MAX_ETHERNET_LENGTH_VAL {
        match ether_type {
            LINUX_SLL_P_802_3 => nd_print!(ndo, "802.3")?,
            LINUX_SLL_P_802_2 => nd_print!(ndo, "802.2")?,
            _ => nd_print!(ndo, "ethertype Unknown (0x{ether_type:04x})")?,
        }
    } else {
        let name = tok2str(ETHERTYPE_VALUES, ether_type).unwrap_or("Unknown");
        nd_print!(ndo, "ethertype {name} (0x{ether_type:04x})")?;
    }
    nd_print!(ndo, ", length {length}: ")
}

/// Prints the SLL header. print-sll.c, sll_print.
fn sll_print(ndo: &mut Netdissect, header: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "sll";
    let name = pkttype_name(get_be_u16(header, SLL_PKTTYPE)?);
    nd_print!(ndo, "{name:>3} ")?;
    let halen = get_be_u16(header, SLL_HALEN)?;
    let ether_type = if ndo.qflag == 0 {
        get_be_u16(header, SLL_PROTOCOL)?
    } else {
        0
    };
    address_and_protocol_print(ndo, halen, header, SLL_ADDR, ether_type, length)
}

/// Prints the SLL2 header. print-sll.c, sll2_print.
fn sll2_print(ndo: &mut Netdissect, header: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "sll2";
    let if_index = get_be_u32(header, SLL2_IF_INDEX)?;
    nd_print!(ndo, "ifindex {if_index} ")?;
    let halen = u16::from(get_u8(header, SLL2_HALEN)?);
    let ether_type = if ndo.qflag == 0 {
        get_be_u16(header, SLL2_PROTOCOL)?
    } else {
        0
    };
    address_and_protocol_print(ndo, halen, header, SLL2_ADDR, ether_type, length)
}

/// The printer for `DLT_LINUX_SLL`. print-sll.c, sll_if_print.
pub fn sll_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "sll";
    tcheck_len(p, 0, SLL_HDR_LEN as usize)?;
    if ndo.eflag != 0 {
        sll_print(ndo, p, h.len)?;
    }
    let hatype = get_be_u16(p, SLL_HATYPE)?;
    let ether_type = get_be_u16(p, SLL_PROTOCOL)?;
    cooked_payload_print(ndo, h, p, SLL_HDR_LEN, hatype, ether_type, sll_print)
}

/// The printer for `DLT_LINUX_SLL2`. print-sll.c, sll2_if_print.
pub fn sll2_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "sll2";
    tcheck_len(p, 0, SLL2_HDR_LEN as usize)?;
    // The interface of the index on the machine that reads the file, as in
    // the original built with net/if.h. The port has "?" on Windows too.
    let if_index = get_be_u32(p, SLL2_IF_INDEX)?;
    let ifname = (ndo.interface_name)(if_index).map_or_else(
        || "?".to_owned(),
        |name| String::from_utf8_lossy(&name).into_owned(),
    );
    nd_print!(ndo, "{ifname:<5} ")?;
    let name = pkttype_name(u16::from(get_u8(p, SLL2_PKTTYPE)?));
    nd_print!(ndo, "{name:<3} ")?;
    if ndo.eflag != 0 {
        sll2_print(ndo, p, h.len)?;
    }
    let hatype = get_be_u16(p, SLL2_HATYPE)?;
    let ether_type = get_be_u16(p, SLL2_PROTOCOL)?;
    cooked_payload_print(ndo, h, p, SLL2_HDR_LEN, hatype, ether_type, sll2_print)
}

/// Prints what follows a cooked header of `header_len` bytes, which
/// `header_print` prints. The second half of sll_if_print and
/// sll2_if_print in print-sll.c, which differ only in the header.
fn cooked_payload_print(
    ndo: &mut Netdissect,
    h: &PacketHeader,
    header: &[u8],
    header_len: u32,
    hatype: u16,
    mut ether_type: u16,
    header_print: fn(&mut Netdissect, &[u8], u32) -> PrintResult,
) -> PrintResult {
    let mut length = h.len.wrapping_sub(header_len);
    let mut caplen = h.caplen.wrapping_sub(header_len);
    let mut p = after(header, header_len as usize);
    let mut hdrlen = header_len;

    if hatype == ARPHRD_IEEE80211_RADIOTAP {
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(header_len);
        let radio_len = ieee802_11_radio_print(ndo, p, length, caplen)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(radio_len);
        return Ok(());
    }

    loop {
        if ether_type <= MAX_ETHERNET_LENGTH_VAL {
            let mut known = true;
            match ether_type {
                LINUX_SLL_P_802_3 => ipx_print(ndo, p, length)?,
                LINUX_SLL_P_802_2 => {
                    let llc = llc_print(ndo, p, length, caplen, None, None)?;
                    // The length of an LLC header that no printer followed
                    // is left out, print-sll.c goes to `unknown` then.
                    if llc.printed {
                        hdrlen = hdrlen.wrapping_add(llc.len);
                    } else {
                        known = false;
                    }
                }
                _ => known = false,
            }
            if !known && ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, caplen)?;
            }
        } else if ether_type == ETHERTYPE_8021Q {
            // A VLAN tag, followed by the type of what it contains.
            if caplen < 4 {
                ndo.protocol = "vlan";
                nd_print_trunc(ndo)?;
                ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen.wrapping_add(caplen));
                return Ok(());
            }
            if ndo.eflag != 0 {
                let tag = get_be_u16(p, 0)?;
                nd_print!(ndo, "{}, ", ieee8021q_tci_string(tag))?;
            }
            ether_type = get_be_u16(p, 2)?;
            if ether_type <= MAX_ETHERNET_LENGTH_VAL {
                ether_type = LINUX_SLL_P_802_2;
            }
            if ndo.qflag == 0 {
                let name = tok2str(ETHERTYPE_VALUES, ether_type).unwrap_or("Unknown");
                nd_print!(ndo, "ethertype {name}, ")?;
            }
            p = after(p, 4);
            length = length.wrapping_sub(4);
            caplen = caplen.wrapping_sub(4);
            hdrlen = hdrlen.wrapping_add(4);
            continue;
        } else if !ethertype_print(ndo, ether_type, p, length, caplen, None, None)? {
            // An unknown type gets the header, unless -e printed it, and a
            // dump of the rest.
            if ndo.eflag == 0 {
                header_print(ndo, header, length.wrapping_add(header_len))?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, caplen)?;
            }
        }
        break;
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    /// Prints a packet with `printer` and the given options. Returns the
    /// output and the length of the link-layer headers.
    fn print(
        printer: fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult,
        p: &[u8],
        options: impl Fn(&mut Netdissect),
    ) -> (String, u32) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        options(&mut ndo);
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: p.len() as u32,
            len: p.len() as u32,
        };
        if let Err(Stop::Truncated) = printer(&mut ndo, &h, p) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        let hdrlen = ndo.ll_hdr_len;
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    /// An SLL header of an outgoing packet from 00:01:02:03:04:05 with
    /// the given protocol, followed by `payload`.
    fn sll(protocol: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0, 4, 0, 1, 0, 6, 0, 1, 2, 3, 4, 5, 0, 0];
        p.extend_from_slice(&protocol.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    /// An SLL2 header of a broadcast packet on interface 3 with the given
    /// protocol, followed by `payload`.
    fn sll2(protocol: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = protocol.to_be_bytes().to_vec();
        p.extend_from_slice(&[0, 0, 0, 0, 0, 3, 0, 1, 1, 6, 0, 1, 2, 3, 4, 5, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn constants_and_table_match_the_original() {
        let source = read("print-sll.c");
        let mut expected = c_defines(&source);
        expected.retain(|name, _| name.starts_with("LINUX_SLL"));
        assert_eq!(expected.len(), 7);
        let mut ported = rust_constants(include_str!("print_sll.rs"));
        ported.retain(|name, _| name.starts_with("LINUX_SLL"));
        assert_eq!(ported, expected);
        let defines = c_defines(&source);
        let lengths = [("SLL_HDR_LEN", SLL_HDR_LEN), ("SLL2_HDR_LEN", SLL2_HDR_LEN)];
        for (name, value) in lengths {
            assert_eq!(defines.get(name), Some(&u64::from(value)), "{name}");
        }
        let table = c_table_values(&source, "sll_pkttype_values", &defines);
        assert_eq!(values(SLL_PKTTYPE_VALUES), table);
    }

    #[test]
    fn short_headers_are_cut() {
        let p = sll(0x0800, &[]);
        assert_eq!(print(sll_if_print, &p[..15], |_| {}), (" [|sll]".into(), 0));
        let p = sll2(0x0800, &[]);
        assert_eq!(
            print(sll2_if_print, &p[..19], |_| {}),
            (" [|sll2]".into(), 0)
        );
    }

    #[test]
    fn unknown_types_print_the_header_and_a_dump() {
        let dump = format!("\n\t0x0000: {:<40}  ..", " abcd");
        let (out, hdrlen) = print(sll_if_print, &sll(0x88b5, &[0xab, 0xcd]), |_| {});
        assert_eq!(
            out,
            format!("Out 00:01:02:03:04:05 ethertype Unknown (0x88b5), length 18: {dump}")
        );
        assert_eq!(hdrlen, 16);
        // With -e the header comes first, with -q without the protocol.
        let (out, _) = print(sll_if_print, &sll(0x88b5, &[0xab, 0xcd]), |ndo| {
            ndo.eflag = 1;
            ndo.qflag = 1;
        });
        assert_eq!(out, format!("Out 00:01:02:03:04:05 {dump}"));
        let (out, hdrlen) = print(sll2_if_print, &sll2(0x88b5, &[0xab, 0xcd]), |_| {});
        assert_eq!(
            out,
            format!(
                "?     B   ifindex 3 00:01:02:03:04:05 ethertype Unknown (0x88b5), length 22: {dump}"
            )
        );
        assert_eq!(hdrlen, 20);
        // The name of the interface comes from the machine that reads the
        // file, padded to five places.
        let (out, _) = print(sll2_if_print, &sll2(0x88b5, &[0xab, 0xcd]), |ndo| {
            ndo.interface_name = |index| (index == 3).then(|| b"eth0".to_vec());
        });
        assert!(out.starts_with("eth0  B   ifindex 3 "), "{out}");
    }

    #[test]
    fn non_ethernet_protocols() {
        let (out, _) = print(sll_if_print, &sll(0x0001, &[]), |ndo| ndo.eflag = 1);
        assert_eq!(out, "Out 00:01:02:03:04:05 802.3, length 16:  [|ipx]");
        // An unknown protocol is dumped without the header.
        let (out, hdrlen) = print(sll_if_print, &sll(0x0005, &[0x41]), |_| {});
        assert_eq!(out, format!("\n\t0x0000: {:<40}  A", " 41"));
        assert_eq!(hdrlen, 16);
        let (out, _) = print(sll_if_print, &sll(0x0005, &[]), |ndo| ndo.eflag = 1);
        assert_eq!(
            out,
            "Out 00:01:02:03:04:05 ethertype Unknown (0x0005), length 16: "
        );
    }

    #[test]
    fn llc_frames_add_their_header_when_printed() {
        // An XID frame is printed in full and ends the frame.
        let (out, hdrlen) = print(sll_if_print, &sll(0x0004, &[0x04, 0x04, 0xbf]), |_| {});
        assert_eq!(out, "SNA Unnumbered, xid, Flags [Poll], length 3");
        assert_eq!(hdrlen, 19);
        // A frame with unknown SAPs is dumped from the LLC header.
        let (out, hdrlen) = print(sll_if_print, &sll(0x0004, &[0x20, 0x30, 0x03]), |_| {});
        assert_eq!(
            out,
            format!(
                "Unknown SSAP 0x30 > Unknown DSAP 0x20 Unnumbered, ui, Flags [Command], length 3\
                 \n\t0x0000: {:<40}  .0.",
                " 2030 03"
            )
        );
        assert_eq!(hdrlen, 16);
    }

    #[test]
    fn vlan_tags_name_the_inner_type() {
        // VLAN 5 with priority 1 around an 802.3 length, which means LLC.
        // The type 802.2 stands in for the length and has no name.
        let p = sll(0x8100, &[0x20, 0x05, 0x00, 0x03, 0x04, 0x04, 0xbf]);
        let (out, hdrlen) = print(sll_if_print, &p, |ndo| ndo.eflag = 1);
        assert_eq!(
            out,
            "Out 00:01:02:03:04:05 ethertype 802.1Q (0x8100), length 23: vlan 5, p 1, \
             ethertype Unknown, LLC, dsap SNA (0x04) Individual, ssap SNA (0x04) Command, \
             ctrl 0xbf: Unnumbered, xid, Flags [Poll], length 3"
        );
        assert_eq!(hdrlen, 23);
        // A cut tag gets the marker and counts what is there.
        let (out, hdrlen) = print(sll_if_print, &sll(0x8100, &[0x20, 0x05, 0x00]), |_| {});
        assert_eq!(out, " [|vlan]");
        assert_eq!(hdrlen, 19);
    }

    #[test]
    fn radiotap_goes_to_its_printer() {
        let mut p = sll(0x0019, &[0]);
        p[2..4].copy_from_slice(&803u16.to_be_bytes());
        let (out, hdrlen) = print(sll_if_print, &p, |_| {});
        // One byte is too short for the radiotap header.
        assert_eq!(out, " [|802.11_radio]");
        assert_eq!(hdrlen, 17);
    }
}
