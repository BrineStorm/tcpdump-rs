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

//! Ethernet, after print-ether.c.
//!
//! The lengths are `u32` with the wrapping arithmetic of `u_int` in the
//! original. Bytes are read only through the checked functions of
//! `extract`.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_etheraddr_string, ieee8021q_tci_string};
use crate::ethertype::*;
use crate::extract::{after, get_be_u16, tcheck_len_longjmp};
use crate::netdissect::{
    Cmp, Invalid, LladdrInfo, MAC_ADDR_LEN, Netdissect, PrintResult, Stop, nd_icheckmsg_u, nd_print,
};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_aoe::aoe_print;
use crate::print_arista::arista_ethertype_print;
use crate::print_arp::arp_print;
use crate::print_atalk::{aarp_print, atalk_print};
use crate::print_calm_fast::calm_fast_print;
use crate::print_cfm::cfm_print;
use crate::print_decnet::decnet_print;
use crate::print_eap::eapol_print;
use crate::print_geonet::geonet_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ipx::ipx_print;
use crate::print_isoclns::isoclns_print;
use crate::print_llc::llc_print;
use crate::print_lldp::lldp_print;
use crate::print_loopback::loopback_print;
use crate::print_macsec::{Macsec, macsec_print};
use crate::print_mpcp::mpcp_print;
use crate::print_mpls::mpls_print;
use crate::print_msnlb::msnlb_print;
use crate::print_nsh::nsh_print;
use crate::print_ppp::ppp_print;
use crate::print_pppoe::pppoe_print;
use crate::print_ptp::ptp_print;
use crate::print_realtek::rtl_print;
use crate::print_slow::slow_print;
use crate::print_tipc::tipc_print;
use crate::util_print::{nd_print_invalid, nd_print_trunc, tok2str};

/// The length of an Ethernet header.
const ETHER_HDRLEN: u32 = 14;

/// The offset of the source address, after the destination address.
const ETHER_SRC: usize = MAC_ADDR_LEN;

/// Names of the Ethernet types. maint/ethertypes.py names writes the table.
pub const ETHERTYPE_VALUES: &[(u16, &str)] = &[
    (ETHERTYPE_IP, "IPv4"),
    (ETHERTYPE_MPLS, "MPLS unicast"),
    (ETHERTYPE_MPLS_MULTI, "MPLS multicast"),
    (ETHERTYPE_IPV6, "IPv6"),
    (ETHERTYPE_8021Q, "802.1Q"),
    (ETHERTYPE_8021Q9100, "802.1Q-9100"),
    (ETHERTYPE_8021QinQ, "802.1Q-QinQ"),
    (ETHERTYPE_8021Q9200, "802.1Q-9200"),
    (ETHERTYPE_MACSEC, "802.1AE MACsec"),
    (ETHERTYPE_VMAN, "VMAN"),
    (ETHERTYPE_PUP, "PUP"),
    (ETHERTYPE_ARP, "ARP"),
    (ETHERTYPE_REVARP, "Reverse ARP"),
    (ETHERTYPE_NS, "NS"),
    (ETHERTYPE_SPRITE, "Sprite"),
    (ETHERTYPE_TRAIL, "Trail"),
    (ETHERTYPE_MOPDL, "MOP DL"),
    (ETHERTYPE_MOPRC, "MOP RC"),
    (ETHERTYPE_DN, "DN"),
    (ETHERTYPE_LAT, "LAT"),
    (ETHERTYPE_SCA, "SCA"),
    (ETHERTYPE_TEB, "TEB"),
    (ETHERTYPE_LANBRIDGE, "Lanbridge"),
    (ETHERTYPE_DECDNS, "DEC DNS"),
    (ETHERTYPE_DECDTS, "DEC DTS"),
    (ETHERTYPE_VEXP, "VEXP"),
    (ETHERTYPE_VPROD, "VPROD"),
    (ETHERTYPE_ATALK, "Appletalk"),
    (ETHERTYPE_AARP, "Appletalk ARP"),
    (ETHERTYPE_IPX, "IPX"),
    (ETHERTYPE_PPP, "PPP"),
    (ETHERTYPE_MPCP, "MPCP"),
    (ETHERTYPE_SLOW, "Slow Protocols"),
    (ETHERTYPE_PPPOED, "PPPoE D"),
    (ETHERTYPE_PPPOES, "PPPoE S"),
    (ETHERTYPE_EAPOL, "EAPOL"),
    (ETHERTYPE_REALTEK, "Realtek protocols"),
    (ETHERTYPE_MS_NLB_HB, "MS NLB heartbeat"),
    (ETHERTYPE_JUMBO, "Jumbo"),
    (ETHERTYPE_NSH, "NSH"),
    (ETHERTYPE_LOOPBACK, "Loopback"),
    (ETHERTYPE_ISO, "OSI"),
    (ETHERTYPE_GRE_ISO, "GRE-OSI"),
    (ETHERTYPE_CFM_OLD, "CFM (old)"),
    (ETHERTYPE_CFM, "CFM"),
    (ETHERTYPE_IEEE1905_1, "IEEE1905.1"),
    (ETHERTYPE_LLDP, "LLDP"),
    (ETHERTYPE_TIPC, "TIPC"),
    (ETHERTYPE_GEONET_OLD, "GeoNet (old)"),
    (ETHERTYPE_GEONET, "GeoNet"),
    (ETHERTYPE_CALM_FAST, "CALM FAST"),
    (ETHERTYPE_AOE, "AoE"),
    (ETHERTYPE_PTP, "PTP"),
    (ETHERTYPE_ARISTA, "Arista Vendor Specific Protocol"),
];

/// Prints the source and destination of the header at the start of `p`.
/// print-ether.c, ether_addresses_print.
fn ether_addresses_print(ndo: &mut Netdissect, p: &[u8]) -> PrintResult {
    let src = get_etheraddr_string(ndo, p, ETHER_SRC)?;
    let dst = get_etheraddr_string(ndo, p, 0)?;
    nd_print!(ndo, "{src} > {dst}, ")
}

/// print-ether.c, ether_type_print.
fn ether_type_print(ndo: &mut Netdissect, ether_type: u16) -> PrintResult {
    let name = tok2str(ETHERTYPE_VALUES, ether_type);
    if ndo.qflag == 0 {
        let name = name.unwrap_or("Unknown");
        nd_print!(ndo, "ethertype {name} (0x{ether_type:04x})")
    } else {
        match name {
            Some(name) => nd_print!(ndo, "{name}"),
            None => nd_print!(ndo, "Unknown Ethertype (0x{ether_type:04x})"),
        }
    }
}

/// A printer of the switch tag between the addresses and the type, and the
/// length of the tag.
pub type SwitchTag = (fn(&mut Netdissect, &[u8]) -> PrintResult, u32);

/// A printer of the header that encapsulates the frame, and the bytes
/// that it reads.
pub type EncapHeader<'a> = (fn(&mut Netdissect, &[u8]) -> PrintResult, &'a [u8]);

/// Prints the Ethernet header and what it contains. Returns the length of
/// the link-layer headers. print-ether.c, ether_common_print.
fn ether_common_print(
    ndo: &mut Netdissect,
    mut p: &[u8],
    mut length: u32,
    mut caplen: u32,
    switch_tag: Option<SwitchTag>,
    encap_header: Option<EncapHeader>,
) -> Result<u32, Stop> {
    if length < caplen {
        nd_print!(ndo, "[length {length} < caplen {caplen}]")?;
        nd_print_invalid(ndo)?;
        return Ok(length);
    }
    let switch_tag_len = switch_tag.map_or(0, |(_, len)| len);
    if caplen < ETHER_HDRLEN + switch_tag_len {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    if let Some((print_encap_header, arg)) = encap_header {
        print_encap_header(ndo, arg)?;
    }

    let orig_length = length;
    let header = p;
    length = length.wrapping_sub(2 * MAC_ADDR_LEN as u32);
    caplen = caplen.wrapping_sub(2 * MAC_ADDR_LEN as u32);
    let mut off = 2 * MAC_ADDR_LEN;
    let mut hdrlen = 2 * MAC_ADDR_LEN as u32;

    if ndo.eflag != 0 {
        ether_addresses_print(ndo, header)?;
    }

    if let Some((print_switch_tag, _)) = switch_tag {
        print_switch_tag(ndo, after(p, off))?;
    }
    length = length.wrapping_sub(switch_tag_len);
    caplen = caplen.wrapping_sub(switch_tag_len);
    off += switch_tag_len as usize;
    hdrlen = hdrlen.wrapping_add(switch_tag_len);

    // An Arista header goes back here for the type after it, the jump to
    // `recurse` in the original.
    loop {
        let mut length_type = get_be_u16(p, off)?;
        length = length.wrapping_sub(2);
        caplen = caplen.wrapping_sub(2);
        off += 2;
        hdrlen = hdrlen.wrapping_add(2);

        let mut printed_length = false;
        if length_type == ETHERTYPE_MACSEC {
            if ndo.eflag != 0 {
                ether_type_print(ndo, length_type)?;
                nd_print!(ndo, ", length {orig_length}: ")?;
                printed_length = true;
            }
            let (src, dst) = ether_lladdrs(header);
            let mut rest = after(p, off);
            let macsec = macsec_print(
                ndo,
                &mut rest,
                &mut length,
                &mut caplen,
                &mut hdrlen,
                Some(&src),
                Some(&dst),
            )?;
            match macsec {
                Macsec::Encrypted => {
                    if ndo.suppress_default_print == 0 {
                        nd_default_print(ndo, rest, caplen)?;
                    }
                    return Ok(hdrlen);
                }
                Macsec::Done(hdrlen) => return Ok(hdrlen),
                Macsec::Payload => {
                    // The frame goes on after the header, and its end lost the
                    // ICV.
                    p = rest;
                    off = 0;
                    length_type = get_be_u16(p, off)?;
                    if let Err(Invalid::Jump) = nd_icheckmsg_u(ndo, "caplen", caplen, Cmp::Lt, 2) {
                        return Ok(hdrlen);
                    }
                    length = length.wrapping_sub(2);
                    caplen = caplen.wrapping_sub(2);
                    off += 2;
                    hdrlen = hdrlen.wrapping_add(2);
                }
            }
        }

        let vlan_types = [
            ETHERTYPE_8021Q,
            ETHERTYPE_8021Q9100,
            ETHERTYPE_8021Q9200,
            ETHERTYPE_8021QinQ,
        ];
        while vlan_types.contains(&length_type) {
            if caplen < 4 {
                ndo.protocol = "vlan";
                nd_print_trunc(ndo)?;
                return Ok(hdrlen.wrapping_add(caplen));
            }
            if length < 4 {
                ndo.protocol = "vlan";
                nd_print_trunc(ndo)?;
                return Ok(hdrlen.wrapping_add(length));
            }
            if ndo.eflag != 0 {
                let tag = get_be_u16(p, off)?;
                ether_type_print(ndo, length_type)?;
                if !printed_length {
                    nd_print!(ndo, ", length {orig_length}: ")?;
                    printed_length = true;
                } else {
                    nd_print!(ndo, ", ")?;
                }
                nd_print!(ndo, "{}, ", ieee8021q_tci_string(tag))?;
            }
            length_type = get_be_u16(p, off + 2)?;
            off += 4;
            length = length.wrapping_sub(4);
            caplen = caplen.wrapping_sub(4);
            hdrlen = hdrlen.wrapping_add(4);
        }

        if length_type <= MAX_ETHERNET_LENGTH_VAL {
            // The field is the length of the payload. A shorter payload limits
            // what the printers inside may read, nd_push_snaplen in the
            // original.
            if u32::from(length_type) < length {
                length = u32::from(length_type);
                if caplen > length {
                    caplen = length;
                }
            }
            if ndo.eflag != 0 {
                nd_print!(ndo, "802.3")?;
                if !printed_length {
                    nd_print!(ndo, ", length {length}: ")?;
                }
            }
            let rest = after(p, off);
            let rest = rest.get(..length as usize).unwrap_or(rest);
            ndo.push_snaplen(p);
            let llc_hdrlen = llc_and_payload_print(ndo, header, rest, length, caplen);
            ndo.pop_packet_info();
            hdrlen = hdrlen.wrapping_add(llc_hdrlen?);
        } else if length_type == ETHERTYPE_JUMBO {
            let llc_hdrlen = llc_and_payload_print(ndo, header, after(p, off), length, caplen)?;
            hdrlen = hdrlen.wrapping_add(llc_hdrlen);
        } else if length_type == ETHERTYPE_ARISTA {
            if caplen < 2 {
                nd_print!(ndo, "[|arista]")?;
                return Ok(hdrlen.wrapping_add(caplen));
            }
            if length < 2 {
                nd_print!(ndo, "[|arista]")?;
                return Ok(hdrlen.wrapping_add(length));
            }
            ether_type_print(ndo, length_type)?;
            nd_print!(ndo, ", length {orig_length}: ")?;
            if let Some(consumed) = arista_ethertype_print(ndo, after(p, off))? {
                off += consumed as usize;
                length = length.wrapping_sub(consumed);
                caplen = caplen.wrapping_sub(consumed);
                hdrlen = hdrlen.wrapping_add(consumed);
                continue;
            }
            // A subtype or a version the original does not know gets a dump.
            if ndo.eflag == 0 && length_type > MAX_ETHERNET_LENGTH_VAL {
                ether_addresses_print(ndo, header)?;
                ether_type_print(ndo, length_type)?;
                nd_print!(ndo, ", length {orig_length}: ")?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, after(p, off), caplen)?;
            }
        } else {
            if ndo.eflag != 0 {
                ether_type_print(ndo, length_type)?;
                if !printed_length {
                    nd_print!(ndo, ", length {orig_length}: ")?;
                } else {
                    nd_print!(ndo, ", ")?;
                }
            }
            let (src, dst) = ether_lladdrs(header);
            let rest = after(p, off);
            if !ethertype_print(
                ndo,
                length_type,
                rest,
                length,
                caplen,
                Some(&src),
                Some(&dst),
            )? {
                // An unknown type gets the header and a dump of the rest.
                if ndo.eflag == 0 {
                    ether_addresses_print(ndo, header)?;
                    ether_type_print(ndo, length_type)?;
                    nd_print!(ndo, ", length {orig_length}: ")?;
                }
                if ndo.suppress_default_print == 0 {
                    nd_default_print(ndo, rest, caplen)?;
                }
            }
        }
        return Ok(hdrlen);
    }
}

/// The source and destination of the Ethernet header at the start of
/// `header`, `src` and `dst` of ether_common_print.
fn ether_lladdrs(header: &[u8]) -> (LladdrInfo<'_>, LladdrInfo<'_>) {
    let src = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: after(header, MAC_ADDR_LEN),
    };
    let dst = LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: header,
    };
    (src, dst)
}

/// Prints the LLC header that follows the length or the Jumbo type, and
/// dumps the payload that no printer knows. Returns the length of the LLC
/// header. print-ether.c, ether_common_print.
fn llc_and_payload_print(
    ndo: &mut Netdissect,
    header: &[u8],
    p: &[u8],
    length: u32,
    caplen: u32,
) -> Result<u32, Stop> {
    let (src, dst) = ether_lladdrs(header);
    let llc = llc_print(ndo, p, length, caplen, Some(&src), Some(&dst))?;
    if !llc.printed && ndo.suppress_default_print == 0 {
        nd_default_print(ndo, p, caplen)?;
    }
    Ok(llc.len)
}

/// print-ether.c, ether_print, for a frame without an encapsulation
/// header.
pub fn ether_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> Result<u32, Stop> {
    ether_encap_print(ndo, p, length, caplen, None)
}

/// print-ether.c, ether_print, with the header that encapsulates the
/// frame, which prints in front of the Ethernet header.
pub fn ether_encap_print(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
    encap_header: Option<EncapHeader>,
) -> Result<u32, Stop> {
    ndo.protocol = "ether";
    ether_common_print(ndo, p, length, caplen, None, encap_header)
}

/// Prints an Ethernet frame with a switch tag after the addresses and
/// returns the length of the link-layer headers. print-ether.c,
/// ether_switch_tag_print.
pub fn ether_switch_tag_print(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
    switch_tag: SwitchTag,
) -> Result<u32, Stop> {
    ether_common_print(ndo, p, length, caplen, Some(switch_tag), None)
}

/// The printer for `DLT_EN10MB`. print-ether.c, ether_if_print.
pub fn ether_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ether";
    let hdrlen = ether_print(ndo, p, h.len, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// Prints an Ethernet frame after a pseudo-header of `skip` bytes.
fn skip_and_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8], skip: u32) -> PrintResult {
    let skip_len = skip as usize;
    tcheck_len_longjmp(p, 0, skip_len)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(skip);
    let hdrlen = ether_print(
        ndo,
        after(p, skip_len),
        h.len.wrapping_sub(skip),
        h.caplen.wrapping_sub(skip),
    )?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// The printer for `DLT_NETANALYZER`, which puts a pseudo-header of 4
/// bytes before the frame. print-ether.c, netanalyzer_if_print.
pub fn netanalyzer_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "netanalyzer";
    skip_and_print(ndo, h, p, 4)
}

/// The printer for `DLT_NETANALYZER_TRANSPARENT`, which puts the
/// pseudo-header, the preamble and the start of frame delimiter, 12 bytes
/// in all, before the frame. print-ether.c, netanalyzer_transparent_if_print.
pub fn netanalyzer_transparent_if_print(
    ndo: &mut Netdissect,
    h: &PacketHeader,
    p: &[u8],
) -> PrintResult {
    ndo.protocol = "netanalyzer_transparent";
    skip_and_print(ndo, h, p, 12)
}

/// Prints the payload of a known Ethernet type and returns true, or
/// returns false for a type that has no printer. print-ether.c,
/// ethertype_print.
pub fn ethertype_print(
    ndo: &mut Netdissect,
    ether_type: u16,
    p: &[u8],
    length: u32,
    caplen: u32,
    src: Option<&LladdrInfo>,
    // The original passes it on only to the Realtek printer.
    dst: Option<&LladdrInfo>,
) -> Result<bool, Stop> {
    match ether_type {
        ETHERTYPE_IP => {
            ip_print(ndo, p, length)?;
        }
        ETHERTYPE_IPV6 => {
            ip6_print(ndo, p, length)?;
        }
        ETHERTYPE_ARP | ETHERTYPE_REVARP => {
            arp_print(ndo, p, length, caplen)?;
        }
        ETHERTYPE_DN => {
            decnet_print(ndo, p, length, caplen)?;
        }
        ETHERTYPE_ATALK => {
            if ndo.vflag != 0 {
                nd_print!(ndo, "et1 ")?;
            }
            atalk_print(ndo, p, length)?;
        }
        ETHERTYPE_AARP => {
            aarp_print(ndo, p, length)?;
        }
        ETHERTYPE_IPX => {
            nd_print!(ndo, "(NOV-ETHII) ")?;
            ipx_print(ndo, p, length)?;
        }
        ETHERTYPE_ISO => {
            if length == 0 || caplen == 0 {
                ndo.protocol = "isoclns";
                nd_print_trunc(ndo)?;
                return Ok(true);
            }
            // The original skips one byte here without saying why.
            tcheck_len_longjmp(p, 0, 1)?;
            isoclns_print(ndo, after(p, 1), length - 1)?;
        }
        ETHERTYPE_PPPOED | ETHERTYPE_PPPOES | ETHERTYPE_PPPOED2 | ETHERTYPE_PPPOES2 => {
            pppoe_print(ndo, p, length)?;
        }
        ETHERTYPE_EAPOL => {
            eapol_print(ndo, p)?;
        }
        ETHERTYPE_REALTEK => {
            rtl_print(ndo, p, src, dst)?;
        }
        ETHERTYPE_PPP => {
            if length == 0 {
                return Ok(true);
            }
            nd_print!(ndo, ": ")?;
            ppp_print(ndo, p, length)?;
        }
        ETHERTYPE_MPCP => {
            mpcp_print(ndo, p, length)?;
        }
        ETHERTYPE_SLOW => {
            slow_print(ndo, p, length)?;
        }
        ETHERTYPE_CFM | ETHERTYPE_CFM_OLD => {
            cfm_print(ndo, p, length)?;
        }
        ETHERTYPE_LLDP => {
            lldp_print(ndo, p, length)?;
        }
        ETHERTYPE_NSH => {
            nsh_print(ndo, p, length)?;
        }
        ETHERTYPE_LOOPBACK => {
            loopback_print(ndo, p, length)?;
        }
        ETHERTYPE_MPLS | ETHERTYPE_MPLS_MULTI => {
            mpls_print(ndo, p, length)?;
        }
        ETHERTYPE_TIPC => {
            tipc_print(ndo, p)?;
        }
        ETHERTYPE_MS_NLB_HB => {
            msnlb_print(ndo, p)?;
        }
        ETHERTYPE_GEONET_OLD | ETHERTYPE_GEONET => {
            geonet_print(ndo, p, length, src)?;
        }
        ETHERTYPE_CALM_FAST => {
            calm_fast_print(ndo, p, length, src)?;
        }
        ETHERTYPE_AOE => {
            aoe_print(ndo, p, length)?;
        }
        ETHERTYPE_PTP => {
            ptp_print(ndo, p, length)?;
        }
        // LAT, SCA, MOPRC, MOPDL and IEEE 1905.1 get the default print,
        // like any other type.
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    /// Prints a frame with `ether_if_print` and the given options. Returns
    /// the output and the length of the link-layer headers.
    fn print(frame: &[u8], len: u32, options: impl Fn(&mut Netdissect)) -> (String, u32) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        options(&mut ndo);
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: frame.len() as u32,
            len,
        };
        let result = ether_if_print(&mut ndo, &h, frame);
        if let Err(Stop::Truncated) = result {
            nd_print_trunc(&mut ndo).expect("output");
        }
        let hdrlen = ndo.ll_hdr_len;
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    /// The dump that the payload of `unknown_type` gets, with the
    /// hexadecimal part padded to 40 columns like hex_and_ascii_print.
    fn dump() -> String {
        format!("\n\t0x0000: {:<40}  ....", " 020f 0f0f")
    }

    /// The first frame of babel_update_oobr.pcap, of type 0xb104.
    fn unknown_type() -> Vec<u8> {
        let mut frame = vec![
            0x02, 0x8e, 0x00, 0x50, 0x6a, 0xe1, 0x58, 0x5e, 0x0a, 0x02, 0xf4, 0x0a, 0xb1, 0x04,
        ];
        frame.extend_from_slice(&[0x02, 0x0f, 0x0f, 0x0f]);
        frame
    }

    #[test]
    fn unknown_type_prints_header_and_dump() {
        // babel_update_oobr.out, with the payload cut to four bytes.
        let (out, hdrlen) = print(&unknown_type(), 262144, |_| {});
        assert_eq!(
            out,
            format!(
                "58:5e:0a:02:f4:0a > 02:8e:00:50:6a:e1, ethertype Unknown (0xb104), \
                 length 262144: {}",
                dump()
            )
        );
        assert_eq!(hdrlen, 14);
    }

    #[test]
    fn eflag_prints_header_before_payload() {
        let (out, _) = print(&unknown_type(), 18, |ndo| ndo.eflag = 1);
        assert_eq!(
            out,
            format!(
                "58:5e:0a:02:f4:0a > 02:8e:00:50:6a:e1, ethertype Unknown (0xb104), \
                 length 18: {}",
                dump()
            )
        );
    }

    #[test]
    fn qflag_names_unknown_types_differently() {
        let (out, _) = print(&unknown_type(), 18, |ndo| {
            ndo.eflag = 1;
            ndo.qflag = 1;
            ndo.suppress_default_print = 1;
        });
        assert_eq!(
            out,
            "58:5e:0a:02:f4:0a > 02:8e:00:50:6a:e1, Unknown Ethertype (0xb104), length 18: "
        );
    }

    #[test]
    fn vlan_tags_print_with_eflag() {
        // A header like those of arista_ether-e.out with a second tag.
        let mut frame = vec![0, 0, 0, 0, 0, 1, 0, 0x11, 0x22, 0x33, 0x44, 0x55];
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x64, 0x88, 0xa8, 0xb0, 0x0a, 0x08, 0x00]);
        let (out, hdrlen) = print(&frame, 110, |ndo| ndo.eflag = 1);
        assert_eq!(
            out,
            "00:11:22:33:44:55 > 00:00:00:00:00:01, ethertype 802.1Q (0x8100), length 110: \
             vlan 100, p 0, ethertype 802.1Q-QinQ (0x88a8), vlan 10, p 5, DEI, \
             ethertype IPv4 (0x0800),  [|ip]"
        );
        // A truncated packet is dumped whole, print.c, pretty_print_packet.
        assert_eq!(hdrlen, 0);
    }

    #[test]
    fn short_vlan_tag_is_truncated() {
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x64, 0x08]);
        let (out, hdrlen) = print(&frame, 17, |_| {});
        assert_eq!(out, " [|vlan]");
        assert_eq!(hdrlen, 17);
    }

    #[test]
    fn length_field_limits_the_payload() {
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[0x00, 0x67]);
        let (out, _) = print(&frame, 117, |ndo| ndo.eflag = 1);
        assert_eq!(
            out,
            "00:00:00:00:00:00 > 00:00:00:00:00:00, 802.3, length 103:  [|llc]"
        );
    }

    #[test]
    fn unknown_llc_payload_is_dumped_from_the_llc_header() {
        let mut frame = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0x00, 0x05];
        frame.extend_from_slice(&[0x20, 0x30, 0x03, 0x01, 0x02]);
        let (out, hdrlen) = print(&frame, 19, |_| {});
        assert_eq!(
            out,
            format!(
                "00:00:00:00:00:01 Unknown SSAP 0x30 > 00:00:00:00:00:02 Unknown DSAP 0x20 \
                 Unnumbered, ui, Flags [Command], length 5\n\t0x0000: {:<40}  .0...",
                " 2030 0301 02"
            )
        );
        assert_eq!(hdrlen, 17);
        // -x and -X leave the dump out.
        let (out, _) = print(&frame, 19, |ndo| ndo.suppress_default_print = 1);
        assert!(out.ends_with("length 5"));
    }

    #[test]
    fn short_frames_are_truncated_or_invalid() {
        let (out, hdrlen) = print(&[0; 13], 13, |_| {});
        assert_eq!((out.as_str(), hdrlen), (" [|ether]", 13));
        let (out, hdrlen) = print(&[0; 20], 19, |_| {});
        assert_eq!(
            (out.as_str(), hdrlen),
            ("[length 19 < caplen 20] (invalid)", 19)
        );
    }

    #[test]
    fn netanalyzer_skips_its_pseudo_header() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: 3,
            len: 3,
        };
        let result = netanalyzer_if_print(&mut ndo, &h, &[0; 3]);
        assert!(matches!(result, Err(Stop::Truncated)));
        assert_eq!(ndo.protocol, "netanalyzer");

        let mut frame = vec![0; 12];
        frame.extend_from_slice(&unknown_type());
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: frame.len() as u32,
            len: frame.len() as u32,
        };
        ndo.ll_hdr_len = 0;
        netanalyzer_transparent_if_print(&mut ndo, &h, &frame).expect("printed");
        assert_eq!(ndo.ll_hdr_len, 26);
        assert!(String::from_utf8(out).expect("text").starts_with("58:5e"));
    }

    #[test]
    fn known_types_go_to_their_printers() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        assert!(!ethertype_print(&mut ndo, ETHERTYPE_LAT, &[], 0, 0, None, None).expect("printed"));
        // PPP with no payload prints nothing.
        assert!(ethertype_print(&mut ndo, ETHERTYPE_PPP, &[], 0, 0, None, None).expect("printed"));
        assert!(ethertype_print(&mut ndo, ETHERTYPE_ISO, &[], 0, 0, None, None).expect("printed"));
        assert!(matches!(
            ethertype_print(&mut ndo, ETHERTYPE_ISO, &[], 1, 1, None, None),
            Err(Stop::Truncated)
        ));
        ndo.vflag = 1;
        assert!(
            ethertype_print(&mut ndo, ETHERTYPE_ATALK, &[], 0, 0, None, None).expect("printed")
        );
        assert!(matches!(
            ethertype_print(&mut ndo, ETHERTYPE_IPX, &[], 0, 0, None, None),
            Err(Stop::Truncated)
        ));
        assert_eq!(
            String::from_utf8(out).expect("text"),
            " [|isoclns]et1 AT  [|ddp 0]\
             (NOV-ETHII) IPX "
        );
    }

    #[test]
    fn names_match_the_table_of_the_original() {
        let (header, source) = (read("ethertype.h"), read("print-ether.c"));
        let expected = c_table_values(&source, "ethertype_values", &c_defines(&header));
        assert_eq!(expected.len(), 54);
        assert_eq!(values(ETHERTYPE_VALUES), expected);
    }
}
