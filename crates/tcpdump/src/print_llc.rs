// Copyright (c) 1992, 1993, 1994, 1995, 1996, 1997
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
// Code by Matt Thomas, Digital Equipment Corporation
//	with an awful lot of hacking by Jeffrey Mogul, DECWRL

//! IEEE 802.2 LLC printer, print-llc.c.

#![deny(clippy::indexing_slicing)]

use crate::ethertype::ETHERTYPE_ATALK;
use crate::extract::{after, get_be_u16, get_be_u24, get_le_u16, get_u8, tcheck_len};
use crate::llc::*;
use crate::netdissect::{LladdrInfo, Netdissect, Stop, nd_print};
use crate::oui::*;
use crate::print::nd_default_print;
use crate::print_cdp::cdp_print;
use crate::print_dtp::dtp_print;
use crate::print_ether::{ETHERTYPE_VALUES, ether_print, ethertype_print};
use crate::print_fddi::fddi_print;
use crate::print_ip::ip_print;
use crate::print_ipx::ipx_print;
use crate::print_isoclns::isoclns_print;
use crate::print_stp::stp_print;
use crate::print_token::token_print;
use crate::print_udld::udld_print;
use crate::print_vtp::vtp_print;
use crate::util_print::{nd_print_trunc, tok2str};

const LLC_VALUES: &[(u8, &str)] = &[
    (LLCSAP_NULL, "Null"),
    (LLCSAP_GLOBAL, "Global"),
    (LLCSAP_8021B_I, "802.1B I"),
    (LLCSAP_8021B_G, "802.1B G"),
    (LLCSAP_IP, "IP"),
    (LLCSAP_SNA, "SNA"),
    (LLCSAP_PROWAYNM, "ProWay NM"),
    (LLCSAP_8021D, "STP"),
    (LLCSAP_RS511, "RS511"),
    (LLCSAP_ISO8208, "ISO8208"),
    (LLCSAP_PROWAY, "ProWay"),
    (LLCSAP_SNAP, "SNAP"),
    (LLCSAP_IPX, "IPX"),
    (LLCSAP_NETBEUI, "NetBeui"),
    (LLCSAP_ISONS, "OSI"),
];

const LLC_CMD_VALUES: &[(u16, &str)] = &[
    (LLC_UI, "ui"),
    (LLC_TEST, "test"),
    (LLC_XID, "xid"),
    (LLC_UA, "ua"),
    (LLC_DISC, "disc"),
    (LLC_DM, "dm"),
    (LLC_SABME, "sabme"),
    (LLC_FRMR, "frmr"),
];

/// The response bit of the SSAP or-ed with the poll bit of the control
/// field.
const LLC_FLAG_VALUES: &[(u16, &str)] = &[
    (0, "Command"),
    (LLC_GSAP as u16, "Response"),
    (LLC_U_POLL, "Poll"),
    (LLC_GSAP as u16 | LLC_U_POLL, "Final"),
    (LLC_IS_POLL, "Poll"),
    (LLC_GSAP as u16 | LLC_IS_POLL, "Final"),
];

const LLC_IG_FLAG_VALUES: &[(u8, &str)] = &[(0, "Individual"), (LLC_IG, "Group")];

const LLC_SUPERVISORY_VALUES: &[(u16, &str)] = &[
    (0, "Receiver Ready"),
    (1, "Receiver not Ready"),
    (2, "Reject"),
];

const CISCO_VALUES: &[(u16, &str)] = &[
    (PID_CISCO_CDP, "CDP"),
    (PID_CISCO_VTP, "VTP"),
    (PID_CISCO_DTP, "DTP"),
    (PID_CISCO_UDLD, "UDLD"),
    (PID_CISCO_PVST, "PVST"),
    (PID_CISCO_VLANBRIDGE, "VLAN Bridge"),
];

const BRIDGED_VALUES: &[(u16, &str)] = &[
    (PID_RFC2684_ETH_FCS, "Ethernet + FCS"),
    (PID_RFC2684_ETH_NOFCS, "Ethernet w/o FCS"),
    (PID_RFC2684_802_4_FCS, "802.4 + FCS"),
    (PID_RFC2684_802_4_NOFCS, "802.4 w/o FCS"),
    (PID_RFC2684_802_5_FCS, "Token Ring + FCS"),
    (PID_RFC2684_802_5_NOFCS, "Token Ring w/o FCS"),
    (PID_RFC2684_FDDI_FCS, "FDDI + FCS"),
    (PID_RFC2684_FDDI_NOFCS, "FDDI w/o FCS"),
    (PID_RFC2684_802_6_FCS, "802.6 + FCS"),
    (PID_RFC2684_802_6_NOFCS, "802.6 w/o FCS"),
    (PID_RFC2684_BPDU, "BPDU"),
];

/// `LLC_U_CMD`.
fn llc_u_cmd(control: u16) -> u16 {
    control & 0xef
}

/// `LLC_S_CMD`.
fn llc_s_cmd(control: u16) -> u16 {
    (control >> 2) & 0x03
}

/// `LLC_IS_NR`.
fn llc_is_nr(control: u16) -> u16 {
    (control >> 9) & 0x7f
}

/// `LLC_I_NS`.
fn llc_i_ns(control: u16) -> u16 {
    (control >> 1) & 0x7f
}

/// The length of the LLC header and of a SNAP header after it, as
/// llc_print returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlcHeader {
    pub len: u32,
    /// Whether a printer showed the payload. The original returns the
    /// length as a negative number when none did, and the caller then
    /// dumps the payload.
    pub printed: bool,
}

impl LlcHeader {
    fn printed(len: u32) -> Self {
        LlcHeader { len, printed: true }
    }

    fn unknown(len: u32) -> Self {
        LlcHeader {
            len,
            printed: false,
        }
    }
}

/// Prints the marker and a dump when fewer than `needed` bytes are there.
/// Returns the length that llc_print returns then.
fn short_header(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
    needed: u32,
) -> Result<Option<LlcHeader>, Stop> {
    let len = if caplen < needed {
        caplen
    } else if length < needed {
        length
    } else {
        return Ok(None);
    };
    nd_print_trunc(ndo)?;
    nd_default_print(ndo, p, caplen)?;
    Ok(Some(LlcHeader::printed(len)))
}

/// The name of a SAP, or `Unknown <which> 0x..`.
fn sap_name(sap: u8, which: &str) -> String {
    match tok2str(LLC_VALUES, sap) {
        Some(name) => name.to_owned(),
        None => format!("Unknown {which} 0x{sap:02x}"),
    }
}

/// Prints the LLC header in `p` and what follows it. print-llc.c,
/// llc_print.
pub fn llc_print(
    ndo: &mut Netdissect,
    p: &[u8],
    mut length: u32,
    mut caplen: u32,
    src: Option<&LladdrInfo>,
    dst: Option<&LladdrInfo>,
) -> Result<LlcHeader, Stop> {
    ndo.protocol = "llc";
    if let Some(header) = short_header(ndo, p, length, caplen, 3)? {
        return Ok(header);
    }

    let dsap_field = get_u8(p, 0)?;
    let ssap_field = get_u8(p, 1)?;

    // The control field of U frames has one byte, the one of I and S
    // frames two bytes in little-endian order.
    let mut control = u16::from(get_u8(p, 2)?);
    let is_u = control & LLC_U_FMT == LLC_U_FMT;
    let hdrlen: u32 = if is_u {
        3
    } else {
        if let Some(header) = short_header(ndo, p, length, caplen, 4)? {
            return Ok(header);
        }
        control = get_le_u16(p, 2)?;
        4
    };

    if ssap_field == LLCSAP_GLOBAL && dsap_field == LLCSAP_GLOBAL {
        // An Ethernet_802.3 IPX frame. It has no 802.2 header, and the
        // IPX packet starts with two bytes of 0xff.
        if ndo.eflag != 0 {
            nd_print!(ndo, "IPX 802.3: ")?;
        }
        ipx_print(ndo, p, length)?;
        return Ok(LlcHeader::printed(0));
    }

    let dsap = dsap_field & !LLC_IG;
    let ssap = ssap_field & !LLC_GSAP;

    if ndo.eflag != 0 {
        nd_print!(
            ndo,
            "LLC, dsap {} (0x{dsap:02x}) {}, ssap {} (0x{ssap:02x}) {}",
            tok2str(LLC_VALUES, dsap).unwrap_or("Unknown"),
            tok2str(LLC_IG_FLAG_VALUES, dsap_field & LLC_IG).unwrap_or("Unknown"),
            tok2str(LLC_VALUES, ssap).unwrap_or("Unknown"),
            tok2str(LLC_FLAG_VALUES, u16::from(ssap_field & LLC_GSAP)).unwrap_or("Unknown"),
        )?;
        if is_u {
            nd_print!(ndo, ", ctrl 0x{control:02x}: ")?;
        } else {
            nd_print!(ndo, ", ctrl 0x{control:04x}: ")?;
        }
    }

    let p = after(p, hdrlen as usize);
    length -= hdrlen;
    caplen -= hdrlen;

    if ssap == LLCSAP_SNAP && dsap == LLCSAP_SNAP && control == LLC_UI {
        let len = hdrlen + 5;
        return Ok(if snap_print(ndo, p, length, caplen, src, dst, 2)? {
            LlcHeader::printed(len)
        } else {
            LlcHeader::unknown(len)
        });
    }

    // The SMB printer handles many SMB in NetBEUI frames. Only I frames and
    // UI frames go to it. print-llc.c, llc_print, with ENABLE_SMB.
    #[cfg(feature = "smb")]
    if ssap == LLCSAP_NETBEUI
        && dsap == LLCSAP_NETBEUI
        && (control & LLC_S_FMT == 0 || control == LLC_U_FMT)
    {
        crate::print_smb::netbeui_print(ndo, control, p, length)?;
        return Ok(LlcHeader::printed(hdrlen));
    }

    if ssap == dsap && control == LLC_UI {
        match ssap {
            LLCSAP_8021D => {
                stp_print(ndo, p, length)?;
                return Ok(LlcHeader::printed(hdrlen));
            }
            // RFC 948, IP over 802.3 with the IP SAPs.
            LLCSAP_IP => {
                ip_print(ndo, p, length)?;
                return Ok(LlcHeader::printed(hdrlen));
            }
            // An Ethernet_802.2 IPX frame.
            LLCSAP_IPX => {
                if ndo.eflag != 0 {
                    nd_print!(ndo, "IPX 802.2: ")?;
                }
                ipx_print(ndo, p, length)?;
                return Ok(LlcHeader::printed(hdrlen));
            }
            LLCSAP_ISONS => {
                isoclns_print(ndo, p, length)?;
                return Ok(LlcHeader::printed(hdrlen));
            }
            _ => {}
        }
    }

    if ndo.eflag == 0 {
        let addresses = match (src, dst) {
            (Some(src), Some(dst)) => Some((src.string(ndo)?, dst.string(ndo)?)),
            _ => None,
        };
        if ssap == dsap {
            let name = sap_name(dsap, "DSAP");
            match addresses {
                None => nd_print!(ndo, "{name} ")?,
                Some((src, dst)) => nd_print!(ndo, "{src} > {dst} {name} ")?,
            }
        } else {
            let (ssap, dsap) = (sap_name(ssap, "SSAP"), sap_name(dsap, "DSAP"));
            match addresses {
                None => nd_print!(ndo, "{ssap} > {dsap} ")?,
                Some((src, dst)) => nd_print!(ndo, "{src} {ssap} > {dst} {dsap} ")?,
            }
        }
    }

    let response = u16::from(ssap_field & LLC_GSAP);
    if is_u {
        let cmd = llc_u_cmd(control);
        let cmd = match tok2str(LLC_CMD_VALUES, cmd) {
            Some(name) => name.to_owned(),
            None => format!("{cmd:02x}"),
        };
        nd_print!(
            ndo,
            "Unnumbered, {cmd}, Flags [{}], length {}",
            tok2str(LLC_FLAG_VALUES, response | (control & LLC_U_POLL)).unwrap_or("?"),
            length + hdrlen
        )?;

        if control & !LLC_U_POLL == LLC_XID {
            if length == 0 {
                // An XID without payload, such as the short form of SNA.
                return Ok(LlcHeader::printed(hdrlen));
            }
            if caplen < 1 {
                nd_print_trunc(ndo)?;
                return Ok(LlcHeader::printed(hdrlen));
            }
            if u16::from(get_u8(p, 0)?) == LLC_XID_FI {
                if caplen < 3 || length < 3 {
                    nd_print_trunc(ndo)?;
                    nd_default_print(ndo, p, caplen)?;
                } else {
                    nd_print!(ndo, ": {:02x} {:02x}", get_u8(p, 1)?, get_u8(p, 2)?)?;
                }
                return Ok(LlcHeader::printed(hdrlen));
            }
        }
    } else if control & LLC_S_FMT == LLC_S_FMT {
        nd_print!(
            ndo,
            "Supervisory, {}, rcv seq {}, Flags [{}], length {}",
            tok2str(LLC_SUPERVISORY_VALUES, llc_s_cmd(control)).unwrap_or("?"),
            llc_is_nr(control),
            tok2str(LLC_FLAG_VALUES, response | (control & LLC_IS_POLL)).unwrap_or("?"),
            length + hdrlen
        )?;
        // No payload to print.
        return Ok(LlcHeader::printed(hdrlen));
    } else {
        nd_print!(
            ndo,
            "Information, send seq {}, rcv seq {}, Flags [{}], length {}",
            llc_i_ns(control),
            llc_is_nr(control),
            tok2str(LLC_FLAG_VALUES, response | (control & LLC_IS_POLL)).unwrap_or("?"),
            length + hdrlen
        )?;
    }
    Ok(LlcHeader::unknown(hdrlen))
}

/// The names of the protocol IDs that follow an OUI. print-llc.c,
/// oui_to_struct_tok.
fn oui_to_struct_tok(orgcode: u32) -> &'static [(u16, &'static str)] {
    match orgcode {
        // Cisco and Apple use some Ethernet types.
        OUI_ENCAP_ETHER | OUI_CISCO_90 | OUI_APPLETALK => ETHERTYPE_VALUES,
        OUI_CISCO => CISCO_VALUES,
        // Bridged, RFC 2427 Frame Relay or RFC 2684 ATM.
        OUI_RFC2684 => BRIDGED_VALUES,
        _ => &[],
    }
}

/// Prints the SNAP header in `p` and what follows it. Returns false when no
/// printer knows the payload. print-llc.c, snap_print.
pub fn snap_print(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
    src: Option<&LladdrInfo>,
    dst: Option<&LladdrInfo>,
    bridge_pad: u32,
) -> Result<bool, Stop> {
    ndo.protocol = "snap";
    if tcheck_len(p, 0, 5).is_err() || caplen < 5 || length < 5 {
        nd_print_trunc(ndo)?;
        return Ok(true);
    }
    let orgcode = get_be_u24(p, 0)?;
    let et = get_be_u16(p, 3)?;

    if ndo.eflag != 0 {
        // The MAC addresses, if any, are printed already.
        nd_print!(
            ndo,
            "oui {} (0x{orgcode:06x}), {} {} (0x{et:04x}), length {}: ",
            tok2str(OUI_VALUES, orgcode).unwrap_or("Unknown"),
            if orgcode == 0 { "ethertype" } else { "pid" },
            tok2str(oui_to_struct_tok(orgcode), et).unwrap_or("Unknown"),
            length - 5
        )?;
    }
    let p = after(p, 5);
    let length = length - 5;
    let caplen = caplen - 5;

    match (orgcode, et) {
        // An encapsulated Ethernet packet, or one bridged by Cisco
        // hardware. The protocol ID is an Ethernet type.
        (OUI_ENCAP_ETHER | OUI_CISCO_90, _) => {
            if ethertype_print(ndo, et, p, length, caplen, src, dst)? {
                return Ok(true);
            }
        }
        // Apple uses its own OUI for AppleTalk data and 0 for AARP.
        (OUI_APPLETALK, ETHERTYPE_ATALK) => {
            if ethertype_print(ndo, et, p, length, caplen, src, dst)? {
                return Ok(true);
            }
        }
        (OUI_CISCO, PID_CISCO_CDP) => {
            cdp_print(ndo, p, length)?;
            return Ok(true);
        }
        (OUI_CISCO, PID_CISCO_DTP) => {
            dtp_print(ndo, p, length)?;
            return Ok(true);
        }
        (OUI_CISCO, PID_CISCO_UDLD) => {
            udld_print(ndo, p, length)?;
            return Ok(true);
        }
        (OUI_CISCO, PID_CISCO_VTP) => {
            vtp_print(ndo, p, length)?;
            return Ok(true);
        }
        (OUI_CISCO, PID_CISCO_PVST | PID_CISCO_VLANBRIDGE) | (OUI_RFC2684, PID_RFC2684_BPDU) => {
            stp_print(ndo, p, length)?;
            return Ok(true);
        }
        // What follows the padding is an Ethernet frame.
        (OUI_RFC2684, PID_RFC2684_ETH_FCS | PID_RFC2684_ETH_NOFCS) => {
            return bridged(
                ndo,
                p,
                length,
                caplen,
                bridge_pad,
                |ndo, p, length, caplen| ether_print(ndo, p, length, caplen).map(|_| ()),
            );
        }
        // The padding goes, the Access Control field of Token Ring stays.
        (OUI_RFC2684, PID_RFC2684_802_5_FCS | PID_RFC2684_802_5_NOFCS) => {
            return bridged(
                ndo,
                p,
                length,
                caplen,
                bridge_pad,
                |ndo, p, length, caplen| token_print(ndo, p, length, caplen).map(|_| ()),
            );
        }
        (OUI_RFC2684, PID_RFC2684_FDDI_FCS | PID_RFC2684_FDDI_NOFCS) => {
            return bridged(
                ndo,
                p,
                length,
                caplen,
                bridge_pad + 1,
                |ndo, p, length, caplen| fddi_print(ndo, p, length, caplen).map(|_| ()),
            );
        }
        _ => {}
    }
    if ndo.eflag == 0 {
        // Nobody printed the link-layer addresses, so print them, if any.
        if let (Some(src), Some(dst)) = (src, dst) {
            let (src, dst) = (src.string(ndo)?, dst.string(ndo)?);
            nd_print!(ndo, "{src} > {dst} ")?;
        }
        // The OUI 000000 is left out and the PID is an Ethernet type.
        if orgcode == 0 {
            nd_print!(
                ndo,
                "SNAP, ethertype {} (0x{et:04x}), length {length}: ",
                tok2str(ETHERTYPE_VALUES, et).unwrap_or("Unknown")
            )?;
        } else {
            nd_print!(
                ndo,
                "SNAP, oui {} (0x{orgcode:06x}), pid {} (0x{et:04x}), length {length}: ",
                tok2str(OUI_VALUES, orgcode).unwrap_or("Unknown"),
                tok2str(oui_to_struct_tok(orgcode), et).unwrap_or("Unknown")
            )?;
        }
    }
    Ok(false)
}

/// Skips `pad` bytes of padding before a bridged frame and prints it.
fn bridged(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
    pad: u32,
    print: impl FnOnce(&mut Netdissect, &[u8], u32, u32) -> Result<(), Stop>,
) -> Result<bool, Stop> {
    if tcheck_len(p, 0, pad as usize).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(true);
    }
    print(
        ndo,
        after(p, pad as usize),
        length.wrapping_sub(pad),
        caplen.wrapping_sub(pad),
    )?;
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::addrtoname::get_etheraddr_string;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    const SRC: [u8; 6] = [0, 0, 0, 0, 0, 1];
    const DST: [u8; 6] = [0, 0, 0, 0, 0, 2];

    /// Prints `p` with llc_print, numeric addresses and the given `-e`.
    fn print(p: &[u8], length: u32, eflag: u32, addresses: bool) -> (String, LlcHeader) {
        let (out, header) = try_print(p, length, eflag, addresses);
        (out, header.expect("printed"))
    }

    /// [`print`] that also returns a cut packet.
    fn try_print(
        p: &[u8],
        length: u32,
        eflag: u32,
        addresses: bool,
    ) -> (String, Result<LlcHeader, Stop>) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.eflag = eflag;
        let src = LladdrInfo {
            addr_string: get_etheraddr_string,
            addr: &SRC,
        };
        let dst = LladdrInfo {
            addr_string: get_etheraddr_string,
            addr: &DST,
        };
        let (src, dst) = if addresses {
            (Some(&src), Some(&dst))
        } else {
            (None, None)
        };
        let header = llc_print(&mut ndo, p, length, p.len() as u32, src, dst);
        (String::from_utf8(out).expect("text"), header)
    }

    #[test]
    fn tables_match_the_original() {
        let (llc, oui, source) = (read("llc.h"), read("oui.h"), read("print-llc.c"));
        let mut defines = c_defines(&llc);
        defines.extend(c_defines(&oui));
        let table = |name| c_table_values(&source, name, &defines);
        assert_eq!(values(LLC_VALUES), table("llc_values"));
        assert_eq!(values(LLC_CMD_VALUES), table("llc_cmd_values"));
        assert_eq!(values(LLC_FLAG_VALUES), table("llc_flag_values"));
        assert_eq!(values(LLC_IG_FLAG_VALUES), table("llc_ig_flag_values"));
        assert_eq!(
            values(LLC_SUPERVISORY_VALUES),
            table("llc_supervisory_values")
        );
        assert_eq!(values(CISCO_VALUES), table("cisco_values"));
        assert_eq!(values(BRIDGED_VALUES), table("bridged_values"));
    }

    #[test]
    fn protocol_ids_are_named_by_the_oui() {
        assert_eq!(
            tok2str(oui_to_struct_tok(OUI_CISCO_90), 0x0800),
            Some("IPv4")
        );
        assert_eq!(
            tok2str(oui_to_struct_tok(OUI_CISCO), PID_CISCO_CDP),
            Some("CDP")
        );
        assert_eq!(
            tok2str(oui_to_struct_tok(OUI_RFC2684), PID_RFC2684_BPDU),
            Some("BPDU")
        );
        assert!(oui_to_struct_tok(0x123456).is_empty());
    }

    #[test]
    fn short_headers_are_dumped() {
        let dump = |hex: &str, ascii: &str| format!(" [|llc]\n\t0x0000: {hex:<40}  {ascii}");
        // The captured length is checked first and is returned.
        let (out, header) = print(&[0x42, 0x42], 10, 0, false);
        assert_eq!(out, dump(" 4242", "BB"));
        assert_eq!(header, LlcHeader::printed(2));
        // The length on the wire is returned when it is the short one.
        let (out, header) = print(&[0x42, 0x42, 0x03], 2, 0, false);
        assert_eq!(out, dump(" 4242 03", "BB."));
        assert_eq!(header, LlcHeader::printed(2));
        // I and S frames need a second byte of control.
        let (out, header) = print(&[0x42, 0x42, 0x00], 3, 0, false);
        assert_eq!(out, dump(" 4242 00", "BB."));
        assert_eq!(header, LlcHeader::printed(3));
    }

    #[test]
    fn global_saps_are_ipx_without_llc() {
        let mut ipx = vec![0xff, 0xff, 0, 30];
        ipx.extend([0; 12]);
        ipx.extend([0x04, 0x51]);
        ipx.extend([0; 12]);
        let (out, header) = print(&ipx, 30, 1, true);
        assert_eq!(
            out,
            "IPX 802.3: 00000000.00:00:00:00:00:00.0000 > \
             00000000.00:00:00:00:00:00.0451: ipx-ncp 0"
        );
        assert_eq!(header, LlcHeader::printed(0));
    }

    #[test]
    fn xid_with_the_format_id_shows_two_bytes() {
        // SNA, group DSAP, response SSAP, XID with the final bit.
        let p = [0x05, 0x05, 0xbf, 0x81, 0x01, 0x02];
        let (out, header) = print(&p, 6, 1, true);
        assert_eq!(
            out,
            "LLC, dsap SNA (0x04) Group, ssap SNA (0x04) Response, ctrl 0xbf: \
             Unnumbered, xid, Flags [Final], length 6: 01 02"
        );
        assert_eq!(header, LlcHeader::printed(3));
        // An XID without payload ends the frame.
        let (out, header) = print(&p[..3], 3, 0, false);
        assert_eq!(out, "SNA Unnumbered, xid, Flags [Final], length 3");
        assert_eq!(header, LlcHeader::printed(3));
        // A cut format ID part gets the marker and a dump.
        let (out, _) = print(&p[..5], 5, 0, false);
        assert_eq!(
            out,
            format!(
                "SNA Unnumbered, xid, Flags [Final], length 5 [|llc]\n\t0x0000: {:<40}  ..",
                " 8101"
            )
        );
    }

    #[test]
    fn unknown_saps_are_named_with_the_addresses() {
        let (out, header) = print(&[0x20, 0x30, 0x03, 0x01], 4, 0, true);
        assert_eq!(
            out,
            "00:00:00:00:00:01 Unknown SSAP 0x30 > 00:00:00:00:00:02 Unknown DSAP 0x20 \
             Unnumbered, ui, Flags [Command], length 4"
        );
        assert_eq!(header, LlcHeader::unknown(3));
        let (out, _) = print(&[0x04, 0x04, 0x4b], 3, 0, true);
        assert_eq!(
            out,
            "00:00:00:00:00:01 > 00:00:00:00:00:02 SNA Unnumbered, 4b, Flags [Command], length 3"
        );
    }

    #[test]
    fn supervisory_and_information_frames() {
        // Receiver not Ready, N(R) 1, poll.
        let (out, header) = print(&[0x04, 0x04, 0x05, 0x03], 4, 0, false);
        assert_eq!(
            out,
            "SNA Supervisory, Receiver not Ready, rcv seq 1, Flags [Poll], length 4"
        );
        assert_eq!(header, LlcHeader::printed(4));
        // N(S) 5, N(R) 2, final, with a byte of payload.
        let (out, header) = try_print(&[0xf0, 0xf1, 0x0a, 0x05, 0xaa], 5, 1, false);
        let ctrl = "LLC, dsap NetBeui (0xf0) Individual, ssap NetBeui (0xf0) Response, \
                    ctrl 0x050a: ";
        // Without SMB the caller gets the payload. With SMB netbeui_print
        // takes it and is cut at its length field.
        if cfg!(feature = "smb") {
            assert_eq!(out, ctrl);
            assert!(matches!(header, Err(Stop::Truncated)));
        } else {
            assert_eq!(
                out,
                format!("{ctrl}Information, send seq 5, rcv seq 2, Flags [Final], length 5")
            );
            assert_eq!(header.ok(), Some(LlcHeader::unknown(4)));
        }
    }

    #[test]
    fn snap_with_an_unknown_type_is_left_to_the_caller() {
        let p = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0xb5, 0x01, 0x02];
        let (out, header) = print(&p, 10, 0, true);
        assert_eq!(
            out,
            "00:00:00:00:00:01 > 00:00:00:00:00:02 SNAP, ethertype Unknown (0x88b5), length 2: "
        );
        assert_eq!(header, LlcHeader::unknown(8));
        let (out, _) = print(&p, 10, 1, true);
        assert_eq!(
            out,
            "LLC, dsap SNAP (0xaa) Individual, ssap SNAP (0xaa) Command, ctrl 0x03: \
             oui Ethernet (0x000000), ethertype Unknown (0x88b5), length 2: "
        );
    }

    #[test]
    fn snap_with_another_oui_names_the_pid() {
        let p = [0xaa, 0xaa, 0x03, 0x12, 0x34, 0x56, 0x00, 0x01];
        let (out, header) = print(&p, 8, 0, false);
        assert_eq!(
            out,
            "SNAP, oui Unknown (0x123456), pid Unknown (0x0001), length 0: "
        );
        assert_eq!(header, LlcHeader::unknown(8));
        let p = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00];
        let (out, header) = print(&p, 8, 1, false);
        assert_eq!(
            out,
            "LLC, dsap SNAP (0xaa) Individual, ssap SNAP (0xaa) Command, ctrl 0x03: \
             oui Cisco (0x00000c), pid CDP (0x2000), length 0:  (packet length 0 < 4) (invalid)"
        );
        assert_eq!(header, LlcHeader::printed(8));
    }

    #[test]
    fn cut_snap_headers_and_padding_get_the_marker() {
        let (out, header) = print(&[0xaa, 0xaa, 0x03, 0x00, 0x00], 5, 0, false);
        assert_eq!(out, " [|snap]");
        assert_eq!(header, LlcHeader::printed(8));
        // Bridged Ethernet behind two bytes of padding, with one there.
        let p = [0xaa, 0xaa, 0x03, 0x00, 0x80, 0xc2, 0x00, 0x07, 0x00];
        let (out, header) = print(&p, 9, 0, false);
        assert_eq!(out, " [|snap]");
        assert_eq!(header, LlcHeader::printed(8));
    }
}
