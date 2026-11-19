// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996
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

//! Frame Relay with its Q.922 address, the FRF.15 and FRF.16 fragments and
//! the Q.933 signalling of LMI, after print-fr.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::llc::LLC_UI;
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck};
use crate::nlpid::*;
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ether::{ETHERTYPE_VALUES, ethertype_print};
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_isoclns::isoclns_print;
use crate::print_llc::snap_print;
use crate::print_ppp::ppp_print;
use crate::util_print::{
    bittok2str_or, fn_print_char, nd_print_invalid, nd_print_trunc, print_unknown_data, tok2str,
};

// The Q.922 address has two to four bytes. The EA bit marks the last one.
//
//      7    6    5    4    3    2    1    0
//    +----+----+----+----+----+----+----+----+
//    |        DLCI (6 bits)        | CR | EA |
//    +----+----+----+----+----+----+----+----+
//    |   DLCI (4 bits)   |FECN|BECN| DE | EA |
//    +----+----+----+----+----+----+----+----+
//    |           DLCI (7 bits)          | EA |
//    +----+----+----+----+----+----+----+----+
//    |        DLCI (6 bits)        |SDLC| EA |
//    +----+----+----+----+----+----+----+----+

pub const FR_EA_BIT: u8 = 0x01;

pub const FR_CR_BIT: u32 = 0x02000000;
pub const FR_DE_BIT: u32 = 0x00020000;
pub const FR_BECN_BIT: u32 = 0x00040000;
pub const FR_FECN_BIT: u32 = 0x00080000;
pub const FR_SDLC_BIT: u32 = 0x00000002;

const FR_HEADER_FLAG_VALUES: &[(u32, &str)] = &[
    (FR_CR_BIT, "C!"),
    (FR_DE_BIT, "DE"),
    (FR_BECN_BIT, "BECN"),
    (FR_FECN_BIT, "FECN"),
    (FR_SDLC_BIT, "sdlcore"),
];

// FRF.15 and FRF.16.
pub const MFR_B_BIT: u8 = 0x80;
pub const MFR_E_BIT: u8 = 0x40;
pub const MFR_C_BIT: u8 = 0x20;
const MFR_BEC_MASK: u8 = MFR_B_BIT | MFR_E_BIT | MFR_C_BIT;
const MFR_CTRL_FRAME: u8 = MFR_B_BIT | MFR_E_BIT | MFR_C_BIT;
const MFR_FRAG_FRAME: u8 = MFR_B_BIT | MFR_E_BIT;

const FRF_FLAG_VALUES: &[(u8, &str)] = &[
    (MFR_B_BIT, "Begin"),
    (MFR_E_BIT, "End"),
    (MFR_C_BIT, "Control"),
];

/// The outcome of `parse_q922_header`.
enum Q922 {
    Valid {
        dlci: u32,
        addr_len: u32,
        flags: u32,
    },
    Invalid,
    Truncated,
}

/// The DLCI, length and flags of the Q.922 address in `p`. print-fr.c,
/// parse_q922_header.
fn parse_q922_header(p: &[u8], length: u32) -> Q922 {
    let byte = |i: usize| p.get(i).copied();
    let Some(b0) = byte(0).filter(|_| length >= 1) else {
        return Q922::Truncated;
    };
    if b0 & FR_EA_BIT != 0 {
        return Q922::Invalid;
    }
    let Some(b1) = byte(1).filter(|_| length >= 2) else {
        return Q922::Truncated;
    };
    let mut addr_len = 2;
    let mut dlci = (u32::from(b0 & 0xfc) << 2) | (u32::from(b1 & 0xf0) >> 4);
    // The CR flag, then the FECN, BECN and DE flags.
    let mut flags = (u32::from(b0 & 0x02) << 24) | (u32::from(b1 & 0x0e) << 16);
    if b1 & FR_EA_BIT != 0 {
        return Q922::Valid {
            dlci,
            addr_len,
            flags,
        };
    }
    let mut i = 2;
    let mut length = length - 2;
    let Some(b) = byte(i).filter(|_| length >= 1) else {
        return Q922::Truncated;
    };
    addr_len += 1;
    if b & FR_EA_BIT == 0 {
        dlci = (dlci << 7) | u32::from(b >> 1);
        addr_len += 1;
        i += 1;
        length -= 1;
    }
    let Some(last) = byte(i).filter(|_| length >= 1) else {
        return Q922::Truncated;
    };
    if last & FR_EA_BIT == 0 {
        // More than four bytes of Q.922 address.
        return Q922::Invalid;
    }
    flags |= u32::from(last & 0x02);
    dlci = (dlci << 6) | u32::from(last >> 2);
    Q922::Valid {
        dlci,
        addr_len,
        flags,
    }
}

/// The Q.922 address in `p` as text, for the hardware addresses of ARP.
/// print-fr.c, q922_string.
pub fn q922_string(p: &[u8], length: u32) -> String {
    match parse_q922_header(p, length) {
        Q922::Valid { dlci, .. } => format!("DLCI {dlci}"),
        Q922::Invalid => "<Invalid DLCI>".into(),
        Q922::Truncated => "<Truncated>".into(),
    }
}

/// print-fr.c, fr_hdr_print. An `nlpid` above 0xff is an Ethernet type.
fn fr_hdr_print(
    ndo: &mut Netdissect,
    length: u32,
    addr_len: u32,
    dlci: u32,
    flags: u32,
    nlpid: u16,
) -> PrintResult {
    if ndo.qflag != 0 {
        return nd_print!(ndo, "Q.922, DLCI {dlci}, length {length}: ");
    }
    let flags = bittok2str_or(FR_HEADER_FLAG_VALUES, flags, "none");
    match u8::try_from(nlpid) {
        Ok(nlpid) => nd_print!(
            ndo,
            "Q.922, hdr-len {addr_len}, DLCI {dlci}, Flags [{flags}], NLPID {} (0x{nlpid:02x}), length {length}: ",
            tok2str(NLPID_VALUES, nlpid).unwrap_or("unknown")
        ),
        Err(_) => nd_print!(
            ndo,
            "Q.922, hdr-len {addr_len}, DLCI {dlci}, Flags [{flags}], cisco-ethertype {} (0x{nlpid:04x}), length {length}: ",
            tok2str(ETHERTYPE_VALUES, nlpid).unwrap_or("unknown")
        ),
    }
}

/// The printer for `DLT_FRELAY`. print-fr.c, fr_if_print.
pub fn fr_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "fr";
    // The shortest frame header.
    if h.caplen < 4 {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(h.caplen);
        return Ok(());
    }
    let hdr_len = fr_print(ndo, p, h.len)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdr_len);
    Ok(())
}

/// Prints a Frame Relay frame and returns the length of its header.
/// print-fr.c, fr_print.
pub fn fr_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<u32, Stop> {
    ndo.protocol = "fr";
    match fr_frame(ndo, p, length) {
        Ok(hdr_len) => Ok(hdr_len),
        Err(Goto::Trunc) => {
            nd_print_trunc(ndo)?;
            Ok(0)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

fn fr_frame(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<u32, Goto> {
    let (dlci, addr_len, flags) = match parse_q922_header(p, length) {
        Q922::Valid {
            dlci,
            addr_len,
            flags,
        } => (dlci, addr_len, flags),
        Q922::Invalid => {
            nd_print!(ndo, "Q.922, invalid address")?;
            return Ok(0);
        }
        Q922::Truncated => return Err(Goto::Trunc),
    };
    let addr = addr_len as usize;
    tcheck(p, addr, 1)?;
    if length < addr_len + 1 {
        return Err(Goto::Trunc);
    }
    let control = get_u8(p, addr)?;
    if u16::from(control) != LLC_UI && dlci != 0 {
        // Cisco-style encapsulation with an Ethernet type after the address.
        if tcheck_len(p, addr, 2).is_err() || length < addr_len + 2 {
            nd_print!(ndo, "UI {control:02x}! ")?;
        } else {
            let ether_type = get_be_u16(p, addr)?;
            if ndo.eflag != 0 {
                fr_hdr_print(ndo, length, addr_len, dlci, flags, ether_type)?;
            }
            let payload = after(p, addr + 2);
            let caplen = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            if ethertype_print(
                ndo,
                ether_type,
                payload,
                length - addr_len - 2,
                caplen,
                None,
                None,
            )? {
                return Ok(addr_len + 2);
            }
            // Probably no Ethernet type after all.
            nd_print!(ndo, "UI {control:02x}! ")?;
        }
    }

    tcheck(p, addr + 1, 1)?;
    if length < addr_len + 2 {
        return Err(Goto::Trunc);
    }
    let hdr_len = if get_u8(p, addr + 1)? == 0 {
        // A pad byte after the control byte, used with 3-byte addresses.
        if addr_len != 3 {
            nd_print!(ndo, "Pad! ")?;
        }
        addr_len + 3
    } else {
        if addr_len == 3 {
            nd_print!(ndo, "No pad! ")?;
        }
        addr_len + 2
    };
    let hdr = hdr_len as usize;
    tcheck(p, hdr - 1, 1)?;
    if length < hdr_len {
        return Err(Goto::Trunc);
    }
    let nlpid = get_u8(p, hdr - 1)?;
    if ndo.eflag != 0 {
        fr_hdr_print(ndo, length, addr_len, dlci, flags, nlpid.into())?;
    }
    let payload = after(p, hdr);
    let length = length - hdr_len;

    match nlpid {
        NLPID_IP => ip_print(ndo, payload, length)?,
        NLPID_IP6 => ip6_print(ndo, payload, length)?,
        // The OSI printers need the NLPID.
        NLPID_CLNP | NLPID_ESIS | NLPID_ISIS => isoclns_print(ndo, after(p, hdr - 1), length + 1)?,
        NLPID_SNAP => {
            let caplen = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            if !snap_print(ndo, payload, length, caplen, None, None, 0)? {
                // The original passes the header length as the address
                // length here.
                if ndo.eflag == 0 {
                    fr_hdr_print(ndo, length + hdr_len, hdr_len, dlci, flags, nlpid.into())?;
                }
                if ndo.suppress_default_print == 0 {
                    nd_default_print(ndo, p, length + hdr_len)?;
                }
            }
        }
        NLPID_Q933 => q933_print(ndo, payload, length)?,
        NLPID_MFR => frf15_print(ndo, payload, length)?,
        NLPID_PPP => {
            ppp_print(ndo, payload, length)?;
        }
        _ => {
            if ndo.eflag == 0 {
                fr_hdr_print(ndo, length + hdr_len, addr_len, dlci, flags, nlpid.into())?;
            }
            if ndo.xflag == 0 {
                nd_default_print(ndo, payload, length)?;
            }
        }
    }
    Ok(hdr_len)
}

/// The printer for `DLT_MFR`, multilink Frame Relay of FRF.16.
/// print-fr.c, mfr_if_print.
pub fn mfr_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "mfr";
    // The shortest frame header.
    if h.caplen < 2 {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(h.caplen);
        return Ok(());
    }
    let hdr_len = mfr_print(ndo, p, h.len)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdr_len);
    Ok(())
}

pub const MFR_CTRL_MSG_ADD_LINK: u8 = 1;
pub const MFR_CTRL_MSG_ADD_LINK_ACK: u8 = 2;
pub const MFR_CTRL_MSG_ADD_LINK_REJ: u8 = 3;
pub const MFR_CTRL_MSG_HELLO: u8 = 4;
pub const MFR_CTRL_MSG_HELLO_ACK: u8 = 5;
pub const MFR_CTRL_MSG_REMOVE_LINK: u8 = 6;
pub const MFR_CTRL_MSG_REMOVE_LINK_ACK: u8 = 7;

const MFR_CTRL_MSG_VALUES: &[(u8, &str)] = &[
    (MFR_CTRL_MSG_ADD_LINK, "Add Link"),
    (MFR_CTRL_MSG_ADD_LINK_ACK, "Add Link ACK"),
    (MFR_CTRL_MSG_ADD_LINK_REJ, "Add Link Reject"),
    (MFR_CTRL_MSG_HELLO, "Hello"),
    (MFR_CTRL_MSG_HELLO_ACK, "Hello ACK"),
    (MFR_CTRL_MSG_REMOVE_LINK, "Remove Link"),
    (MFR_CTRL_MSG_REMOVE_LINK_ACK, "Remove Link ACK"),
];

pub const MFR_CTRL_IE_BUNDLE_ID: u8 = 1;
pub const MFR_CTRL_IE_LINK_ID: u8 = 2;
pub const MFR_CTRL_IE_MAGIC_NUM: u8 = 3;
pub const MFR_CTRL_IE_TIMESTAMP: u8 = 5;
pub const MFR_CTRL_IE_VENDOR_EXT: u8 = 6;
pub const MFR_CTRL_IE_CAUSE: u8 = 7;

const MFR_CTRL_IE_VALUES: &[(u8, &str)] = &[
    (MFR_CTRL_IE_BUNDLE_ID, "Bundle ID"),
    (MFR_CTRL_IE_LINK_ID, "Link ID"),
    (MFR_CTRL_IE_MAGIC_NUM, "Magic Number"),
    (MFR_CTRL_IE_TIMESTAMP, "Timestamp"),
    (MFR_CTRL_IE_VENDOR_EXT, "Vendor Extension"),
    (MFR_CTRL_IE_CAUSE, "Cause"),
];

pub const MFR_ID_STRING_MAXLEN: u8 = 50;

/// The type and the length of an information element.
const IE_TLV_HEADER_LEN: u32 = 2;

/// Prints an FRF.16 frame and returns the length of its header.
/// print-fr.c, mfr_print.
pub fn mfr_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<u32, Stop> {
    ndo.protocol = "mfr";
    // The shortest frame header.
    if length < 4 {
        nd_print!(ndo, "[length {length} < 4]")?;
        nd_print_invalid(ndo)?;
        return Ok(length);
    }
    match mfr_frame(ndo, p, length) {
        Ok(hdr_len) => Ok(hdr_len),
        Err(Goto::Trunc) => {
            nd_print_trunc(ndo)?;
            Ok(length)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

fn mfr_frame(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<u32, Goto> {
    tcheck(p, 0, 4)?;
    let first = get_u8(p, 0)?;
    let bec = first & MFR_BEC_MASK;
    let flags = bittok2str_or(FRF_FLAG_VALUES, bec.into(), "none");

    // A Link Integrity Control frame.
    //
    //      7    6    5    4    3    2    1    0
    //    +----+----+----+----+----+----+----+----+
    //    | B  | E  | C=1| 0    0    0    0  | EA |
    //    +----+----+----+----+----+----+----+----+
    //    | 0    0    0    0    0    0    0    0  |
    //    +----+----+----+----+----+----+----+----+
    //    |              message type             |
    //    +----+----+----+----+----+----+----+----+
    if bec == MFR_CTRL_FRAME && get_u8(p, 1)? == 0 {
        let message = get_u8(p, 2)?;
        let name = tok2str(MFR_CTRL_MSG_VALUES, message)
            .map_or_else(|| format!("Unknown Message (0x{message:02x})"), Into::into);
        nd_print!(
            ndo,
            "FRF.16 Control, Flags [{flags}], {name}, length {length}"
        )?;
        let hdr_len = 3;
        if ndo.vflag == 0 {
            return Ok(hdr_len);
        }
        let mut tptr = 3usize;
        let mut tlen = length - 3;
        while tlen > IE_TLV_HEADER_LEN {
            tcheck(p, tptr, 2)?;
            let ie_type = get_u8(p, tptr)?;
            let ie_len = get_u8(p, tptr + 1)?;
            nd_print!(
                ndo,
                "\n\tIE {} ({ie_type}), length {ie_len}: ",
                tok2str(MFR_CTRL_IE_VALUES, ie_type).unwrap_or("Unknown")
            )?;
            // The check against an endless loop.
            if ie_type == 0 || u32::from(ie_len) <= IE_TLV_HEADER_LEN {
                return Ok(hdr_len);
            }
            tcheck(p, tptr, ie_len.into())?;
            tptr += 2;
            // The length of the element counts its header.
            let ie_len = ie_len - 2;
            tlen = tlen.wrapping_sub(IE_TLV_HEADER_LEN);
            match ie_type {
                // FRF.16.1 section 3.4.3.
                MFR_CTRL_IE_MAGIC_NUM => {
                    if ie_len == 4 {
                        nd_print!(ndo, "0x{:08x}", get_be_u32(p, tptr)?)?;
                    } else {
                        nd_print!(ndo, "[IE data length {ie_len} != 4]")?;
                        nd_print_invalid(ndo)?;
                    }
                }
                MFR_CTRL_IE_BUNDLE_ID | MFR_CTRL_IE_LINK_ID => {
                    for idx in 0..ie_len.min(MFR_ID_STRING_MAXLEN) {
                        let c = get_u8(p, tptr + usize::from(idx))?;
                        // The terminating null byte is left out.
                        if c == 0 {
                            break;
                        }
                        fn_print_char(ndo, c)?;
                    }
                }
                // FRF.16.1 section 3.4.4. The format of up to 14 bytes is
                // up to the implementation.
                MFR_CTRL_IE_TIMESTAMP if ie_len > 14 => {
                    nd_print!(ndo, "[Timestamp IE length {ie_len} > 14]")?;
                    nd_print_invalid(ndo)?;
                }
                _ => {
                    if ndo.vflag <= 1 {
                        print_unknown_data(ndo, p, tptr, "\n\t  ", ie_len.into())?;
                    }
                }
            }
            if ndo.vflag > 1 {
                print_unknown_data(ndo, p, tptr, "\n\t  ", ie_len.into())?;
            }
            tlen = tlen.wrapping_sub(ie_len.into());
            tptr += usize::from(ie_len);
        }
        return Ok(hdr_len);
    }

    // A fragment.
    //
    //      7    6    5    4    3    2    1    0
    //    +----+----+----+----+----+----+----+----+
    //    | B  | E  | C=0|seq. (high 4 bits) | EA |
    //    +----+----+----+----+----+----+----+----+
    //    |        sequence  (low 8 bits)         |
    //    +----+----+----+----+----+----+----+----+
    //    |        DLCI (6 bits)        | CR | EA |
    //    +----+----+----+----+----+----+----+----+
    //    |   DLCI (4 bits)   |FECN|BECN| DE | EA |
    //    +----+----+----+----+----+----+----+----+
    let sequence_num = (u16::from(first & 0x1e) << 7) | u16::from(get_u8(p, 1)?);
    // The whole packet or its first fragment.
    if bec == MFR_FRAG_FRAME || bec == MFR_B_BIT {
        nd_print!(ndo, "FRF.16 Frag, seq {sequence_num}, Flags [{flags}], ")?;
        let hdr_len = 2;
        fr_print(ndo, after(p, 2), length - hdr_len)?;
        return Ok(hdr_len);
    }
    // A middle or the last fragment.
    nd_print!(ndo, "FRF.16 Frag, seq {sequence_num}, Flags [{flags}]")?;
    print_unknown_data(ndo, p, 0, "\n\t", length)?;
    Ok(0)
}

// An NLPID of 0xb1 marks the 2-byte FRF.15 header.
//
//      7    6    5    4    3    2    1    0
//    +----+----+----+----+----+----+----+----+
//    ~              Q.922 header             ~
//    +----+----+----+----+----+----+----+----+
//    |             NLPID (8 bits)            | NLPID=0xb1
//    +----+----+----+----+----+----+----+----+
//    | B  | E  | C  |seq. (high 4 bits) | R  |
//    +----+----+----+----+----+----+----+----+
//    |        sequence  (low 8 bits)         |
//    +----+----+----+----+----+----+----+----+

pub const FR_FRF15_FRAGTYPE: u8 = 0x01;

/// print-fr.c, frf15_print. The original decodes nothing past the header.
fn frf15_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    if length < 2 {
        return nd_print_trunc(ndo);
    }
    let first = get_u8(p, 0)?;
    let flags = first & MFR_BEC_MASK;
    let sequence_num = (u16::from(first & 0x1e) << 7) | u16::from(get_u8(p, 1)?);
    nd_print!(
        ndo,
        "FRF.15, seq 0x{sequence_num:03x}, Flags [{}],{} Fragmentation, length {length}",
        bittok2str_or(FRF_FLAG_VALUES, flags.into(), "none"),
        if first & FR_FRF15_FRAGTYPE != 0 {
            "Interface"
        } else {
            "End-to-End"
        }
    )
}

// The message types of Q.933, which follow the call reference. Call
// establishment first.
pub const MSG_TYPE_ESC_TO_NATIONAL: u8 = 0x00;
pub const MSG_TYPE_ALERT: u8 = 0x01;
pub const MSG_TYPE_CALL_PROCEEDING: u8 = 0x02;
pub const MSG_TYPE_CONNECT: u8 = 0x07;
pub const MSG_TYPE_CONNECT_ACK: u8 = 0x0F;
pub const MSG_TYPE_PROGRESS: u8 = 0x03;
pub const MSG_TYPE_SETUP: u8 = 0x05;
// Call clearing.
pub const MSG_TYPE_DISCONNECT: u8 = 0x45;
pub const MSG_TYPE_RELEASE: u8 = 0x4D;
pub const MSG_TYPE_RELEASE_COMPLETE: u8 = 0x5A;
pub const MSG_TYPE_RESTART: u8 = 0x46;
pub const MSG_TYPE_RESTART_ACK: u8 = 0x4E;
// Status.
pub const MSG_TYPE_STATUS: u8 = 0x7D;
pub const MSG_TYPE_STATUS_ENQ: u8 = 0x75;

const FR_Q933_MSG_VALUES: &[(u8, &str)] = &[
    (MSG_TYPE_ESC_TO_NATIONAL, "ESC to National"),
    (MSG_TYPE_ALERT, "Alert"),
    (MSG_TYPE_CALL_PROCEEDING, "Call proceeding"),
    (MSG_TYPE_CONNECT, "Connect"),
    (MSG_TYPE_CONNECT_ACK, "Connect ACK"),
    (MSG_TYPE_PROGRESS, "Progress"),
    (MSG_TYPE_SETUP, "Setup"),
    (MSG_TYPE_DISCONNECT, "Disconnect"),
    (MSG_TYPE_RELEASE, "Release"),
    (MSG_TYPE_RELEASE_COMPLETE, "Release Complete"),
    (MSG_TYPE_RESTART, "Restart"),
    (MSG_TYPE_RESTART_ACK, "Restart ACK"),
    (MSG_TYPE_STATUS, "Status Reply"),
    (MSG_TYPE_STATUS_ENQ, "Status Enquiry"),
];

/// print-fr.c, IE_IS_SINGLE_OCTET.
fn ie_is_single_octet(iecode: u8) -> bool {
    iecode & 0x80 != 0
}

/// print-fr.c, IE_IS_SHIFT.
fn ie_is_shift(iecode: u8) -> bool {
    iecode & 0xf0 == 0x90
}

/// print-fr.c, IE_SHIFT_IS_LOCKING.
fn ie_shift_is_locking(iecode: u8) -> bool {
    iecode & 0x08 == 0
}

/// print-fr.c, IE_SHIFT_CODESET.
fn ie_shift_codeset(iecode: u8) -> u8 {
    iecode & 0x07
}

pub const FR_LMI_ANSI_REPORT_TYPE_IE: u8 = 0x01;
pub const FR_LMI_ANSI_LINK_VERIFY_IE_91: u8 = 0x19;
pub const FR_LMI_ANSI_LINK_VERIFY_IE: u8 = 0x03;
pub const FR_LMI_ANSI_PVC_STATUS_IE: u8 = 0x07;

pub const FR_LMI_CCITT_REPORT_TYPE_IE: u8 = 0x51;
pub const FR_LMI_CCITT_LINK_VERIFY_IE: u8 = 0x53;
pub const FR_LMI_CCITT_PVC_STATUS_IE: u8 = 0x57;

const FR_Q933_IE_VALUES_CODESET_0_5: &[(u8, &str)] = &[
    (FR_LMI_ANSI_REPORT_TYPE_IE, "ANSI Report Type"),
    (FR_LMI_ANSI_LINK_VERIFY_IE_91, "ANSI Link Verify"),
    (FR_LMI_ANSI_LINK_VERIFY_IE, "ANSI Link Verify"),
    (FR_LMI_ANSI_PVC_STATUS_IE, "ANSI PVC Status"),
    (FR_LMI_CCITT_REPORT_TYPE_IE, "CCITT Report Type"),
    (FR_LMI_CCITT_LINK_VERIFY_IE, "CCITT Link Verify"),
    (FR_LMI_CCITT_PVC_STATUS_IE, "CCITT PVC Status"),
];

pub const FR_LMI_REPORT_TYPE_IE_FULL_STATUS: u8 = 0;
pub const FR_LMI_REPORT_TYPE_IE_LINK_VERIFY: u8 = 1;
pub const FR_LMI_REPORT_TYPE_IE_ASYNC_PVC: u8 = 2;

const FR_LMI_REPORT_TYPE_IE_VALUES: &[(u8, &str)] = &[
    (FR_LMI_REPORT_TYPE_IE_FULL_STATUS, "Full Status"),
    (FR_LMI_REPORT_TYPE_IE_LINK_VERIFY, "Link verify"),
    (FR_LMI_REPORT_TYPE_IE_ASYNC_PVC, "Async PVC Status"),
];

/// The original decodes only the codesets 0 and 5. print-fr.c,
/// fr_q933_ie_codesets and fr_q933_print_ie_codeset.
fn decodes_codeset(codeset: u8) -> bool {
    codeset == 0 || codeset == 5
}

/// Prints Q.931 and Q.933 messages. `p` starts at the length of the call
/// reference. print-fr.c, q933_print.
pub fn q933_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "q.933";
    if ndo.eflag == 0 {
        nd_print!(ndo, "Q.933")?;
    }
    // A cut header names the length.
    let short = |ndo: &mut Netdissect, olen: u32| {
        if ndo.eflag == 0 {
            nd_print!(ndo, ", ")?;
        }
        nd_print!(ndo, "length {olen}")?;
        nd_print_trunc(ndo)
    };
    let olen = length;
    let mut length = length;
    let mut i = 0usize;
    let mut next = |length: &mut u32| -> Option<u8> {
        let byte = p.get(i).copied().filter(|_| *length != 0)?;
        i += 1;
        *length -= 1;
        Some(byte)
    };

    let Some(first) = next(&mut length) else {
        return short(ndo, olen);
    };
    let call_ref_length = first & 0x0f;
    let mut call_ref = Vec::with_capacity(call_ref_length.into());
    for _ in 0..call_ref_length {
        let Some(byte) = next(&mut length) else {
            return short(ndo, olen);
        };
        call_ref.push(byte);
    }
    let Some(msgtype) = next(&mut length) else {
        return short(ndo, olen);
    };

    // A message may start with a shift.
    let mut codeset = 0;
    let mut is_ansi = false;
    let mut non_locking_shift = 0;
    let mut unshift_codeset = codeset;
    if length != 0 {
        let Some(&iecode) = p.get(i) else {
            return short(ndo, olen);
        };
        if ie_is_shift(iecode) {
            i += 1;
            length -= 1;
            codeset = ie_shift_codeset(iecode);
            if ie_shift_is_locking(iecode) {
                // A locking shift to codeset 5 is T1.617 Annex D. The
                // codeset is for any national variant.
                if codeset == 5 {
                    is_ansi = true;
                }
            } else {
                // A non-locking shift ends after the next element.
                non_locking_shift = 1;
                unshift_codeset = 0;
            }
        }
    }

    if ndo.eflag == 0 {
        nd_print!(ndo, ", ")?;
    }
    nd_print!(
        ndo,
        "{}, codeset {codeset}",
        if is_ansi { "ANSI" } else { "CCITT" }
    )?;
    // The original checks the byte at the current position, which is
    // the first element, for a dummy call reference.
    if call_ref_length != 0 && (call_ref_length > 1 || get_u8(p, i)? != 0) {
        nd_print!(ndo, ", Call Ref: 0x")?;
        for byte in &call_ref {
            nd_print!(ndo, "{byte:02x}")?;
        }
    }
    if ndo.vflag != 0 {
        nd_print!(
            ndo,
            ", {} (0x{msgtype:02x}), length {olen}",
            tok2str(FR_Q933_MSG_VALUES, msgtype).unwrap_or("unknown message")
        )?;
    } else {
        match tok2str(FR_Q933_MSG_VALUES, msgtype) {
            Some(name) => nd_print!(ndo, ", {name}")?,
            None => nd_print!(ndo, ", unknown message 0x{msgtype:02x}")?,
        }
    }

    // A cut element names the length without -v.
    let cut = |ndo: &mut Netdissect| {
        if ndo.vflag == 0 {
            nd_print!(ndo, ", length {olen}")?;
        }
        nd_print_trunc(ndo)
    };
    while length != 0 {
        match non_locking_shift {
            // The shift applies to this element.
            1 => non_locking_shift = 2,
            2 => {
                codeset = unshift_codeset;
                non_locking_shift = 0;
            }
            _ => {}
        }
        let Some(&iecode) = p.get(i) else {
            return cut(ndo);
        };
        i += 1;
        length -= 1;

        if ie_is_single_octet(iecode) {
            if ie_is_shift(iecode) {
                if ie_shift_is_locking(iecode) {
                    non_locking_shift = 0;
                } else {
                    non_locking_shift = 1;
                    unshift_codeset = codeset;
                }
                codeset = ie_shift_codeset(iecode);
            }
            continue;
        }
        let Some(&ielength) = p.get(i).filter(|_| length != 0) else {
            return cut(ndo);
        };
        i += 1;
        length -= 1;
        // Only -v decodes every element. The status of a DLCI and the
        // link verification print without it too.
        if ndo.vflag != 0 {
            let name = if decodes_codeset(codeset) {
                tok2str(FR_Q933_IE_VALUES_CODESET_0_5, iecode)
            } else {
                None
            };
            nd_print!(
                ndo,
                "\n\t{} IE (0x{iecode:02x}), length {ielength}: ",
                name.unwrap_or("unknown")
            )?;
        }
        if iecode == 0 || ielength == 0 {
            return Ok(());
        }
        if length < u32::from(ielength) || tcheck_len(p, i, ielength.into()).is_err() {
            return cut(ndo);
        }
        let ie = after(p, i);
        let known =
            decodes_codeset(codeset) && fr_q933_print_ie_codeset_0_5(ndo, iecode, ielength, ie)?;
        if known {
            if ndo.vflag > 1 {
                print_unknown_data(ndo, ie, 0, "\n\t  ", ielength.into())?;
            }
        } else if ndo.vflag >= 1 {
            print_unknown_data(ndo, ie, 0, "\n\t", ielength.into())?;
        }
        length -= u32::from(ielength);
        i += usize::from(ielength);
    }
    if ndo.vflag == 0 {
        nd_print!(ndo, ", length {olen}")?;
    }
    Ok(())
}

/// Prints an element of the codesets 0 and 5 and returns whether the
/// original knows it. `p` has `ielength` bytes. print-fr.c,
/// fr_q933_print_ie_codeset_0_5.
fn fr_q933_print_ie_codeset_0_5(
    ndo: &mut Netdissect,
    iecode: u8,
    ielength: u8,
    p: &[u8],
) -> Result<bool, Stop> {
    let byte = |i: u8| get_u8(p, i.into());
    match iecode {
        FR_LMI_ANSI_REPORT_TYPE_IE | FR_LMI_CCITT_REPORT_TYPE_IE => {
            if ndo.vflag != 0 {
                let report = byte(0)?;
                nd_print!(
                    ndo,
                    "{} ({report})",
                    tok2str(FR_LMI_REPORT_TYPE_IE_VALUES, report).unwrap_or("unknown")
                )?;
            }
        }
        FR_LMI_ANSI_LINK_VERIFY_IE
        | FR_LMI_CCITT_LINK_VERIFY_IE
        | FR_LMI_ANSI_LINK_VERIFY_IE_91 => {
            if ndo.vflag == 0 {
                nd_print!(ndo, ", ")?;
            }
            if ielength < 2 {
                nd_print!(ndo, "Invalid LINK VERIFY IE")?;
            } else {
                nd_print!(ndo, "TX Seq: {:3}, RX Seq: {:3}", byte(0)?, byte(1)?)?;
            }
        }
        FR_LMI_ANSI_PVC_STATUS_IE | FR_LMI_CCITT_PVC_STATUS_IE => {
            if ndo.vflag == 0 {
                nd_print!(ndo, ", ")?;
            }
            // Every byte of the DLCI but the last has the high bit clear.
            let ext = |i: u8| byte(i).map(|b| b & 0x80 != 0);
            let invalid = ielength < 3
                || ext(0)?
                || (ielength == 3 && !ext(1)?)
                || (ielength == 4 && (ext(1)? || !ext(2)?))
                || (ielength == 5 && (ext(1)? || ext(2)? || !ext(3)?))
                || ielength > 5
                || !ext(ielength - 1)?;
            if invalid {
                nd_print!(ndo, "Invalid DLCI in PVC STATUS IE")?;
                return Ok(true);
            }
            let mut dlci = (u32::from(byte(0)? & 0x3f) << 4) | (u32::from(byte(1)? & 0x78) >> 3);
            if ielength == 4 {
                dlci = (dlci << 6) | (u32::from(byte(2)? & 0x7e) >> 1);
            } else if ielength == 5 {
                dlci =
                    (dlci << 13) | u32::from(byte(2)? & 0x7f) | (u32::from(byte(3)? & 0x7e) >> 1);
            }
            let status = byte(ielength - 1)?;
            nd_print!(
                ndo,
                "DLCI {dlci}: status {}{}",
                if status & 0x8 != 0 { "New, " } else { "" },
                if status & 0x2 != 0 {
                    "Active"
                } else {
                    "Inactive"
                }
            )?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-fr.c");
        let defines = c_defines(&source);
        let constants = rust_constants(include_str!("print_fr.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables = [
            (values(FR_HEADER_FLAG_VALUES), "fr_header_flag_values"),
            (values(FRF_FLAG_VALUES), "frf_flag_values"),
            (values(MFR_CTRL_MSG_VALUES), "mfr_ctrl_msg_values"),
            (values(MFR_CTRL_IE_VALUES), "mfr_ctrl_ie_values"),
            (values(FR_Q933_MSG_VALUES), "fr_q933_msg_values"),
            (
                values(FR_Q933_IE_VALUES_CODESET_0_5),
                "fr_q933_ie_values_codeset_0_5",
            ),
            (
                values(FR_LMI_REPORT_TYPE_IE_VALUES),
                "fr_lmi_report_type_ie_values",
            ),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    /// The flags of a run.
    #[derive(Clone, Copy, Default)]
    struct Flags {
        e: u32,
        q: u32,
        v: u32,
        x: u32,
    }

    const PLAIN: Flags = Flags {
        e: 0,
        q: 0,
        v: 0,
        x: 0,
    };
    const X: Flags = Flags { x: 1, ..PLAIN };
    const V: Flags = Flags { v: 1, ..PLAIN };
    const VV: Flags = Flags { v: 2, ..PLAIN };

    /// The output of `print` with -n and the flags.
    fn output(flags: Flags, print: impl FnOnce(&mut Netdissect) -> PrintResult) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.eflag = flags.e;
            ndo.qflag = flags.q;
            ndo.vflag = flags.v;
            ndo.xflag = flags.x;
            if let Err(stop) = print(&mut ndo) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn len(data: &[u8]) -> u32 {
        u32::try_from(data.len()).expect("a small frame")
    }

    /// The output of fr_print with the length of `p` and the header length
    /// it returns.
    fn fr_len(p: &[u8], length: u32, flags: Flags) -> (String, u32) {
        let mut hdr_len = u32::MAX;
        let text = output(flags, |ndo| {
            hdr_len = fr_print(ndo, p, length)?;
            Ok(())
        });
        (text, hdr_len)
    }

    fn fr(p: &[u8], flags: Flags) -> (String, u32) {
        fr_len(p, len(p), flags)
    }

    /// The output of mfr_print and the header length it returns.
    fn mfr(p: &[u8], length: u32, flags: Flags) -> (String, u32) {
        let mut hdr_len = u32::MAX;
        let text = output(flags, |ndo| {
            hdr_len = mfr_print(ndo, p, length)?;
            Ok(())
        });
        (text, hdr_len)
    }

    fn q933(p: &[u8], length: u32, flags: Flags) -> String {
        output(flags, |ndo| q933_print(ndo, p, length))
    }

    #[test]
    fn q922_addresses() {
        // The DLCI 100 in two bytes.
        assert_eq!(q922_string(&[0x18, 0x41], 2), "DLCI 100");
        assert_eq!(q922_string(&[0x18, 0x40, 0x03], 3), "DLCI 6400");
        assert_eq!(q922_string(&[0x18, 0x40, 0x04, 0x05], 4), "DLCI 819329");
        assert_eq!(
            q922_string(&[0x18, 0x40, 0x04, 0x04, 0x01], 5),
            "<Invalid DLCI>"
        );
        assert_eq!(q922_string(&[0x19, 0x41], 2), "<Invalid DLCI>");
        assert_eq!(q922_string(&[0x18], 2), "<Truncated>");
        assert_eq!(q922_string(&[0x18, 0x41], 1), "<Truncated>");
        assert_eq!(q922_string(&[0x18, 0x40, 0x04, 0x05], 3), "<Truncated>");
        assert_eq!(q922_string(&[], 0), "<Truncated>");
    }

    const HEADER: &str = "Q.922, hdr-len 2, DLCI 100, Flags [none]";

    #[test]
    fn frame_headers() {
        let frame = [0x18, 0x41, 0x03, 0x11, 0xaa, 0xbb];
        assert_eq!(
            fr(&frame, X),
            (format!("{HEADER}, NLPID unknown (0x11), length 6: "), 4)
        );
        // The payload of an unknown NLPID is dumped with ASCII.
        let text = fr(&frame, PLAIN).0;
        assert!(
            text.starts_with(&format!(
                "{HEADER}, NLPID unknown (0x11), length 6: \n\t0x0000:  aabb "
            )),
            "{text}"
        );
        assert!(text.ends_with(" .."), "{text}");
        // With -e the header comes first, and the default case prints no
        // header again.
        assert_eq!(
            fr(&frame, Flags { e: 1, ..X }).0,
            format!("{HEADER}, NLPID unknown (0x11), length 6: ")
        );
        assert_eq!(
            fr(&frame, Flags { q: 1, ..X }).0,
            "Q.922, DLCI 100, length 6: "
        );
        let flagged = [0x1a, 0x4f, 0x03, 0x11];
        assert_eq!(
            fr(&flagged, X).0,
            "Q.922, hdr-len 2, DLCI 100, Flags [C!, DE, BECN, FECN], NLPID unknown (0x11), \
             length 4: "
        );
        let padded = [0x18, 0x41, 0x03, 0x00, 0x11];
        assert_eq!(
            fr(&padded, X),
            (
                format!("Pad! {HEADER}, NLPID unknown (0x11), length 5: "),
                5
            )
        );
        let long = [0x18, 0x40, 0x03, 0x03, 0x11];
        assert_eq!(
            fr(&long, X),
            (
                "No pad! Q.922, hdr-len 3, DLCI 6400, Flags [sdlcore], NLPID unknown (0x11), \
                 length 5: "
                    .into(),
                5
            )
        );
        let long_padded = [0x18, 0x40, 0x03, 0x03, 0x00, 0x11];
        assert_eq!(fr(&long_padded, X).1, 6);
    }

    #[test]
    fn bad_frames() {
        assert_eq!(
            fr(&[0x19, 0x41, 0x03], X),
            ("Q.922, invalid address".into(), 0)
        );
        assert_eq!(fr(&[0x18], X), (" [|fr]".into(), 0));
        assert_eq!(fr(&[0x18, 0x41], X), (" [|fr]".into(), 0));
        assert_eq!(fr(&[0x18, 0x41, 0x03], X), (" [|fr]".into(), 0));
        // The pad byte is reported before the NLPID is missed.
        assert_eq!(fr(&[0x18, 0x41, 0x03, 0x00], X), ("Pad!  [|fr]".into(), 0));
        // A control byte other than UI with no room for an Ethernet type.
        assert_eq!(fr(&[0x18, 0x41, 0x05], X), ("UI 05!  [|fr]".into(), 0));
        // The length counts, too.
        assert_eq!(
            fr_len(&[0x18, 0x41, 0x03, 0x11], 3, X),
            (" [|fr]".into(), 0)
        );
        assert_eq!(fr_len(&[0x18, 0x41, 0x03], 2, X), (" [|fr]".into(), 0));
    }

    #[test]
    fn cisco_encapsulation() {
        // An Ethernet type without a printer is probably no Ethernet type,
        // and the frame goes on as one with an NLPID.
        let frame = [0x18, 0x41, 0x12, 0x34, 0x00];
        assert_eq!(
            fr(&frame, Flags { e: 1, ..X }),
            (
                format!(
                    "{HEADER}, cisco-ethertype unknown (0x1234), length 5: UI 12! \
                     {HEADER}, NLPID unknown (0x34), length 5: "
                ),
                4
            )
        );
        assert_eq!(
            fr(&frame, X).0,
            format!("UI 12! {HEADER}, NLPID unknown (0x34), length 5: ")
        );
        // The DLCI 0 of LMI never has one.
        assert_eq!(
            fr(&[0x00, 0x01, 0x12, 0x34], X),
            (
                "Q.922, hdr-len 2, DLCI 0, Flags [none], NLPID unknown (0x34), length 4: ".into(),
                4
            )
        );
        // A known type ends the header after it.
        let ip = [0x18, 0x41, 0x08, 0x00, 0x45];
        let (text, hdr_len) = fr(&ip, Flags { e: 1, ..X });
        assert!(
            text.starts_with(&format!(
                "{HEADER}, cisco-ethertype IPv4 (0x0800), length 5: "
            )),
            "{text}"
        );
        assert!(!text.contains("UI 08!"), "{text}");
        assert_eq!(hdr_len, 4);
    }

    #[test]
    fn frf15_fragments() {
        let frame = [0x18, 0x41, 0x03, 0xb1, 0x83, 0x45];
        assert_eq!(
            fr(&frame, X),
            (
                "FRF.15, seq 0x145, Flags [Begin],Interface Fragmentation, length 2".into(),
                4
            )
        );
        let frame = [0x18, 0x41, 0x03, 0xb1, 0x60, 0x00];
        assert_eq!(
            fr(&frame, X).0,
            "FRF.15, seq 0x000, Flags [End, Control],End-to-End Fragmentation, length 2"
        );
        assert_eq!(fr(&frame[..5], X).0, " [|fr]");
    }

    const CONTROL: &str = "FRF.16 Control, Flags [Begin, End, Control]";

    #[test]
    fn mfr_control_frames() {
        assert_eq!(
            mfr(&[0xe1, 0], 2, V),
            ("[length 2 < 4] (invalid)".into(), 2)
        );
        assert_eq!(mfr(&[0xe1, 0, 1], 4, V), (" [|mfr]".into(), 4));
        assert_eq!(
            mfr(&[0xe1, 0, 4, 0], 4, PLAIN),
            (format!("{CONTROL}, Hello, length 4"), 3)
        );
        assert_eq!(
            mfr(&[0xe1, 0, 9, 0], 4, PLAIN).0,
            format!("{CONTROL}, Unknown Message (0x09), length 4")
        );
        let mut frame = vec![0xe1, 0, 1];
        frame.extend([0x01, 0x06, 0x61, 0x62, 0x00, 0x63]);
        frame.extend([0x03, 0x06, 0xde, 0xad, 0xbe, 0xef]);
        frame.extend([0x05, 0x04, 0x11, 0x22]);
        frame.extend([0x63, 0x03, 0x99]);
        let head = format!("{CONTROL}, Add Link, length 22");
        assert_eq!(
            mfr(&frame, len(&frame), V),
            (
                format!(
                    "{head}\n\tIE Bundle ID (1), length 6: ab\
                     \n\tIE Magic Number (3), length 6: 0xdeadbeef\
                     \n\tIE Timestamp (5), length 4: \n\t  0x0000:  1122\
                     \n\tIE Unknown (99), length 3: \n\t  0x0000:  99"
                ),
                3
            )
        );
        assert_eq!(
            mfr(&frame, len(&frame), VV).0,
            format!(
                "{head}\n\tIE Bundle ID (1), length 6: ab\n\t  0x0000:  6162 0063\
                 \n\tIE Magic Number (3), length 6: 0xdeadbeef\n\t  0x0000:  dead beef\
                 \n\tIE Timestamp (5), length 4: \n\t  0x0000:  1122\
                 \n\tIE Unknown (99), length 3: \n\t  0x0000:  99"
            )
        );
        // A claimed length past the frame ends at the label `trunc`.
        let (text, hdr_len) = mfr(&frame, 30, V);
        assert!(text.ends_with("0x0000:  99 [|mfr]"), "{text}");
        assert_eq!(hdr_len, 30);
    }

    #[test]
    fn mfr_bad_elements() {
        let mut frame = vec![0xe1, 0, 1, 0x05, 17];
        frame.extend([0; 15]);
        let text = mfr(&frame, len(&frame), V).0;
        assert!(
            text.ends_with(
                "\n\tIE Timestamp (5), length 17: [Timestamp IE length 15 > 14] (invalid)"
            ),
            "{text}"
        );
        let frame = [0xe1, 0, 1, 0x03, 0x05, 1, 2, 3];
        let text = mfr(&frame, len(&frame), V).0;
        assert!(
            text.ends_with("length 5: [IE data length 3 != 4] (invalid)"),
            "{text}"
        );
        // A short element and a type 0 end the loop.
        let frame = [0xe1, 0, 1, 0x01, 0x02, 0x01, 0x03, 0x00];
        assert_eq!(
            mfr(&frame, len(&frame), V).0,
            format!("{CONTROL}, Add Link, length 8\n\tIE Bundle ID (1), length 2: ")
        );
        let frame = [0xe1, 0, 1, 0x00, 0x05, 0, 0, 0];
        assert!(
            mfr(&frame, len(&frame), V)
                .0
                .ends_with("\n\tIE Unknown (0), length 5: ")
        );
        // A name stops after 50 characters.
        let mut frame = vec![0xe1, 0, 1, 0x02, 62];
        frame.extend([0x6e; 60]);
        let text = mfr(&frame, len(&frame), V).0;
        assert!(
            text.ends_with(&format!("IE Link ID (2), length 62: {}", "n".repeat(50))),
            "{text}"
        );
    }

    #[test]
    fn mfr_fragments() {
        let frame = [0xc2, 0x05, 0x18, 0x41, 0x03, 0x11, 0xaa];
        assert_eq!(
            mfr(&frame, len(&frame), X),
            (
                format!(
                    "FRF.16 Frag, seq 261, Flags [Begin, End], \
                     {HEADER}, NLPID unknown (0x11), length 5: "
                ),
                2
            )
        );
        let frame = [0x02, 0x05, 0xaa, 0xbb];
        assert_eq!(
            mfr(&frame, len(&frame), X),
            (
                "FRF.16 Frag, seq 261, Flags [none]\n\t0x0000:  0205 aabb".into(),
                0
            )
        );
        let frame = [0x41, 0x05, 0xaa, 0xbb];
        assert!(
            mfr(&frame, 4, X)
                .0
                .starts_with("FRF.16 Frag, seq 5, Flags [End]\n\t")
        );
    }

    /// A Q.933 Status Enquiry of LMI after a locking shift to codeset 5.
    const ENQUIRY: [u8; 10] = [0x00, 0x75, 0x95, 0x01, 0x01, 0x01, 0x03, 0x02, 0x05, 0x04];

    #[test]
    fn q933_messages() {
        assert_eq!(
            q933(&ENQUIRY, 10, PLAIN),
            "Q.933, ANSI, codeset 5, Status Enquiry, TX Seq:   5, RX Seq:   4, length 10"
        );
        assert_eq!(
            q933(&ENQUIRY, 10, V),
            "Q.933, ANSI, codeset 5, Status Enquiry (0x75), length 10\
             \n\tANSI Report Type IE (0x01), length 1: Link verify (1)\
             \n\tANSI Link Verify IE (0x03), length 2: TX Seq:   5, RX Seq:   4"
        );
        assert_eq!(
            q933(&ENQUIRY, 10, VV),
            "Q.933, ANSI, codeset 5, Status Enquiry (0x75), length 10\
             \n\tANSI Report Type IE (0x01), length 1: Link verify (1)\n\t  0x0000:  01\
             \n\tANSI Link Verify IE (0x03), length 2: TX Seq:   5, RX Seq:   4\
             \n\t  0x0000:  0504"
        );
        assert_eq!(
            q933(&ENQUIRY, 10, Flags { e: 1, ..PLAIN }),
            "ANSI, codeset 5, Status Enquiry, TX Seq:   5, RX Seq:   4, length 10"
        );
        assert_eq!(
            q933(&[0x00, 0x99], 2, PLAIN),
            "Q.933, CCITT, codeset 0, unknown message 0x99, length 2"
        );
        assert_eq!(
            q933(&[0x00, 0x99], 2, V),
            "Q.933, CCITT, codeset 0, unknown message (0x99), length 2"
        );
    }

    #[test]
    fn q933_call_references() {
        assert_eq!(
            q933(&[0x02, 0xab, 0xcd, 0x7d], 4, PLAIN),
            "Q.933, CCITT, codeset 0, Call Ref: 0xabcd, Status Reply, length 4"
        );
        // The original takes the byte after the message type for the call
        // reference of one byte.
        assert_eq!(
            q933(&[0x01, 0x05, 0x75, 0x00], 3, PLAIN),
            "Q.933, CCITT, codeset 0, Status Enquiry, length 3"
        );
        assert_eq!(
            q933(&[0x01, 0x05, 0x75, 0x07], 3, PLAIN),
            "Q.933, CCITT, codeset 0, Call Ref: 0x05, Status Enquiry, length 3"
        );
        assert_eq!(
            q933(&[0x01, 0x05, 0x75], 3, PLAIN),
            "Q.933, CCITT, codeset 0 [Truncated]"
        );
        // A cut header names the length.
        assert_eq!(q933(&[], 0, PLAIN), "Q.933, length 0 [|q.933]");
        assert_eq!(q933(&[0x00], 0, PLAIN), "Q.933, length 0 [|q.933]");
        assert_eq!(q933(&[0x02, 0xab], 5, PLAIN), "Q.933, length 5 [|q.933]");
        assert_eq!(q933(&[0x02, 0xab, 0xcd], 3, V), "Q.933, length 3 [|q.933]");
        assert_eq!(
            q933(&[0x00], 1, Flags { e: 1, ..PLAIN }),
            "length 1 [|q.933]"
        );
        // The peek for a shift after the message type.
        assert_eq!(q933(&[0x00, 0x75], 3, V), "Q.933, length 3 [|q.933]");
    }

    #[test]
    fn q933_shifts() {
        // A non-locking shift to codeset 6 covers the next element only.
        let message = [0x00, 0x75, 0x9e, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00];
        assert_eq!(
            q933(&message, 9, V),
            "Q.933, CCITT, codeset 6, Status Enquiry (0x75), length 9\
             \n\tunknown IE (0x01), length 1: \n\t0x0000:  00\
             \n\tANSI Report Type IE (0x01), length 1: Full Status (0)"
        );
        // The same inside the elements, and a locking shift stays.
        let message = [
            0x00, 0x75, 0xa1, 0x9e, 0x01, 0x01, 0x00, 0x01, 0x01, 0x02, 0x96, 0x01, 0x01, 0x00,
        ];
        assert_eq!(
            q933(&message, 14, V),
            "Q.933, CCITT, codeset 0, Status Enquiry (0x75), length 14\
             \n\tunknown IE (0x01), length 1: \n\t0x0000:  00\
             \n\tANSI Report Type IE (0x01), length 1: Async PVC Status (2)\
             \n\tunknown IE (0x01), length 1: \n\t0x0000:  00"
        );
        // A locking shift to another codeset is no ANSI message.
        assert!(q933(&[0x00, 0x75, 0x96], 3, V).starts_with("Q.933, CCITT, codeset 6,"));
    }

    #[test]
    fn q933_elements() {
        let message = |ie: &[u8]| {
            let mut m = vec![0x00, 0x7d];
            m.extend_from_slice(ie);
            m
        };
        let status = |ie: &[u8], flags| {
            let m = message(ie);
            q933(&m, len(&m), flags)
        };
        assert_eq!(
            status(&[0x07, 3, 0x06, 0xa0, 0x8a], PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply, DLCI 100: status New, Active, length 7"
        );
        assert!(
            status(&[0x57, 3, 0x06, 0xa0, 0x8a], V).ends_with(
                "\n\tCCITT PVC Status IE (0x57), length 3: DLCI 100: status New, Active"
            )
        );
        assert!(
            status(&[0x07, 4, 0x06, 0x20, 0x83, 0x80], V).ends_with("DLCI 6401: status Inactive")
        );
        assert!(
            status(&[0x07, 5, 0x06, 0x20, 0x05, 0x83, 0x82], V)
                .ends_with("DLCI 819205: status Active")
        );
        for bad in [
            &[0x07, 2, 0x06, 0xa0][..],
            &[0x07, 3, 0x86, 0xa0, 0x8a],
            &[0x07, 3, 0x06, 0x20, 0x8a],
            &[0x07, 3, 0x06, 0xa0, 0x0a],
            &[0x07, 4, 0x06, 0xa0, 0x83, 0x80],
            &[0x07, 4, 0x06, 0x20, 0x03, 0x80],
            &[0x07, 5, 0x06, 0x20, 0x85, 0x83, 0x82],
            &[0x07, 5, 0x06, 0x20, 0x05, 0x03, 0x82],
            &[0x07, 6, 0x06, 0x20, 0x05, 0x03, 0x03, 0x82],
        ] {
            assert!(
                status(bad, V).ends_with(": Invalid DLCI in PVC STATUS IE"),
                "{bad:?}"
            );
        }
        assert_eq!(
            status(&[0x53, 1, 0x05], PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply, Invalid LINK VERIFY IE, length 5"
        );
        assert!(status(&[0x19, 2, 200, 7], V).ends_with("TX Seq: 200, RX Seq:   7"));
        assert!(status(&[0x51, 1, 9], V).ends_with("length 1: unknown (9)"));
        // An element without a decoder is dumped from -v on.
        assert_eq!(
            status(&[0x08, 2, 0x12, 0x34], PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply, length 6"
        );
        assert!(
            status(&[0x08, 2, 0x12, 0x34], V)
                .ends_with("unknown IE (0x08), length 2: \n\t0x0000:  1234")
        );
        // An element of length 0 or of code 0 ends the message.
        assert_eq!(
            status(&[0x07, 0, 0x07], PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply"
        );
        assert_eq!(
            status(&[0x00, 1, 0x07], PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply"
        );
        // A cut element names the length without -v.
        assert_eq!(
            status(&[0x07, 3, 0x06], PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply, length 5 [|q.933]"
        );
        assert!(status(&[0x07, 3, 0x06], V).ends_with("length 3:  [|q.933]"));
        assert_eq!(
            q933(&message(&[0x07]), 4, PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply, length 4 [|q.933]"
        );
        assert_eq!(
            q933(&message(&[0x07, 3, 0x06]), 8, PLAIN),
            "Q.933, CCITT, codeset 0, Status Reply, length 8 [|q.933]"
        );
    }

    #[test]
    fn hostile_frames_do_not_panic() {
        let filler: Vec<u8> = (0u8..48).map(|i| i.wrapping_mul(0x5b) ^ 0x30).collect();
        let heads: [&[u8]; 8] = [
            &[0x18, 0x41, 0x03, 0x08],
            &[0x18, 0x41, 0x03, 0x80],
            &[0x18, 0x41, 0x03, 0xb1],
            &[0x18, 0x41, 0x03, 0x81],
            &[0x18, 0x40, 0x03, 0x00, 0x03, 0xcc],
            &[0x18, 0x41, 0x08, 0x00],
            &[0xe1, 0x00, 0x01],
            &[0xc2, 0x05, 0x18, 0x41, 0x03, 0x08],
        ];
        for head in heads {
            for seed in 0..4u8 {
                let mut frame = head.to_vec();
                frame.extend(filler.iter().map(|b| b.wrapping_add(seed.wrapping_mul(17))));
                for end in 0..frame.len() {
                    let part = &frame[..end];
                    for length in [0, 1, 4, len(part), 0xffff, u32::MAX] {
                        for v in [0, 2] {
                            for e in [0, 1] {
                                let flags = Flags { e, v, ..PLAIN };
                                fr_len(part, length, flags);
                                mfr(part, length, flags);
                                q933(part, length, flags);
                                q922_string(part, length);
                            }
                        }
                    }
                }
            }
        }
    }
}
