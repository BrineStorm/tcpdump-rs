// Copyright (c) 1998-2007 The TCPDUMP project
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.
//
// Original code by Carles Kishimoto <carles.kishimoto@gmail.com>
//
// specification: RFC 5412

//! The Light Weight Access Point Protocol of Cisco. print-lwapp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, tcheck, trunc_here};
use crate::util_print::{bittok2str_or, print_unknown_data, tok2str};

/// The size of struct lwapp_transport_header.
const LWAPP_TRANSPORT_HEADER_LEN: usize = 6;
/// The size of struct lwapp_control_header.
const LWAPP_CONTROL_HEADER_LEN: usize = 8;
/// The size of the AP identity, a MAC address, in front of a control
/// header.
const AP_IDENT_LEN: usize = 6;

const LWAPP_VERSION: u8 = 0;

fn lwapp_extract_version(x: u8) -> u8 {
    (x & 0xC0) >> 6
}

fn lwapp_extract_rid(x: u8) -> u8 {
    (x & 0x38) >> 3
}

/// The frame kind of the C bit.
fn lwapp_frame_kind(x: u8) -> &'static str {
    if x & 0x04 != 0 { "Control" } else { "Data" }
}

const LWAPP_HEADER_BITS_VALUES: &[(u8, &str)] =
    &[(0x01, "Not Last"), (0x02, "Fragment"), (0x04, "Control")];

const LWAPP_MSG_TYPE_VALUES: &[(u8, &str)] = &[
    (1, "Discovery req"),
    (2, "Discovery resp"),
    (3, "Join req"),
    (4, "Join resp"),
    (5, "Join ack"),
    (6, "Join confirm"),
    (10, "Configure req"),
    (11, "Configure resp"),
    (12, "Update req"),
    (13, "Update resp"),
    (14, "WTP event req"),
    (15, "WTP event resp"),
    (16, "Change state event req"),
    (17, "Change state event resp"),
    (22, "Echo req"),
    (23, "Echo resp"),
    (24, "Image data req"),
    (25, "Image data resp"),
    (26, "Channel status req"),
    (27, "Channel status resp"),
    (30, "Key update req"),
    (31, "Key update resp"),
    (32, "Primary discovery req"),
    (33, "Primary discovery resp"),
    (34, "Data transfer req"),
    (35, "Data transfer resp"),
    (36, "Clear config ind"),
    (37, "Wlan config req"),
    (38, "Wlan config resp"),
    (39, "Mobile config req"),
    (40, "Mobile config resp"),
];

/// Prints the version check and the short form of the transport header
/// `version`. Returns false when nothing more prints.
fn lwapp_header_print(ndo: &mut Netdissect, version: u8, len: u32) -> Result<bool, Goto> {
    if lwapp_extract_version(version) != LWAPP_VERSION {
        nd_print!(
            ndo,
            "LWAPP version {} packet not supported",
            lwapp_extract_version(version)
        )?;
        return Ok(false);
    }
    if ndo.vflag < 1 {
        nd_print!(
            ndo,
            "LWAPPv{}, {} frame, Flags [{}], length {len}",
            lwapp_extract_version(version),
            lwapp_frame_kind(version),
            header_flags(version)
        )?;
        return Ok(false);
    }
    Ok(true)
}

fn header_flags(version: u8) -> String {
    bittok2str_or(LWAPP_HEADER_BITS_VALUES, (version & 0x07).into(), "none")
}

/// Prints a control message, which starts with the AP identity when it
/// goes to the access controller. print-lwapp.c, lwapp_control_print.
pub fn lwapp_control_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    len: u32,
    has_ap_ident: bool,
) -> PrintResult {
    ndo.protocol = "lwapp_control";
    trunc_here(ndo, |ndo| lwapp_control(ndo, pptr, len, has_ap_ident))
}

fn lwapp_control(
    ndo: &mut Netdissect,
    pptr: &[u8],
    len: u32,
    has_ap_ident: bool,
) -> Result<(), Goto> {
    let header = if has_ap_ident {
        tcheck(pptr, 0, AP_IDENT_LEN)?;
        AP_IDENT_LEN
    } else {
        0
    };
    tcheck(pptr, header, LWAPP_TRANSPORT_HEADER_LEN)?;
    let version = get_u8(pptr, header)?;
    if !lwapp_header_print(ndo, version, len)? {
        return Ok(());
    }
    let mut tlen = u32::from(get_be_u16(pptr, header + 2)?);
    nd_print!(
        ndo,
        "LWAPPv{}, {} frame, Radio-id {}, Flags [{}], Frag-id {}, length {tlen}",
        lwapp_extract_version(version),
        lwapp_frame_kind(version),
        lwapp_extract_rid(version),
        header_flags(version),
        get_u8(pptr, header + 1)?
    )?;
    if has_ap_ident {
        let ident = get_etheraddr_string(ndo, pptr, 0)?;
        nd_print!(ndo, "\n\tAP identity: {ident}")?;
    }
    let mut tptr = header + LWAPP_TRANSPORT_HEADER_LEN;

    while tlen != 0 {
        tcheck(pptr, tptr, LWAPP_CONTROL_HEADER_LEN)?;
        if tlen < LWAPP_CONTROL_HEADER_LEN as u32 {
            nd_print!(ndo, "\n\t  Msg goes past end of PDU")?;
            break;
        }
        let msg_tlen = u32::from(get_be_u16(pptr, tptr + 2)?);
        let msg_total = LWAPP_CONTROL_HEADER_LEN as u32 + msg_tlen;
        if tlen < msg_total {
            nd_print!(ndo, "\n\t  Msg goes past end of PDU")?;
            break;
        }
        let msg_type = get_u8(pptr, tptr)?;
        let name = tok2str(LWAPP_MSG_TYPE_VALUES, msg_type).unwrap_or("Unknown");
        let seq_num = get_u8(pptr, tptr + 1)?;
        let session = get_be_u32(pptr, tptr + 4)?;
        nd_print!(
            ndo,
            "\n\t  Msg type: {name} ({msg_type}), Seqnum: {seq_num}, Msg len: {msg_tlen}, \
             Session: 0x{session:08x}"
        )?;
        // The original checks the length of the message from the start of
        // its header. No message gets decoded further.
        tcheck(pptr, tptr, msg_tlen as usize)?;
        tptr += msg_total as usize;
        tlen -= msg_total;
    }
    Ok(())
}

/// Prints a data frame. print-lwapp.c, lwapp_data_print.
pub fn lwapp_data_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "lwapp_data";
    trunc_here(ndo, |ndo| lwapp_data(ndo, pptr, len))
}

fn lwapp_data(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    tcheck(pptr, 0, LWAPP_TRANSPORT_HEADER_LEN)?;
    let version = get_u8(pptr, 0)?;
    if !lwapp_header_print(ndo, version, len)? {
        return Ok(());
    }
    let tlen = u32::from(get_be_u16(pptr, 2)?);
    if tlen < LWAPP_TRANSPORT_HEADER_LEN as u32 {
        nd_print!(
            ndo,
            "LWAPPv{}, {} frame, Radio-id {}, Flags [{}], length {tlen} < transport header length",
            lwapp_extract_version(version),
            lwapp_frame_kind(version),
            lwapp_extract_rid(version),
            header_flags(version)
        )?;
        return Ok(());
    }
    nd_print!(
        ndo,
        "LWAPPv{}, {} frame, Radio-id {}, Flags [{}], Frag-id {}, length {tlen}",
        lwapp_extract_version(version),
        lwapp_frame_kind(version),
        lwapp_extract_rid(version),
        header_flags(version),
        get_u8(pptr, 1)?
    )?;
    // An IEEE 802.11 frame follows, which the original dumps.
    let rest = after(pptr, LWAPP_TRANSPORT_HEADER_LEN);
    print_unknown_data(
        ndo,
        rest,
        0,
        "\n\t",
        tlen - LWAPP_TRANSPORT_HEADER_LEN as u32,
    )?;
    Ok(())
}
