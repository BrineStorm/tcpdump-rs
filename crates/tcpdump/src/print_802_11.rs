//! IEEE 802.11 frames. print-802_11.c.

// Copyright (c) 2001
//	Fortress Technologies, Inc.  All rights reserved.
//      Charlie Lenahan (clenahan@fortresstech.com)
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

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_be_u32, get_bytes, get_le_u16, get_le_u32, get_u8, tcheck_len};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_llc::llc_print;
use crate::util_print::{fn_print_str, nd_print_trunc, printf_fixed, tok2str_or_else};

const IEEE802_11_FC_LEN: u32 = 2;
const IEEE802_11_IV_LEN: usize = 3;
const IEEE802_11_KID_LEN: usize = 1;
const IEEE802_11_TSTAMP_LEN: usize = 8;
const IEEE802_11_BCNINT_LEN: usize = 2;
const IEEE802_11_CAPINFO_LEN: usize = 2;
const IEEE802_11_LISTENINT_LEN: usize = 2;
const IEEE802_11_AID_LEN: usize = 2;
const IEEE802_11_STATUS_LEN: usize = 2;
const IEEE802_11_REASON_LEN: usize = 2;
const IEEE802_11_AP_LEN: usize = 6;

const T_MGMT: u32 = 0x0;
const T_CTRL: u32 = 0x1;
const T_DATA: u32 = 0x2;

const MGMT_HDRLEN: u32 = 24;
const CTRL_CONTROL_WRAPPER_HDRLEN: u32 = 16;
const CTRL_RTS_HDRLEN: u32 = 16;
const CTRL_CTS_HDRLEN: u32 = 10;
const CTRL_ACK_HDRLEN: u32 = 10;
const CTRL_PS_POLL_HDRLEN: u32 = 16;
const CTRL_END_HDRLEN: u32 = 16;
const CTRL_END_ACK_HDRLEN: u32 = 16;
const CTRL_BA_HDRLEN: u32 = 16;
const CTRL_BAR_HDRLEN: u32 = 20;

const E_SSID: u8 = 0;
const E_RATES: u8 = 1;
const E_DS: u8 = 3;
const E_TIM: u8 = 5;
const E_CHALLENGE: u8 = 16;

// The frame control field. print-802_11.c, FC_TYPE and the macros after it.
fn fc_type(fc: u16) -> u32 {
    u32::from((fc >> 2) & 0x3)
}

fn fc_subtype(fc: u16) -> u32 {
    u32::from((fc >> 4) & 0xF)
}

fn fc_to_ds(fc: u16) -> bool {
    fc & 0x0100 != 0
}

fn fc_from_ds(fc: u16) -> bool {
    fc & 0x0200 != 0
}

fn fc_protected(fc: u16) -> bool {
    fc & 0x4000 != 0
}

// The subtype of a data frame. print-802_11.c, DATA_FRAME_IS_CF_ACK and
// the macros after it.
fn data_frame_is_cf_ack(subtype: u32) -> bool {
    subtype & 0x01 != 0
}

fn data_frame_is_cf_poll(subtype: u32) -> bool {
    subtype & 0x02 != 0
}

fn data_frame_is_null(subtype: u32) -> bool {
    subtype & 0x04 != 0
}

fn data_frame_is_qos(subtype: u32) -> bool {
    subtype & 0x08 != 0
}

/// The elements of a management frame that the printers show, the first
/// of each kind. print-802_11.c, struct mgmt_body_t.
#[derive(Default)]
struct Elements<'a> {
    ssid: Option<&'a [u8]>,
    rates: Option<&'a [u8]>,
    ds_channel: Option<u8>,
}

/// Prints the WEP parameters at the start of a protected body. Returns
/// false when they are cut. print-802_11.c, wep_print.
fn wep_print(ndo: &mut Netdissect, p: &[u8]) -> Result<bool, Stop> {
    if tcheck_len(p, 0, IEEE802_11_IV_LEN + IEEE802_11_KID_LEN).is_err() {
        return Ok(false);
    }
    let iv = get_le_u32(p, 0)?;
    nd_print!(
        ndo,
        " IV:{:3x} Pad {:x} KeyID {:x}",
        iv & 0xFF_FFFF,
        (iv >> 24) & 0x3F,
        (iv >> 30) & 0x03
    )?;
    Ok(true)
}

/// Reads the elements in the `length` bytes of `p` from `offset` on into
/// `body`. Returns false when an element is cut or longer than the buffer
/// of the original for it, with the elements before it in `body`.
/// print-802_11.c, parse_elements.
fn parse_elements<'a>(
    p: &'a [u8],
    mut offset: usize,
    mut length: u32,
    body: &mut Elements<'a>,
) -> bool {
    while length != 0 {
        if tcheck_len(p, offset, 2).is_err() || length < 2 {
            return false;
        }
        let (Ok(id), Ok(elementlen)) = (get_u8(p, offset), get_u8(p, offset + 1)) else {
            return false;
        };
        let Ok(element) = get_bytes(p, offset + 2, usize::from(elementlen)) else {
            return false;
        };
        if length < u32::from(elementlen) + 2 {
            return false;
        }
        // The limits are the sizes of the buffers in struct ssid_t,
        // challenge_t, rates_t and tim_t, less the NUL of the strings.
        match id {
            E_SSID => {
                if elementlen > 32 {
                    return false;
                }
                body.ssid.get_or_insert(element);
            }
            E_CHALLENGE if elementlen > 253 => return false,
            E_RATES => {
                if elementlen > 16 {
                    return false;
                }
                // Some devices send an empty rates element before the
                // real one.
                if elementlen != 0 && body.rates.is_none() {
                    body.rates = Some(element);
                }
            }
            E_DS => {
                if let (1, Some(&channel)) = (elementlen, element.first()) {
                    body.ds_channel.get_or_insert(channel);
                }
            }
            E_TIM if elementlen > 3 && elementlen - 3 > 251 => return false,
            _ => {}
        }
        offset += 2 + usize::from(elementlen);
        length -= 2 + u32::from(elementlen);
    }
    true
}

/// print-802_11.c, PRINT_SSID.
fn print_ssid(ndo: &mut Netdissect, body: &Elements) -> PrintResult {
    if let Some(ssid) = body.ssid {
        nd_print!(ndo, " (")?;
        fn_print_str(ndo, ssid)?;
        nd_print!(ndo, ")")?;
    }
    Ok(())
}

/// print-802_11.c, PRINT_RATES.
fn print_rates(ndo: &mut Netdissect, body: &Elements) -> PrintResult {
    if let Some(rates) = body.rates {
        let mut sep = " [";
        for &rate in rates {
            let star = if rate & 0x80 != 0 { "*" } else { "" };
            nd_print!(ndo, "{sep}{:.1}{star}", 0.5 * f64::from(rate & 0x7f))?;
            sep = " ";
        }
        nd_print!(ndo, " Mbit]")?;
    }
    Ok(())
}

/// print-802_11.c, PRINT_DS_CHANNEL.
fn print_ds_channel(ndo: &mut Netdissect, body: &Elements, capability_info: u16) -> PrintResult {
    if let Some(channel) = body.ds_channel {
        nd_print!(ndo, " CH: {channel}")?;
    }
    if capability_privacy(capability_info) {
        nd_print!(ndo, ", PRIVACY")?;
    }
    Ok(())
}

/// print-802_11.c, CAPABILITY_PRIVACY.
fn capability_privacy(capability_info: u16) -> bool {
    capability_info & 0x0010 != 0
}

/// The text of a status code. print-802_11.c, handle_assoc_response.
fn status_text(status_code: u16) -> &'static str {
    STATUS_TEXT
        .get(usize::from(status_code))
        .copied()
        .unwrap_or("n/a")
}

/// The text of a reason code. print-802_11.c, handle_disassoc.
fn reason_text(reason_code: u16) -> &'static str {
    REASON_TEXT
        .get(usize::from(reason_code))
        .copied()
        .unwrap_or("Reserved")
}

/// A beacon or a probe response. print-802_11.c, handle_beacon and
/// handle_probe_response.
fn handle_beacon(ndo: &mut Netdissect, p: &[u8], length: u32, beacon: bool) -> Result<bool, Stop> {
    const FIXED: usize = IEEE802_11_TSTAMP_LEN + IEEE802_11_BCNINT_LEN + IEEE802_11_CAPINFO_LEN;
    if tcheck_len(p, 0, FIXED).is_err() || length < FIXED as u32 {
        return Ok(false);
    }
    let capability_info = get_le_u16(p, IEEE802_11_TSTAMP_LEN + IEEE802_11_BCNINT_LEN)?;
    let mut body = Elements::default();
    let ret = parse_elements(p, FIXED, length - FIXED as u32, &mut body);
    print_ssid(ndo, &body)?;
    print_rates(ndo, &body)?;
    if beacon {
        let ess = if capability_info & 0x0001 != 0 {
            "ESS"
        } else {
            "IBSS"
        };
        nd_print!(ndo, " {ess}")?;
    }
    print_ds_channel(ndo, &body, capability_info)?;
    Ok(ret)
}

/// print-802_11.c, handle_assoc_request.
fn handle_assoc_request(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    const FIXED: usize = IEEE802_11_CAPINFO_LEN + IEEE802_11_LISTENINT_LEN;
    if tcheck_len(p, 0, FIXED).is_err() || length < FIXED as u32 {
        return Ok(false);
    }
    let mut body = Elements::default();
    let ret = parse_elements(p, FIXED, length - FIXED as u32, &mut body);
    print_ssid(ndo, &body)?;
    print_rates(ndo, &body)?;
    Ok(ret)
}

/// An association or reassociation response. print-802_11.c,
/// handle_assoc_response and handle_reassoc_response.
fn handle_assoc_response(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    const FIXED: usize = IEEE802_11_CAPINFO_LEN + IEEE802_11_STATUS_LEN + IEEE802_11_AID_LEN;
    if tcheck_len(p, 0, FIXED).is_err() || length < FIXED as u32 {
        return Ok(false);
    }
    let capability_info = get_le_u16(p, 0)?;
    let status_code = get_le_u16(p, IEEE802_11_CAPINFO_LEN)?;
    let aid = get_le_u16(p, IEEE802_11_CAPINFO_LEN + IEEE802_11_STATUS_LEN)?;
    let mut body = Elements::default();
    let ret = parse_elements(p, FIXED, length - FIXED as u32, &mut body);
    // The two upper bits of the AID are always set.
    let privacy = if capability_privacy(capability_info) {
        " PRIVACY "
    } else {
        ""
    };
    nd_print!(
        ndo,
        " AID({:x}) :{privacy}: {}",
        aid & 0x3FFF,
        status_text(status_code)
    )?;
    Ok(ret)
}

/// print-802_11.c, handle_reassoc_request.
fn handle_reassoc_request(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    const AP: usize = IEEE802_11_CAPINFO_LEN + IEEE802_11_LISTENINT_LEN;
    const FIXED: usize = AP + IEEE802_11_AP_LEN;
    if tcheck_len(p, 0, FIXED).is_err() || length < FIXED as u32 {
        return Ok(false);
    }
    let mut body = Elements::default();
    let ret = parse_elements(p, FIXED, length - FIXED as u32, &mut body);
    print_ssid(ndo, &body)?;
    let ap = get_etheraddr_string(ndo, p, AP)?;
    nd_print!(ndo, " AP : {ap}")?;
    Ok(ret)
}

/// print-802_11.c, handle_probe_request.
fn handle_probe_request(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    let mut body = Elements::default();
    let ret = parse_elements(p, 0, length, &mut body);
    print_ssid(ndo, &body)?;
    print_rates(ndo, &body)?;
    Ok(ret)
}

/// print-802_11.c, handle_disassoc.
fn handle_disassoc(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    if tcheck_len(p, 0, IEEE802_11_REASON_LEN).is_err() || length < IEEE802_11_REASON_LEN as u32 {
        return Ok(false);
    }
    let reason = reason_text(get_le_u16(p, 0)?);
    nd_print!(ndo, ": {reason}")?;
    Ok(true)
}

/// print-802_11.c, handle_auth.
fn handle_auth(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    if tcheck_len(p, 0, 6).is_err() || length < 6 {
        return Ok(false);
    }
    let auth_alg = get_le_u16(p, 0)?;
    let seq = get_le_u16(p, 2)?;
    let status_code = get_le_u16(p, 4)?;
    let mut body = Elements::default();
    let ret = parse_elements(p, 6, length - 6, &mut body);
    let alg = AUTH_ALG_TEXT
        .get(usize::from(auth_alg))
        .copied()
        .unwrap_or("Reserved");
    // The responses have odd numbers.
    let status = if seq % 2 != 0 {
        status_text(status_code)
    } else {
        ""
    };
    if auth_alg == 1 && (seq == 2 || seq == 3) {
        nd_print!(ndo, " ({alg})-{seq:x} [Challenge Text] {status}")?;
    } else {
        nd_print!(ndo, " ({alg})-{seq:x}: {status}")?;
    }
    Ok(ret)
}

/// print-802_11.c, handle_deauth.
fn handle_deauth(ndo: &mut Netdissect, frame: &[u8], p: &[u8], length: u32) -> Result<bool, Stop> {
    if tcheck_len(p, 0, IEEE802_11_REASON_LEN).is_err() || length < IEEE802_11_REASON_LEN as u32 {
        return Ok(false);
    }
    let reason = reason_text(get_le_u16(p, 0)?);
    if ndo.eflag != 0 {
        nd_print!(ndo, ": {reason}")?;
    } else {
        let src = get_etheraddr_string(ndo, frame, MGMT_SA)?;
        nd_print!(ndo, " ({src}): {reason}")?;
    }
    Ok(true)
}

/// The name of an action in a category, or its number. print-802_11.c,
/// PRINT_BA_ACTION and the macros around it.
fn action_name(names: &[(u8, &'static str)], action: u8) -> String {
    tok2str_or_else(names, action, |action| format!("Act#{action}"))
}

/// print-802_11.c, handle_action.
fn handle_action(ndo: &mut Netdissect, frame: &[u8], p: &[u8], length: u32) -> Result<bool, Stop> {
    if tcheck_len(p, 0, 2).is_err() || length < 2 {
        return Ok(false);
    }
    if ndo.eflag != 0 {
        nd_print!(ndo, ": ")?;
    } else {
        let src = get_etheraddr_string(ndo, frame, MGMT_SA)?;
        nd_print!(ndo, " ({src}): ")?;
    }
    let category = get_u8(p, 0)?;
    let action = get_u8(p, 1)?;
    match category {
        0 => nd_print!(ndo, "Spectrum Management Act#{action}")?,
        1 => nd_print!(ndo, "QoS Act#{action}")?,
        2 => nd_print!(ndo, "DLS Act#{action}")?,
        3 => nd_print!(ndo, "BA {}", action_name(BA_ACTIONS, action))?,
        7 => nd_print!(ndo, "HT {}", action_name(HT_ACTIONS, action))?,
        13 => nd_print!(ndo, "MeshAction {}", action_name(MESH_ACTIONS, action))?,
        // The original prints no space here.
        14 => nd_print!(
            ndo,
            "MultihopAction{}",
            action_name(MULTIHOP_ACTIONS, action)
        )?,
        15 => nd_print!(
            ndo,
            "SelfprotectAction {}",
            action_name(SELFPROT_ACTIONS, action)
        )?,
        127 => nd_print!(ndo, "Vendor Act#{action}")?,
        _ => nd_print!(ndo, "Reserved({category}) Act#{action}")?,
    }
    Ok(true)
}

/// Prints the body of a management frame after its header. Returns false
/// when the body is cut. print-802_11.c, mgmt_body_print.
fn mgmt_body_print(
    ndo: &mut Netdissect,
    fc: u16,
    frame: &[u8],
    p: &[u8],
    length: u32,
) -> Result<bool, Stop> {
    let subtype = fc_subtype(fc);
    let name = tok2str_or_else(ST_STR, subtype, |s| {
        format!("Unhandled Management subtype({s:x})")
    });
    nd_print!(ndo, "{name}")?;
    // An access point may send the body in the clear without the bit.
    if fc_protected(fc) {
        return wep_print(ndo, p);
    }
    match subtype {
        ST_ASSOC_REQUEST => handle_assoc_request(ndo, p, length),
        ST_ASSOC_RESPONSE | ST_REASSOC_RESPONSE => handle_assoc_response(ndo, p, length),
        ST_REASSOC_REQUEST => handle_reassoc_request(ndo, p, length),
        ST_PROBE_REQUEST => handle_probe_request(ndo, p, length),
        ST_PROBE_RESPONSE => handle_beacon(ndo, p, length, false),
        ST_BEACON => handle_beacon(ndo, p, length, true),
        ST_DISASSOC => handle_disassoc(ndo, p, length),
        ST_AUTH => handle_auth(ndo, p, length),
        ST_DEAUTH => handle_deauth(ndo, frame, p, length),
        ST_ACTION => handle_action(ndo, frame, p, length),
        // The body of an ATIM is empty.
        _ => Ok(true),
    }
}

// Offsets in the headers. print-802_11.c, struct mgmt_header_t and the
// structs of the control frames after it.
const MGMT_DURATION: usize = 2;
const MGMT_DA: usize = 4;
const MGMT_SA: usize = 10;
const MGMT_BSSID: usize = 16;
const CTRL_RA: usize = 4;
const CTRL_TA: usize = 10;
const CTRL_BAR_CTL: usize = 16;
const CTRL_BAR_SEQ: usize = 18;
const CTRL_PS_POLL_AID: usize = 2;
const CTRL_PS_POLL_BSSID: usize = 4;
const CTRL_END_BSSID: usize = 10;

/// The fields of a block ack request. print-802_11.c, ctrl_body_print and
/// ctrl_header_print.
fn bar_print(ndo: &mut Netdissect, frame: &[u8]) -> PrintResult {
    let ra = get_etheraddr_string(ndo, frame, CTRL_RA)?;
    let ta = get_etheraddr_string(ndo, frame, CTRL_TA)?;
    let ctl = get_le_u16(frame, CTRL_BAR_CTL)?;
    let seq = get_le_u16(frame, CTRL_BAR_SEQ)?;
    nd_print!(ndo, " RA:{ra} TA:{ta} CTL({ctl:x}) SEQ({seq}) ")
}

/// Prints the name of a control frame and, without -e, its addresses.
/// Returns false when the frame is cut. print-802_11.c, ctrl_body_print.
fn ctrl_body_print(ndo: &mut Netdissect, fc: u16, frame: &[u8]) -> Result<bool, Stop> {
    let subtype = fc_subtype(fc);
    let name = tok2str_or_else(CTRL_STR, subtype, |_| "Unknown Ctrl Subtype".to_owned());
    nd_print!(ndo, "{name}")?;
    let (hdrlen, field) = match subtype {
        CTRL_BAR => (CTRL_BAR_HDRLEN, None),
        CTRL_BA => (CTRL_BA_HDRLEN, Some(("RA", CTRL_RA))),
        CTRL_PS_POLL => (CTRL_PS_POLL_HDRLEN, None),
        CTRL_RTS => (CTRL_RTS_HDRLEN, Some(("TA", CTRL_TA))),
        CTRL_CTS => (CTRL_CTS_HDRLEN, Some(("RA", CTRL_RA))),
        CTRL_ACK => (CTRL_ACK_HDRLEN, Some(("RA", CTRL_RA))),
        CTRL_CF_END => (CTRL_END_HDRLEN, Some(("RA", CTRL_RA))),
        CTRL_END_ACK => (CTRL_END_ACK_HDRLEN, Some(("RA", CTRL_RA))),
        // A control wrapper needs handling of its own in the original.
        _ => return Ok(true),
    };
    if tcheck_len(frame, 0, hdrlen as usize).is_err() {
        return Ok(false);
    }
    if subtype == CTRL_PS_POLL {
        let aid = get_le_u16(frame, CTRL_PS_POLL_AID)?;
        nd_print!(ndo, " AID({aid:x})")?;
    } else if ndo.eflag == 0 {
        match field {
            Some((label, offset)) => {
                let addr = get_etheraddr_string(ndo, frame, offset)?;
                nd_print!(ndo, " {label}:{addr} ")?;
            }
            None => bar_print(ndo, frame)?,
        }
    }
    Ok(true)
}

/// The source and destination of a data frame by its DS bits.
/// print-802_11.c, get_data_src_dst_mac.
fn data_src_dst_mac(fc: u16, frame: &[u8]) -> (LladdrInfo<'_>, LladdrInfo<'_>) {
    let (src, dst) = match (fc_to_ds(fc), fc_from_ds(fc)) {
        (false, false) => (ADDR2, ADDR1),
        (false, true) => (ADDR3, ADDR1),
        (true, false) => (ADDR2, ADDR3),
        (true, true) => (ADDR4, ADDR3),
    };
    let info = |offset| LladdrInfo {
        addr_string: get_etheraddr_string,
        addr: after(frame, offset),
    };
    (info(src), info(dst))
}

// The addresses of a data frame. print-802_11.c, ADDR1 to ADDR4.
const ADDR1: usize = 4;
const ADDR2: usize = 10;
const ADDR3: usize = 16;
const ADDR4: usize = 24;

/// print-802_11.c, data_header_print.
fn data_header_print(ndo: &mut Netdissect, fc: u16, frame: &[u8]) -> PrintResult {
    let subtype = fc_subtype(fc);
    if data_frame_is_cf_ack(subtype) || data_frame_is_cf_poll(subtype) || data_frame_is_qos(subtype)
    {
        nd_print!(ndo, "CF ")?;
        match (
            data_frame_is_cf_ack(subtype),
            data_frame_is_cf_poll(subtype),
        ) {
            (true, true) => nd_print!(ndo, "Ack/Poll")?,
            (true, false) => nd_print!(ndo, "Ack")?,
            (false, true) => nd_print!(ndo, "Poll")?,
            (false, false) => {}
        }
        if data_frame_is_qos(subtype) {
            nd_print!(ndo, "+QoS")?;
        }
        nd_print!(ndo, " ")?;
    }
    let addr1 = get_etheraddr_string(ndo, frame, ADDR1)?;
    let addr2 = get_etheraddr_string(ndo, frame, ADDR2)?;
    let addr3 = get_etheraddr_string(ndo, frame, ADDR3)?;
    match (fc_to_ds(fc), fc_from_ds(fc)) {
        (false, false) => nd_print!(ndo, "DA:{addr1} SA:{addr2} BSSID:{addr3} "),
        (false, true) => nd_print!(ndo, "DA:{addr1} BSSID:{addr2} SA:{addr3} "),
        (true, false) => nd_print!(ndo, "BSSID:{addr1} SA:{addr2} DA:{addr3} "),
        (true, true) => {
            let addr4 = get_etheraddr_string(ndo, frame, ADDR4)?;
            nd_print!(ndo, "RA:{addr1} TA:{addr2} DA:{addr3} SA:{addr4} ")
        }
    }
}

/// print-802_11.c, mgmt_header_print.
fn mgmt_header_print(ndo: &mut Netdissect, frame: &[u8]) -> PrintResult {
    let bssid = get_etheraddr_string(ndo, frame, MGMT_BSSID)?;
    let da = get_etheraddr_string(ndo, frame, MGMT_DA)?;
    let sa = get_etheraddr_string(ndo, frame, MGMT_SA)?;
    nd_print!(ndo, "BSSID:{bssid} DA:{da} SA:{sa} ")
}

/// print-802_11.c, ctrl_header_print.
fn ctrl_header_print(ndo: &mut Netdissect, fc: u16, frame: &[u8]) -> PrintResult {
    let fields: &[(&str, usize)] = match fc_subtype(fc) {
        CTRL_BAR => return bar_print(ndo, frame),
        CTRL_BA | CTRL_RTS => &[("RA", CTRL_RA), ("TA", CTRL_TA)],
        CTRL_PS_POLL => &[("BSSID", CTRL_PS_POLL_BSSID), ("TA", CTRL_TA)],
        CTRL_CTS | CTRL_ACK => &[("RA", CTRL_RA)],
        CTRL_CF_END | CTRL_END_ACK => &[("RA", CTRL_RA), ("BSSID", CTRL_END_BSSID)],
        _ => &[],
    };
    for &(label, offset) in fields {
        let addr = get_etheraddr_string(ndo, frame, offset)?;
        nd_print!(ndo, "{label}:{addr} ")?;
    }
    Ok(())
}

/// The length of the header of a frame, or 0 after a message for an
/// unknown kind. print-802_11.c, extract_header_length.
fn extract_header_length(ndo: &mut Netdissect, fc: u16) -> Result<u32, Stop> {
    let len = match fc_type(fc) {
        T_MGMT => MGMT_HDRLEN,
        T_CTRL => match fc_subtype(fc) {
            CTRL_CONTROL_WRAPPER => CTRL_CONTROL_WRAPPER_HDRLEN,
            CTRL_BAR => CTRL_BAR_HDRLEN,
            CTRL_BA => CTRL_BA_HDRLEN,
            CTRL_PS_POLL => CTRL_PS_POLL_HDRLEN,
            CTRL_RTS => CTRL_RTS_HDRLEN,
            CTRL_CTS => CTRL_CTS_HDRLEN,
            CTRL_ACK => CTRL_ACK_HDRLEN,
            CTRL_CF_END => CTRL_END_HDRLEN,
            CTRL_END_ACK => CTRL_END_ACK_HDRLEN,
            subtype => {
                nd_print!(ndo, "unknown 802.11 ctrl frame subtype ({subtype})")?;
                0
            }
        },
        T_DATA => {
            let len = if fc_to_ds(fc) && fc_from_ds(fc) {
                30
            } else {
                24
            };
            if data_frame_is_qos(fc_subtype(fc)) {
                len + 2
            } else {
                len
            }
        }
        frame_type => {
            nd_print!(ndo, "unknown 802.11 frame type ({frame_type})")?;
            0
        }
    };
    Ok(len)
}

/// The length of the mesh control field with `flags` in front.
/// print-802_11.c, extract_mesh_header_length.
fn extract_mesh_header_length(flags: u8) -> u32 {
    if flags & !3 != 0 {
        0
    } else {
        6 * (1 + u32::from(flags & 3))
    }
}

/// Prints the header for -e. print-802_11.c, ieee_802_11_hdr_print.
fn ieee_802_11_hdr_print(
    ndo: &mut Netdissect,
    fc: u16,
    frame: &[u8],
    hdrlen: u32,
    meshdrlen: u32,
) -> PrintResult {
    if ndo.vflag != 0 {
        let flags = [
            (0x2000, "More Data "),
            (0x0400, "More Fragments "),
            (0x1000, "Pwr Mgmt "),
            (0x0800, "Retry "),
            (0x8000, "Strictly Ordered "),
            (0x4000, "Protected "),
        ];
        for (bit, text) in flags {
            if fc & bit != 0 {
                nd_print!(ndo, "{text}")?;
            }
        }
        // A PS-Poll has the AID in place of the duration.
        if fc_type(fc) != T_CTRL || fc_subtype(fc) != CTRL_PS_POLL {
            let duration = get_le_u16(frame, MGMT_DURATION)?;
            nd_print!(ndo, "{duration}us ")?;
        }
    }
    if meshdrlen != 0 {
        // print-802_11.c, struct meshcntl_t.
        let mc = after(frame, (hdrlen - meshdrlen) as usize);
        let ae = get_u8(mc, 0)? & 3;
        let ttl = get_u8(mc, 1)?;
        let seq = get_le_u32(mc, 2)?;
        nd_print!(ndo, "MeshData (AE {ae} TTL {ttl} seq {seq}")?;
        for (i, label) in ["A4", "A5", "A6"].into_iter().enumerate() {
            if usize::from(ae) > i {
                let addr = get_etheraddr_string(ndo, mc, 6 + 6 * i)?;
                nd_print!(ndo, " {label}:{addr}")?;
            }
        }
        nd_print!(ndo, ") ")?;
    }
    match fc_type(fc) {
        T_MGMT => mgmt_header_print(ndo, frame),
        T_CTRL => ctrl_header_print(ndo, fc, frame),
        T_DATA => data_header_print(ndo, fc, frame),
        _ => Ok(()),
    }
}

/// Prints the frame in `p` and returns the length of its headers. `pad`
/// tells that the header is padded to 4 bytes, `fcslen` how many bytes of
/// FCS end the frame. print-802_11.c, ieee802_11_print.
pub(crate) fn ieee802_11_print(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    orig_caplen: u32,
    pad: bool,
    fcslen: u32,
) -> Result<u32, Stop> {
    ndo.protocol = "802.11";
    let mut caplen = orig_caplen;
    let mut p = p;
    if length < fcslen {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let mut length = length - fcslen;
    if caplen > length {
        // The FCS was captured. The printers inside do not see it.
        caplen = length;
        p = p.get(..length as usize).unwrap_or(p);
    }
    if caplen < IEEE802_11_FC_LEN {
        nd_print_trunc(ndo)?;
        return Ok(orig_caplen);
    }
    let fc = get_le_u16(p, 0)?;
    let mut hdrlen = extract_header_length(ndo, fc)?;
    if hdrlen == 0 {
        return Ok(0);
    }
    if pad {
        hdrlen = (hdrlen + 3) & !3;
    }
    let mut meshdrlen = 0;
    if ndo.big_hflag != 0 && fc_type(fc) == T_DATA && data_frame_is_qos(fc_subtype(fc)) {
        let Ok(flags) = get_u8(p, hdrlen as usize) else {
            nd_print_trunc(ndo)?;
            return Ok(hdrlen);
        };
        meshdrlen = extract_mesh_header_length(flags);
        hdrlen += meshdrlen;
    }
    if caplen < hdrlen {
        nd_print_trunc(ndo)?;
        return Ok(hdrlen);
    }
    if ndo.eflag != 0 {
        ieee_802_11_hdr_print(ndo, fc, p, hdrlen, meshdrlen)?;
    }
    length -= hdrlen;
    caplen -= hdrlen;
    let frame = p;
    let body = after(p, hdrlen as usize);
    let printed = match fc_type(fc) {
        T_MGMT => mgmt_body_print(ndo, fc, frame, body, length)?,
        T_CTRL => ctrl_body_print(ndo, fc, frame)?,
        T_DATA => {
            if data_frame_is_null(fc_subtype(fc)) {
                return Ok(hdrlen);
            }
            if fc_protected(fc) {
                nd_print!(ndo, "Data")?;
                wep_print(ndo, body)?
            } else {
                let (src, dst) = data_src_dst_mac(fc, frame);
                let llc = llc_print(ndo, body, length, caplen, Some(&src), Some(&dst))?;
                if !llc.printed && ndo.suppress_default_print == 0 {
                    nd_default_print(ndo, body, caplen)?;
                }
                hdrlen += llc.len;
                true
            }
        }
        _ => true,
    };
    if !printed {
        nd_print_trunc(ndo)?;
    }
    Ok(hdrlen)
}

/// The printer for `DLT_IEEE802_11`. print-802_11.c, ieee802_11_if_print.
pub fn ieee802_11_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "802.11";
    let hdrlen = ieee802_11_print(ndo, p, h.len, h.caplen, false, 0)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

// The actions of the categories. print-802_11.c, PRINT_HT_ACTION and the
// macros after it.
const HT_ACTIONS: &[(u8, &str)] = &[(0, "TxChWidth"), (1, "MIMOPwrSave")];
const BA_ACTIONS: &[(u8, &str)] = &[(0, "ADDBA Request"), (1, "ADDBA Response"), (2, "DELBA")];
const MESH_ACTIONS: &[(u8, &str)] = &[
    (0, "MeshLink"),
    (1, "HWMP"),
    (2, "Gate Announcement"),
    (3, "Congestion Control"),
    (4, "MCCA Setup Request"),
    (5, "MCCA Setup Reply"),
    (6, "MCCA Advertisement Request"),
    (7, "MCCA Advertisement"),
    (8, "MCCA Teardown"),
    (9, "TBTT Adjustment Request"),
    (10, "TBTT Adjustment Response"),
];
const MULTIHOP_ACTIONS: &[(u8, &str)] = &[(0, "Proxy Update"), (1, "Proxy Update Confirmation")];
const SELFPROT_ACTIONS: &[(u8, &str)] = &[
    (1, "Peering Open"),
    (2, "Peering Confirm"),
    (3, "Peering Close"),
    (4, "Group Key Inform"),
    (5, "Group Key Acknowledge"),
];

const ST_ASSOC_REQUEST: u32 = 0x0;
const ST_ASSOC_RESPONSE: u32 = 0x1;
const ST_REASSOC_REQUEST: u32 = 0x2;
const ST_REASSOC_RESPONSE: u32 = 0x3;
const ST_PROBE_REQUEST: u32 = 0x4;
const ST_PROBE_RESPONSE: u32 = 0x5;
const ST_BEACON: u32 = 0x8;
const ST_ATIM: u32 = 0x9;
const ST_DISASSOC: u32 = 0xa;
const ST_AUTH: u32 = 0xb;
const ST_DEAUTH: u32 = 0xc;
const ST_ACTION: u32 = 0xd;
const CTRL_CONTROL_WRAPPER: u32 = 0x7;
const CTRL_BAR: u32 = 0x8;
const CTRL_BA: u32 = 0x9;
const CTRL_PS_POLL: u32 = 0xa;
const CTRL_RTS: u32 = 0xb;
const CTRL_CTS: u32 = 0xc;
const CTRL_ACK: u32 = 0xd;
const CTRL_CF_END: u32 = 0xe;
const CTRL_END_ACK: u32 = 0xf;

/// print-802_11.c, st_str.
const ST_STR: &[(u32, &str)] = &[
    (ST_ASSOC_REQUEST, "Assoc Request"),
    (ST_ASSOC_RESPONSE, "Assoc Response"),
    (ST_REASSOC_REQUEST, "ReAssoc Request"),
    (ST_REASSOC_RESPONSE, "ReAssoc Response"),
    (ST_PROBE_REQUEST, "Probe Request"),
    (ST_PROBE_RESPONSE, "Probe Response"),
    (ST_BEACON, "Beacon"),
    (ST_ATIM, "ATIM"),
    (ST_DISASSOC, "Disassociation"),
    (ST_AUTH, "Authentication"),
    (ST_DEAUTH, "DeAuthentication"),
    (ST_ACTION, "Action"),
];

/// print-802_11.c, ctrl_str.
const CTRL_STR: &[(u32, &str)] = &[
    (CTRL_CONTROL_WRAPPER, "Control Wrapper"),
    (CTRL_BAR, "BAR"),
    (CTRL_BA, "BA"),
    (CTRL_PS_POLL, "Power Save-Poll"),
    (CTRL_RTS, "Request-To-Send"),
    (CTRL_CTS, "Clear-To-Send"),
    (CTRL_ACK, "Acknowledgment"),
    (CTRL_CF_END, "CF-End"),
    (CTRL_END_ACK, "CF-End+CF-Ack"),
];

// Radiotap. print-802_11.c, from struct ieee80211_radiotap_header on.

/// The version, the padding, the length and the first presence bitmap.
/// print-802_11.c, struct ieee80211_radiotap_header.
const RADIOTAP_HDR_LEN: usize = 8;
const RADIOTAP_LEN: usize = 2;
const RADIOTAP_PRESENT: usize = 4;

// print-802_11.c, enum ieee80211_radiotap_type.
const IEEE80211_RADIOTAP_TSFT: u32 = 0;
const IEEE80211_RADIOTAP_FLAGS: u32 = 1;
const IEEE80211_RADIOTAP_RATE: u32 = 2;
const IEEE80211_RADIOTAP_CHANNEL: u32 = 3;
const IEEE80211_RADIOTAP_FHSS: u32 = 4;
const IEEE80211_RADIOTAP_DBM_ANTSIGNAL: u32 = 5;
const IEEE80211_RADIOTAP_DBM_ANTNOISE: u32 = 6;
const IEEE80211_RADIOTAP_LOCK_QUALITY: u32 = 7;
const IEEE80211_RADIOTAP_TX_ATTENUATION: u32 = 8;
const IEEE80211_RADIOTAP_DB_TX_ATTENUATION: u32 = 9;
const IEEE80211_RADIOTAP_DBM_TX_POWER: u32 = 10;
const IEEE80211_RADIOTAP_ANTENNA: u32 = 11;
const IEEE80211_RADIOTAP_DB_ANTSIGNAL: u32 = 12;
const IEEE80211_RADIOTAP_DB_ANTNOISE: u32 = 13;
const IEEE80211_RADIOTAP_RX_FLAGS: u32 = 14;
const IEEE80211_RADIOTAP_XCHANNEL: u32 = 18;
const IEEE80211_RADIOTAP_MCS: u32 = 19;
const IEEE80211_RADIOTAP_AMPDU_STATUS: u32 = 20;
const IEEE80211_RADIOTAP_VHT: u32 = 21;
const IEEE80211_RADIOTAP_NAMESPACE: u32 = 29;
const IEEE80211_RADIOTAP_VENDOR_NAMESPACE: u32 = 30;
const IEEE80211_RADIOTAP_EXT: u32 = 31;

const IEEE80211_CHAN_TURBO: u32 = 0x00010;
const IEEE80211_CHAN_CCK: u32 = 0x00020;
const IEEE80211_CHAN_OFDM: u32 = 0x00040;
const IEEE80211_CHAN_2GHZ: u32 = 0x00080;
const IEEE80211_CHAN_5GHZ: u32 = 0x00100;
const IEEE80211_CHAN_DYN: u32 = 0x00400;
const IEEE80211_CHAN_GFSK: u32 = 0x00800;
const IEEE80211_CHAN_HALF: u32 = 0x04000;
const IEEE80211_CHAN_QUARTER: u32 = 0x08000;
const IEEE80211_CHAN_HT20: u32 = 0x10000;
const IEEE80211_CHAN_HT40U: u32 = 0x20000;
const IEEE80211_CHAN_HT40D: u32 = 0x40000;

const IEEE80211_CHAN_FHSS: u32 = IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_GFSK;
const IEEE80211_CHAN_A: u32 = IEEE80211_CHAN_5GHZ | IEEE80211_CHAN_OFDM;
const IEEE80211_CHAN_B: u32 = IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_CCK;
const IEEE80211_CHAN_PUREG: u32 = IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_OFDM;
const IEEE80211_CHAN_G: u32 = IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_DYN;

const IEEE80211_RADIOTAP_F_CFP: u8 = 0x01;
const IEEE80211_RADIOTAP_F_SHORTPRE: u8 = 0x02;
const IEEE80211_RADIOTAP_F_WEP: u8 = 0x04;
const IEEE80211_RADIOTAP_F_FRAG: u8 = 0x08;
const IEEE80211_RADIOTAP_F_FCS: u8 = 0x10;
const IEEE80211_RADIOTAP_F_DATAPAD: u8 = 0x20;
const IEEE80211_RADIOTAP_F_BADFCS: u8 = 0x40;

const IEEE80211_RADIOTAP_MCS_BANDWIDTH_KNOWN: u8 = 0x01;
const IEEE80211_RADIOTAP_MCS_MCS_INDEX_KNOWN: u8 = 0x02;
const IEEE80211_RADIOTAP_MCS_GUARD_INTERVAL_KNOWN: u8 = 0x04;
const IEEE80211_RADIOTAP_MCS_HT_FORMAT_KNOWN: u8 = 0x08;
const IEEE80211_RADIOTAP_MCS_FEC_TYPE_KNOWN: u8 = 0x10;
const IEEE80211_RADIOTAP_MCS_STBC_KNOWN: u8 = 0x20;
const IEEE80211_RADIOTAP_MCS_BANDWIDTH_MASK: u8 = 0x03;
const IEEE80211_RADIOTAP_MCS_BANDWIDTH_40: u8 = 1;
const IEEE80211_RADIOTAP_MCS_SHORT_GI: u8 = 0x04;
const IEEE80211_RADIOTAP_MCS_HT_GREENFIELD: u8 = 0x08;
const IEEE80211_RADIOTAP_MCS_FEC_LDPC: u8 = 0x10;
const IEEE80211_RADIOTAP_MCS_STBC_MASK: u8 = 0x60;
const IEEE80211_RADIOTAP_MCS_STBC_SHIFT: u8 = 5;
const MAX_MCS_INDEX: u8 = 76;

const IEEE80211_RADIOTAP_VHT_GUARD_INTERVAL_KNOWN: u16 = 0x0004;
const IEEE80211_RADIOTAP_VHT_BANDWIDTH_KNOWN: u16 = 0x0040;
const IEEE80211_RADIOTAP_VHT_SHORT_GI: u8 = 0x04;
const IEEE80211_RADIOTAP_VHT_BANDWIDTH_MASK: u8 = 0x1f;
const IEEE80211_RADIOTAP_VHT_NSS_MASK: u8 = 0x0f;
const IEEE80211_RADIOTAP_VHT_MCS_MASK: u8 = 0xf0;
const IEEE80211_RADIOTAP_VHT_MCS_SHIFT: u8 = 4;
const IEEE80211_RADIOTAP_CODING_LDPC_USERN: u8 = 0x01;

const PRISM_HDR_LEN: u32 = 144;
const WLANCAP_MAGIC_COOKIE_V1: u32 = 0x80211001;
const WLANCAP_MAGIC_COOKIE_V2: u32 = 0x80211002;

const fn radiotap_bit(n: u32) -> u32 {
    1 << n
}

/// Reads the fields of a radiotap header. A field is aligned to its size,
/// counted from the start of the header. cpack.c.
struct Cpack<'a> {
    buf: &'a [u8],
    next: usize,
}

impl Cpack<'_> {
    /// The place of a field of `size` bytes after the alignment, if the
    /// header has room for it. cpack.c, nd_cpack_align_and_reserve.
    fn align_and_reserve(&self, size: usize) -> Option<usize> {
        let next = self.next.next_multiple_of(size);
        (next + size <= self.buf.len()).then_some(next)
    }

    /// cpack.c, nd_cpack_advance.
    fn advance(&mut self, skip: usize) -> bool {
        if self.next + skip > self.buf.len() {
            return false;
        }
        self.next += skip;
        true
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let at = self.align_and_reserve(N)?;
        let bytes = self.buf.get(at..at + N)?.try_into().ok()?;
        self.next = at + N;
        Some(bytes)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take().map(|[byte]| byte)
    }

    fn i8(&mut self) -> Option<i8> {
        self.take().map(i8::from_le_bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    fn i16(&mut self) -> Option<i16> {
        self.take().map(i16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
}

/// print-802_11.c, print_chaninfo.
fn print_chaninfo(ndo: &mut Netdissect, freq: u16, flags: u32, presentflags: u32) -> PrintResult {
    let is = |chan: u32| flags & chan == chan;
    nd_print!(ndo, "{freq} MHz")?;
    if presentflags & radiotap_bit(IEEE80211_RADIOTAP_MCS) != 0 {
        // With the MCS field the frame is 11n, whatever the flags say.
        nd_print!(ndo, " 11n")?;
    } else {
        if is(IEEE80211_CHAN_FHSS) {
            nd_print!(ndo, " FHSS")?;
        }
        if is(IEEE80211_CHAN_A) {
            if flags & IEEE80211_CHAN_HALF != 0 {
                nd_print!(ndo, " 11a/10Mhz")?;
            } else if flags & IEEE80211_CHAN_QUARTER != 0 {
                nd_print!(ndo, " 11a/5Mhz")?;
            } else {
                nd_print!(ndo, " 11a")?;
            }
        }
        if is(IEEE80211_CHAN_PUREG) || is(IEEE80211_CHAN_G) {
            if flags & IEEE80211_CHAN_HALF != 0 {
                nd_print!(ndo, " 11g/10Mhz")?;
            } else if flags & IEEE80211_CHAN_QUARTER != 0 {
                nd_print!(ndo, " 11g/5Mhz")?;
            } else {
                nd_print!(ndo, " 11g")?;
            }
        } else if is(IEEE80211_CHAN_B) {
            nd_print!(ndo, " 11b")?;
        }
        if flags & IEEE80211_CHAN_TURBO != 0 {
            nd_print!(ndo, " Turbo")?;
        }
    }
    if flags & IEEE80211_CHAN_HT20 != 0 {
        nd_print!(ndo, " ht/20")?;
    } else if flags & IEEE80211_CHAN_HT40D != 0 {
        nd_print!(ndo, " ht/40-")?;
    } else if flags & IEEE80211_CHAN_HT40U != 0 {
        nd_print!(ndo, " ht/40+")?;
    }
    nd_print!(ndo, " ")
}

/// The value of a field, or the end of the radiotap header after the
/// marker when the header has no room for it.
macro_rules! field {
    ($ndo:expr, $read:expr) => {
        match $read {
            Some(value) => value,
            None => {
                nd_print_trunc($ndo)?;
                return Ok(false);
            }
        }
    };
}

/// Prints the field `bit`. False when nothing more of the header can be
/// read. print-802_11.c, print_radiotap_field.
fn print_radiotap_field(
    ndo: &mut Netdissect,
    s: &mut Cpack,
    bit: u32,
    flagsp: &mut u8,
    presentflags: u32,
) -> Result<bool, Stop> {
    match bit {
        IEEE80211_RADIOTAP_TSFT => {
            let tsft = field!(ndo, s.u64());
            nd_print!(ndo, "{tsft}us tsft ")?;
        }
        IEEE80211_RADIOTAP_FLAGS => {
            let flags = field!(ndo, s.u8());
            *flagsp = flags;
            for (flag, text) in [
                (IEEE80211_RADIOTAP_F_CFP, "cfp "),
                (IEEE80211_RADIOTAP_F_SHORTPRE, "short preamble "),
                (IEEE80211_RADIOTAP_F_WEP, "wep "),
                (IEEE80211_RADIOTAP_F_FRAG, "fragmented "),
                (IEEE80211_RADIOTAP_F_BADFCS, "bad-fcs "),
            ] {
                if flags & flag != 0 {
                    nd_print!(ndo, "{text}")?;
                }
            }
        }
        IEEE80211_RADIOTAP_RATE => {
            let rate = field!(ndo, s.u8());
            // The original takes 0x80 with an index up to 15 for an MCS,
            // as FreeBSD sends it.
            if (0x80..=0x8f).contains(&rate) {
                nd_print!(ndo, "MCS {} ", rate & 0x7f)?;
            } else {
                nd_print!(ndo, "{} Mb/s ", printf_fixed(0.5 * f64::from(rate), 1))?;
            }
        }
        IEEE80211_RADIOTAP_CHANNEL => {
            let frequency = field!(ndo, s.u16());
            let flags = field!(ndo, s.u16());
            // XChannel replaces Channel.
            if presentflags & radiotap_bit(IEEE80211_RADIOTAP_XCHANNEL) == 0 {
                print_chaninfo(ndo, frequency, u32::from(flags), presentflags)?;
            }
        }
        IEEE80211_RADIOTAP_FHSS => {
            let hopset = field!(ndo, s.u8());
            let hoppat = field!(ndo, s.u8());
            nd_print!(ndo, "fhset {hopset} fhpat {hoppat} ")?;
        }
        IEEE80211_RADIOTAP_DBM_ANTSIGNAL => {
            let dbm = field!(ndo, s.i8());
            nd_print!(ndo, "{dbm}dBm signal ")?;
        }
        IEEE80211_RADIOTAP_DBM_ANTNOISE => {
            let dbm = field!(ndo, s.i8());
            nd_print!(ndo, "{dbm}dBm noise ")?;
        }
        IEEE80211_RADIOTAP_LOCK_QUALITY => {
            let quality = field!(ndo, s.u16());
            nd_print!(ndo, "{quality} sq ")?;
        }
        IEEE80211_RADIOTAP_TX_ATTENUATION => {
            let attenuation = field!(ndo, s.i16());
            nd_print!(ndo, "{} tx power ", -i32::from(attenuation))?;
        }
        IEEE80211_RADIOTAP_DB_TX_ATTENUATION => {
            let attenuation = field!(ndo, s.i8());
            nd_print!(ndo, "{}dB tx attenuation ", -i32::from(attenuation))?;
        }
        IEEE80211_RADIOTAP_DBM_TX_POWER => {
            let power = field!(ndo, s.i8());
            nd_print!(ndo, "{power}dBm tx power ")?;
        }
        IEEE80211_RADIOTAP_ANTENNA => {
            let antenna = field!(ndo, s.u8());
            nd_print!(ndo, "antenna {antenna} ")?;
        }
        IEEE80211_RADIOTAP_DB_ANTSIGNAL => {
            let db = field!(ndo, s.u8());
            nd_print!(ndo, "{db}dB signal ")?;
        }
        IEEE80211_RADIOTAP_DB_ANTNOISE => {
            let db = field!(ndo, s.u8());
            nd_print!(ndo, "{db}dB noise ")?;
        }
        IEEE80211_RADIOTAP_RX_FLAGS => {
            field!(ndo, s.u16());
        }
        IEEE80211_RADIOTAP_XCHANNEL => {
            let flags = field!(ndo, s.u32());
            let frequency = field!(ndo, s.u16());
            field!(ndo, s.u8());
            field!(ndo, s.u8());
            print_chaninfo(ndo, frequency, flags, presentflags)?;
        }
        IEEE80211_RADIOTAP_MCS => {
            let known = field!(ndo, s.u8());
            let flags = field!(ndo, s.u8());
            let mcs_index = field!(ndo, s.u8());
            mcs_print(ndo, known, flags, mcs_index)?;
        }
        IEEE80211_RADIOTAP_AMPDU_STATUS => {
            field!(ndo, s.u32());
            field!(ndo, s.u16());
            field!(ndo, s.u8());
            field!(ndo, s.u8());
        }
        IEEE80211_RADIOTAP_VHT => {
            let known = field!(ndo, s.u16());
            let flags = field!(ndo, s.u8());
            let bandwidth = field!(ndo, s.u8());
            let mut mcs_nss = [0; 4];
            for value in &mut mcs_nss {
                *value = field!(ndo, s.u8());
            }
            let coding = field!(ndo, s.u8());
            field!(ndo, s.u8());
            field!(ndo, s.u16());
            vht_print(ndo, known, flags, bandwidth, mcs_nss, coding)?;
        }
        _ => {
            // The size of the field is unknown, so nothing after it can
            // be found.
            nd_print!(ndo, "[bit {bit}] ")?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// The MCS field. print-802_11.c, print_radiotap_field.
fn mcs_print(ndo: &mut Netdissect, known: u8, flags: u8, mcs_index: u8) -> PrintResult {
    if known & IEEE80211_RADIOTAP_MCS_MCS_INDEX_KNOWN != 0 {
        // The original looks up the rate when it knows the bandwidth or
        // the guard interval, one of them is enough.
        let either =
            IEEE80211_RADIOTAP_MCS_BANDWIDTH_KNOWN | IEEE80211_RADIOTAP_MCS_GUARD_INTERVAL_KNOWN;
        let mut htrate = 0.0;
        if mcs_index <= MAX_MCS_INDEX && known & either != 0 {
            let width = usize::from(
                flags & IEEE80211_RADIOTAP_MCS_BANDWIDTH_MASK
                    == IEEE80211_RADIOTAP_MCS_BANDWIDTH_40,
            );
            let gi = usize::from(flags & IEEE80211_RADIOTAP_MCS_SHORT_GI != 0);
            htrate = IEEE80211_FLOAT_HTRATES
                .get(usize::from(mcs_index))
                .and_then(|rates| rates.get(width))
                .and_then(|rates| rates.get(gi))
                .copied()
                .unwrap_or(0.0);
        }
        if htrate != 0.0 {
            nd_print!(
                ndo,
                "{} Mb/s MCS {mcs_index} ",
                printf_fixed(f64::from(htrate), 1)
            )?;
        } else {
            nd_print!(ndo, "MCS {mcs_index} ")?;
        }
    }
    if known & IEEE80211_RADIOTAP_MCS_BANDWIDTH_KNOWN != 0 {
        let index = usize::from(flags & IEEE80211_RADIOTAP_MCS_BANDWIDTH_MASK);
        nd_print!(
            ndo,
            "{} ",
            HT_BANDWIDTH.get(index).copied().unwrap_or_default()
        )?;
    }
    if known & IEEE80211_RADIOTAP_MCS_GUARD_INTERVAL_KNOWN != 0 {
        let gi = if flags & IEEE80211_RADIOTAP_MCS_SHORT_GI != 0 {
            "short"
        } else {
            "long"
        };
        nd_print!(ndo, "{gi} GI ")?;
    }
    if known & IEEE80211_RADIOTAP_MCS_HT_FORMAT_KNOWN != 0 {
        let format = if flags & IEEE80211_RADIOTAP_MCS_HT_GREENFIELD != 0 {
            "greenfield"
        } else {
            "mixed"
        };
        nd_print!(ndo, "{format} ")?;
    }
    if known & IEEE80211_RADIOTAP_MCS_FEC_TYPE_KNOWN != 0 {
        let fec = if flags & IEEE80211_RADIOTAP_MCS_FEC_LDPC != 0 {
            "LDPC"
        } else {
            "BCC"
        };
        nd_print!(ndo, "{fec} FEC ")?;
    }
    if known & IEEE80211_RADIOTAP_MCS_STBC_KNOWN != 0 {
        let stbc = (flags & IEEE80211_RADIOTAP_MCS_STBC_MASK) >> IEEE80211_RADIOTAP_MCS_STBC_SHIFT;
        nd_print!(ndo, "RX-STBC{stbc} ")?;
    }
    Ok(())
}

/// The VHT field. print-802_11.c, print_radiotap_field.
fn vht_print(
    ndo: &mut Netdissect,
    known: u16,
    flags: u8,
    bandwidth: u8,
    mcs_nss: [u8; 4],
    coding: u8,
) -> PrintResult {
    for (user, value) in (0..).zip(mcs_nss) {
        let nss = value & IEEE80211_RADIOTAP_VHT_NSS_MASK;
        let mcs = (value & IEEE80211_RADIOTAP_VHT_MCS_MASK) >> IEEE80211_RADIOTAP_VHT_MCS_SHIFT;
        if nss == 0 {
            continue;
        }
        nd_print!(ndo, "User {user} MCS {mcs} ")?;
        let fec = if coding & (IEEE80211_RADIOTAP_CODING_LDPC_USERN << user) != 0 {
            "LDPC"
        } else {
            "BCC"
        };
        nd_print!(ndo, "{fec} FEC ")?;
    }
    if known & IEEE80211_RADIOTAP_VHT_BANDWIDTH_KNOWN != 0 {
        let index = usize::from(bandwidth & IEEE80211_RADIOTAP_VHT_BANDWIDTH_MASK);
        nd_print!(
            ndo,
            "{} ",
            VHT_BANDWIDTH.get(index).copied().unwrap_or_default()
        )?;
    }
    if known & IEEE80211_RADIOTAP_VHT_GUARD_INTERVAL_KNOWN != 0 {
        let gi = if flags & IEEE80211_RADIOTAP_VHT_SHORT_GI != 0 {
            "short"
        } else {
            "long"
        };
        nd_print!(ndo, "{gi} GI ")?;
    }
    Ok(())
}

/// Prints the fields of one presence bitmap of the radiotap namespace.
/// False when nothing more of the header can be read.
/// print-802_11.c, print_in_radiotap_namespace.
fn print_in_radiotap_namespace(
    ndo: &mut Netdissect,
    s: &mut Cpack,
    flags: &mut u8,
    presentflags: u32,
    bit0: u32,
) -> Result<bool, Stop> {
    let mut present = presentflags;
    while present != 0 {
        let next_present = present & (present - 1);
        let bitno = (present ^ next_present).trailing_zeros();
        // The bits from here on mean the same in every bitmap.
        if bitno >= IEEE80211_RADIOTAP_NAMESPACE {
            break;
        }
        if !print_radiotap_field(ndo, s, bit0.wrapping_add(bitno), flags, presentflags)? {
            return Ok(false);
        }
        present = next_present;
    }
    Ok(true)
}

/// The length of the fields of a vendor namespace. The OUI and the
/// sub-namespace before it are read and left alone. print-802_11.c,
/// ieee802_11_radio_print.
fn vendor_skip_length(s: &mut Cpack) -> Option<u16> {
    // The original checks the room for the alignment and then reads the
    // bytes from where it was.
    s.align_and_reserve(2)?;
    for _ in 0..4 {
        s.u8()?;
    }
    s.u16()
}

/// print-802_11.c, ieee802_11_radio_print.
pub(crate) fn ieee802_11_radio_print(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
) -> Result<u32, Stop> {
    ndo.protocol = "802.11_radio";
    if caplen < RADIOTAP_HDR_LEN as u32 {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let len = usize::from(get_le_u16(p, RADIOTAP_LEN)?);
    // The length covers the whole header, so it cannot be shorter than the
    // fixed part. Without the whole header the original gives up.
    if len < RADIOTAP_HDR_LEN || (caplen as usize) < len {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let header = get_bytes(p, 0, len)?;
    let mut cpacker = Cpack {
        buf: header,
        next: RADIOTAP_HDR_LEN,
    };
    let mut last_present = RADIOTAP_PRESENT;
    while last_present + 4 <= len
        && get_le_u32(header, last_present)? & radiotap_bit(IEEE80211_RADIOTAP_EXT) != 0
    {
        cpacker.advance(4);
        last_present += 4;
    }
    // More bitmaps than the header has room for.
    if last_present + 4 > len {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }

    let mut bit0: u32 = 0;
    let mut vendor_namespace = false;
    let mut skip_length: u16 = 0;
    let mut flags = 0;
    for present in (RADIOTAP_PRESENT..=last_present).step_by(4) {
        let presentflags = get_le_u32(header, present)?;
        if vendor_namespace {
            // No vendor namespace has a printer, its fields are skipped.
            if !cpacker.advance(usize::from(skip_length)) {
                break;
            }
            skip_length = 0;
        } else if !print_in_radiotap_namespace(ndo, &mut cpacker, &mut flags, presentflags, bit0)? {
            break;
        }
        let namespace = radiotap_bit(IEEE80211_RADIOTAP_NAMESPACE);
        let vendor = radiotap_bit(IEEE80211_RADIOTAP_VENDOR_NAMESPACE);
        match presentflags & (namespace | vendor) {
            0 => bit0 = bit0.wrapping_add(32),
            switch if switch == namespace => {
                bit0 = 0;
                vendor_namespace = false;
                skip_length = 0;
            }
            switch if switch == vendor => {
                bit0 = 0;
                vendor_namespace = true;
                match vendor_skip_length(&mut cpacker) {
                    Some(length) => skip_length = length,
                    None => nd_print_trunc(ndo)?,
                }
            }
            // The meaning of both bits is undefined, the original ignores
            // them.
            _ => {}
        }
    }

    // Atheros pads the 802.11 header.
    let pad = flags & IEEE80211_RADIOTAP_F_DATAPAD != 0;
    let fcslen = if flags & IEEE80211_RADIOTAP_F_FCS != 0 {
        4
    } else {
        0
    };
    let len = len as u32;
    let hdrlen = ieee802_11_print(
        ndo,
        after(p, len as usize),
        length.wrapping_sub(len),
        caplen - len,
        pad,
        fcslen,
    )?;
    Ok(len.wrapping_add(hdrlen))
}

/// print-802_11.c, ieee802_11_radio_avs_print.
fn ieee802_11_radio_avs_print(
    ndo: &mut Netdissect,
    p: &[u8],
    length: u32,
    caplen: u32,
) -> Result<u32, Stop> {
    ndo.protocol = "802.11_radio_avs";
    if caplen < 8 {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let caphdr_len = get_be_u32(p, 4)?;
    // The header cannot be shorter than the cookie and the length.
    if caphdr_len < 8 || caplen < caphdr_len {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let hdrlen = ieee802_11_print(
        ndo,
        after(p, caphdr_len as usize),
        length.wrapping_sub(caphdr_len),
        caplen - caphdr_len,
        false,
        0,
    )?;
    Ok(caphdr_len.wrapping_add(hdrlen))
}

/// The Prism header, or an AVS header with its cookie. print-802_11.c,
/// prism_if_print.
pub fn prism_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "prism";
    let caplen = h.caplen;
    if caplen < 4 {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return Ok(());
    }
    let msgcode = get_be_u32(p, 0)?;
    if msgcode == WLANCAP_MAGIC_COOKIE_V1 || msgcode == WLANCAP_MAGIC_COOKIE_V2 {
        let hdrlen = ieee802_11_radio_avs_print(ndo, p, h.len, caplen)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
        return Ok(());
    }
    if caplen < PRISM_HDR_LEN {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return Ok(());
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(PRISM_HDR_LEN);
    let p = after(p, PRISM_HDR_LEN as usize);
    let hdrlen = ieee802_11_print(
        ndo,
        p,
        h.len.wrapping_sub(PRISM_HDR_LEN),
        caplen - PRISM_HDR_LEN,
        false,
        0,
    )?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// print-802_11.c, ieee802_11_radio_if_print.
pub fn ieee802_11_radio_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "802.11_radio";
    let hdrlen = ieee802_11_radio_print(ndo, p, h.len, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// print-802_11.c, ieee802_11_radio_avs_if_print.
pub fn ieee802_11_radio_avs_if_print(
    ndo: &mut Netdissect,
    h: &PacketHeader,
    p: &[u8],
) -> PrintResult {
    ndo.protocol = "802.11_radio_avs";
    let hdrlen = ieee802_11_radio_avs_print(ndo, p, h.len, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// print-802_11.c, auth_alg_text.
const AUTH_ALG_TEXT: &[&str] = &["Open System", "Shared Key", "EAP"];

/// print-802_11.c, status_text.
const STATUS_TEXT: &[&str] = &[
    "Successful",
    "Unspecified failure",
    "TDLS wakeup schedule rejected but alternative schedule provided",
    "TDLS wakeup schedule rejected",
    "Reserved",
    "Security disabled",
    "Unacceptable lifetime",
    "Not in same BSS",
    "Reserved",
    "Reserved",
    "Cannot Support all requested capabilities in the Capability Information field",
    "Reassociation denied due to inability to confirm that association exists",
    "Association denied due to reason outside the scope of this standard",
    "Responding STA does not support the specified authentication algorithm",
    "Received an Authentication frame with authentication transaction sequence number out of expected sequence",
    "Authentication rejected because of challenge failure",
    "Authentication rejected due to timeout waiting for next frame in sequence",
    "Association denied because AP is unable to handle additional associated STAs",
    "Association denied due to requesting STA not supporting all of the data rates in the BSSBasicRateSet parameter, the Basic HT-MCS Set field of the HT Operation parameter, or the Basic VHT-MCS and NSS Set field in the VHT Operation parameter",
    "Association denied due to requesting STA not supporting the short preamble option",
    "Reserved",
    "Reserved",
    "Association request rejected because Spectrum Management capability is required",
    "Association request rejected because the information in the Power Capability element is unacceptable",
    "Association request rejected because the information in the Supported Channels element is unacceptable",
    "Association denied due to requesting STA not supporting the Short Slot Time option",
    "Reserved",
    "Association denied because the requested STA does not support HT features",
    "R0KH unreachable",
    "Association denied because the requesting STA does not support the phased coexistence operation (PCO) transition time required by the AP",
    "Association request rejected temporarily; try again later",
    "Robust management frame policy violation",
    "Unspecified, QoS-related failure",
    "Association denied because QoS AP or PCP has insufficient bandwidth to handle another QoS STA",
    "Association denied due to excessive frame loss rates and/or poor conditions on current operating channel",
    "Association (with QoS BSS) denied because the requesting STA does not support the QoS facility",
    "Reserved",
    "The request has been declined",
    "The request has not been successful as one or more parameters have invalid values",
    "The allocation or TS has not been created because the request cannot be honored; however, a suggested TSPEC/DMG TSPEC is provided so that the initiating STA can attempt to set another allocation or TS with the suggested changes to the TSPEC/DMG TSPEC",
    "Invalid element, i.e., an element defined in this standard for which the content does not meet the specifications in Clause 9",
    "Invalid group cipher",
    "Invalid pairwise cipher",
    "Invalid AKMP",
    "Unsupported RSNE version",
    "Invalid RSNE capabilities",
    "Cipher suite rejected because of security policy",
    "The TS or allocation has not been created; however, the HC or PCP might be capable of creating a TS or allocation, in response to a request, after the time indicated in the TS Delay element",
    "Direct Link is not allowed in the BSS by policy",
    "The Destination STA is not present within this BSS",
    "The Destination STA is not a QoS STA",
    "Association denied because the listen interval is too large",
    "Invalid FT Action frame count",
    "Invalid pairwise master key identifier (PMKID)",
    "Invalid MDE",
    "Invalid FTE",
    "Requested TCLAS processing is not supported by the AP or PCP",
    "The AP or PCP has insufficient TCLAS processing resources to satisfy the request",
    "The TS has not been created because the request cannot be honored; however, the HC or PCP suggests that the STA transition to a different BSS to set up the TS",
    "GAS Advertisement Protocol not supported",
    "No outstanding GAS request",
    "GAS Response not received from the Advertisement Server",
    "STA timed out waiting for GAS Query Response",
    "LARGE GAS Response is larger than query response length limit",
    "Request refused because home network does not support request",
    "Advertisement Server in the network is not currently reachable",
    "Reserved",
    "Request refused due to permissions received via SSPN interface",
    "Request refused because the AP or PCP does not support unauthenticated access",
    "Reserved",
    "Reserved",
    "Reserved",
    "Invalid contents of RSNE",
    "U-APSD coexistence is not supported",
    "Requested U-APSD coexistence mode is not supported",
    "Requested Interval/Duration value cannot be supported with U-APSD coexistence",
    "Authentication is rejected because an Anti-Clogging Token is required",
    "Authentication is rejected because the offered finite cyclic group is not supported",
    "The TBTT adjustment request has not been successful because the STA could not find an alternative TBTT",
    "Transmission failure",
    "Requested TCLAS Not Supported",
    "TCLAS Resources Exhausted",
    "Rejected with Suggested BSS transition",
    "Reject with recommended schedule",
    "Reject because no wakeup schedule specified",
    "Success, the destination STA is in power save mode",
    "FST pending, in process of admitting FST session",
    "Performing FST now",
    "FST pending, gap(s) in block ack window",
    "Reject because of U-PID setting",
    "Reserved",
    "Reserved",
    "(Re)Association refused for some external reason",
    "(Re)Association refused because of memory limits at the AP",
    "(Re)Association refused because emergency services are not supported at the AP",
    "GAS query response not yet received",
    "Reject since the request is for transition to a frequency band subject to DSE procedures and FST Initiator is a dependent STA",
    "Requested TCLAS processing has been terminated by the AP",
    "The TS schedule conflicts with an existing schedule; an alternative schedule is provided",
    "The association has been denied; however, one or more Multi-band elements are included that can be used by the receiving STA to join the BSS",
    "The request failed due to a reservation conflict",
    "The request failed due to exceeded MAF limit",
    "The request failed due to exceeded MCCA track limit",
    "Association denied because the information in theSpectrum Management field is unacceptable",
    "Association denied because the requesting STA does not support VHT features",
    "Enablement denied",
    "Enablement denied due to restriction from an authorized GDB",
    "Authorization deenabled",
];

/// print-802_11.c, reason_text.
const REASON_TEXT: &[&str] = &[
    "Reserved",
    "Unspecified reason",
    "Previous authentication no longer valid",
    "Deauthenticated because sending STA is leaving (or has left) IBSS or ESS",
    "Disassociated due to inactivity",
    "Disassociated because AP is unable to handle all currently  associated STAs",
    "Class 2 frame received from nonauthenticated STA",
    "Class 3 frame received from nonassociated STA",
    "Disassociated because sending STA is leaving (or has left) BSS",
    "STA requesting (re)association is not authenticated with responding STA",
    "Disassociated because the information in the Power Capability element is unacceptable",
    "Disassociated because the information in the Supported Channels element is unacceptable",
    "Disassociated due to BSS transition management",
    "Invalid element, i.e., an element defined in this standard for which the content does not meet the specifications in Clause 9",
    "Message integrity code (MIC) failure",
    "4-Way Handshake timeout",
    "Group key handshake timeout",
    "Information element in 4-Way Handshake different from (Re)AssociationRequest/Probe Response/Beacon frame",
    "Invalid group cipher",
    "Invalid pairwise cipher",
    "Invalid AKMP",
    "Unsupported RSNE version",
    "Invalid RSNE capabilities",
    "IEEE 802.1X authentication failed",
    "Cipher suite rejected because of the security policy",
    "TDLS direct-link teardown due to TDLS peer STA unreachable via the TDLS direct link",
    "TDLS direct-link teardown for unspecified reason",
    "Disassociated because session terminated by SSP request",
    "Disassociated because of lack of SSP roaming agreement",
    "Requested service rejected because of SSP cipher suite or AKM requirement",
    "Requested service not authorized in this location",
    "TS deleted because QoS AP lacks sufficient bandwidth for this QoS STA due to a change in BSS service characteristics or operational mode (e.g. an HT BSS change from 40 MHz channel to 20 MHz channel)",
    "Disassociated for unspecified, QoS-related reason",
    "Disassociated because QoS AP lacks sufficient bandwidth for this QoS STA",
    "Disassociated because of excessive number of frames that need to be acknowledged, but are not acknowledged due to AP transmissions and/or poor channel conditions",
    "Disassociated because STA is transmitting outside the limits of its TXOPs",
    "Requested from peer STA as the STA is leaving the BSS (or resetting)",
    "Requested from peer STA as it does not want to use the mechanism",
    "Requested from peer STA as the STA received frames using the mechanism for which a set up is required",
    "Requested from peer STA due to time out",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Peer STA does not support the requested cipher suite",
    "In a DLS Teardown frame: The teardown was initiated by the DLS peer. In a Disassociation frame: Disassociated because authorized access limit reached",
    "In a DLS Teardown frame: The teardown was initiated by the AP. In a Disassociation frame: Disassociated due to external service requirements",
    "Invalid FT Action frame count",
    "Invalid pairwise master key identifier (PMKID)",
    "Invalid MDE",
    "Invalid FTE",
    "Mesh peering canceled for unknown reasons",
    "The mesh STA has reached the supported maximum number of peer mesh STAs",
    "The received information violates the Mesh Configuration policy configured in the mesh STA profile",
    "The mesh STA has received a Mesh Peering Close frame requesting to close the mesh peering",
    "The mesh STA has resent dot11MeshMaxRetries Mesh Peering Open frames, without receiving a Mesh Peering Confirm frame",
    "The confirmTimer for the mesh peering instance times out",
    "The mesh STA fails to unwrap the GTK or the values in the wrapped contents do not match",
    "The mesh STA receives inconsistent information about the mesh parameters between mesh peering Management frames",
    "The mesh STA fails the authenticated mesh peering exchange because due to failure in selecting either the pairwise ciphersuite or group ciphersuite",
    "The mesh STA does not have proxy information for this external destination",
    "The mesh STA does not have forwarding information for this destination",
    "The mesh STA determines that the link to the next hop of an active path in its forwarding information is no longer usable",
    "The Deauthentication frame was sent because the MAC address of the STA already exists in the mesh BSS",
    "The mesh STA performs channel switch to meet regulatory requirements",
    "The mesh STA performs channel switching with unspecified reason",
];

/// print-802_11.c, ht_bandwidth.
const HT_BANDWIDTH: &[&str] = &["20 MHz", "40 MHz", "20 MHz (L)", "20 MHz (U)"];

/// print-802_11.c, vht_bandwidth.
const VHT_BANDWIDTH: &[&str] = &[
    "20 MHz",
    "40 MHz",
    "20 MHz (L)",
    "20 MHz (U)",
    "80 MHz",
    "80 MHz (L)",
    "80 MHz (U)",
    "80 MHz (LL)",
    "80 MHz (LU)",
    "80 MHz (UL)",
    "80 MHz (UU)",
    "160 MHz",
    "160 MHz (L)",
    "160 MHz (U)",
    "160 MHz (LL)",
    "160 MHz (LU)",
    "160 MHz (UL)",
    "160 MHz (UU)",
    "160 MHz (LLL)",
    "160 MHz (LLU)",
    "160 MHz (LUL)",
    "160 MHz (UUU)",
    "160 MHz (ULL)",
    "160 MHz (ULU)",
    "160 MHz (UUL)",
    "160 MHz (UUU)",
    "unknown (26)",
    "unknown (27)",
    "unknown (28)",
    "unknown (29)",
    "unknown (30)",
    "unknown (31)",
];

/// print-802_11.c, ieee80211_float_htrates. By MCS index, 20 or 40 MHz,
/// and long or short guard interval.
const IEEE80211_FLOAT_HTRATES: [[[f32; 2]; 2]; 77] = [
    [[6.5, 7.2], [13.5, 15.0]],
    [[13.0, 14.4], [27.0, 30.0]],
    [[19.5, 21.7], [40.5, 45.0]],
    [[26.0, 28.9], [54.0, 60.0]],
    [[39.0, 43.3], [81.0, 90.0]],
    [[52.0, 57.8], [108.0, 120.0]],
    [[58.5, 65.0], [121.5, 135.0]],
    [[65.0, 72.2], [135.0, 150.0]],
    [[13.0, 14.4], [27.0, 30.0]],
    [[26.0, 28.9], [54.0, 60.0]],
    [[39.0, 43.3], [81.0, 90.0]],
    [[52.0, 57.8], [108.0, 120.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[104.0, 115.6], [216.0, 240.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[130.0, 144.4], [270.0, 300.0]],
    [[19.5, 21.7], [40.5, 45.0]],
    [[39.0, 43.3], [81.0, 90.0]],
    [[58.5, 65.0], [121.5, 135.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[156.0, 173.3], [324.0, 360.0]],
    [[175.5, 195.0], [364.5, 405.0]],
    [[195.0, 216.7], [405.0, 450.0]],
    [[26.0, 28.9], [54.0, 60.0]],
    [[52.0, 57.8], [108.0, 120.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[104.0, 115.6], [216.0, 240.0]],
    [[156.0, 173.3], [324.0, 360.0]],
    [[208.0, 231.1], [432.0, 480.0]],
    [[234.0, 260.0], [486.0, 540.0]],
    [[260.0, 288.9], [540.0, 600.0]],
    [[0.0, 0.0], [6.0, 6.7]],
    [[39.0, 43.3], [81.0, 90.0]],
    [[52.0, 57.8], [108.0, 120.0]],
    [[65.0, 72.2], [135.0, 150.0]],
    [[58.5, 65.0], [121.5, 135.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[97.5, 108.3], [202.5, 225.0]],
    [[52.0, 57.8], [108.0, 120.0]],
    [[65.0, 72.2], [135.0, 150.0]],
    [[65.0, 72.2], [135.0, 150.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[91.0, 101.1], [189.0, 210.0]],
    [[91.0, 101.1], [189.0, 210.0]],
    [[104.0, 115.6], [216.0, 240.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[97.5, 108.3], [202.5, 225.0]],
    [[97.5, 108.3], [202.5, 225.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[136.5, 151.7], [283.5, 315.0]],
    [[136.5, 151.7], [283.5, 315.0]],
    [[156.0, 173.3], [324.0, 360.0]],
    [[65.0, 72.2], [135.0, 150.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[91.0, 101.1], [189.0, 210.0]],
    [[78.0, 86.7], [162.0, 180.0]],
    [[91.0, 101.1], [189.0, 210.0]],
    [[104.0, 115.6], [216.0, 240.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[104.0, 115.6], [216.0, 240.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[130.0, 144.4], [270.0, 300.0]],
    [[130.0, 144.4], [270.0, 300.0]],
    [[143.0, 158.9], [297.0, 330.0]],
    [[97.5, 108.3], [202.5, 225.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[136.5, 151.7], [283.5, 315.0]],
    [[117.0, 130.0], [243.0, 270.0]],
    [[136.5, 151.7], [283.5, 315.0]],
    [[156.0, 173.3], [324.0, 360.0]],
    [[175.5, 195.0], [364.5, 405.0]],
    [[156.0, 173.3], [324.0, 360.0]],
    [[175.5, 195.0], [364.5, 405.0]],
    [[195.0, 216.7], [405.0, 450.0]],
    [[195.0, 216.7], [405.0, 450.0]],
    [[214.5, 238.3], [445.5, 495.0]],
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    /// The entries of a C array of strings, with adjacent literals joined
    /// like the compiler does.
    fn c_string_array(source: &str, name: &str) -> Vec<String> {
        let start = source.find(&format!("*{name}[")).expect(name);
        let body = source.get(start..).expect(name);
        let body = body
            .get(body.find('{').expect(name)..body.find("};").expect(name))
            .expect(name);
        let mut entries = Vec::new();
        let mut current: Option<String> = None;
        let mut rest = body;
        while let Some(at) = rest.find(['"', ',', '/']) {
            let (_, tail) = rest.split_at(at);
            if let Some(tail) = tail.strip_prefix("/*") {
                rest = tail.split_once("*/").expect("comment").1;
            } else if let Some(tail) = tail.strip_prefix(',') {
                entries.extend(current.take());
                rest = tail;
            } else {
                let tail = tail.strip_prefix('"').expect("string");
                let (text, tail) = tail.split_once('"').expect("string");
                current.get_or_insert_with(String::new).push_str(text);
                rest = tail;
            }
        }
        entries.extend(current);
        entries
    }

    /// The values and texts of a macro like PRINT_HT_ACTION.
    fn action_macro(source: &str, name: &str) -> Vec<(u8, String)> {
        let start = source.find(&format!("{name}(v) (")).expect(name);
        let body = source.get(start..).expect(name);
        body.lines()
            .skip(1)
            .take_while(|line| !line.contains("Act#"))
            .map(|line| {
                let (_, rest) = line.split_once("(v) == ").expect(name);
                let (value, rest) = rest.split_once(' ').expect(name);
                let text = rest.split('"').nth(1).expect(name);
                (value.parse().expect(name), text.to_owned())
            })
            .collect()
    }

    fn owned(table: &[(u8, &str)]) -> Vec<(u8, String)> {
        table.iter().map(|&(v, t)| (v, t.to_owned())).collect()
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-802_11.c");
        let mut defines = c_constants(&[&source]);
        let types = source.find("enum ieee80211_radiotap_type {").expect("enum");
        for line in source.get(types..).expect("enum").lines().skip(1) {
            if line.starts_with('}') {
                break;
            }
            if let Some((name, value)) = line.trim().trim_end_matches(',').split_once(" = ") {
                defines.insert(name, value.parse().expect(name));
            }
        }
        // The offsets in the headers have no defines in the original. The
        // tests below print the fields at them.
        let offsets = [
            "ADDR1",
            "ADDR2",
            "ADDR3",
            "ADDR4",
            "CTRL_BAR_CTL",
            "CTRL_BAR_SEQ",
            "CTRL_END_BSSID",
            "CTRL_PS_POLL_AID",
            "CTRL_PS_POLL_BSSID",
            "CTRL_RA",
            "CTRL_TA",
            "MGMT_BSSID",
            "MGMT_DA",
            "MGMT_DURATION",
            "MGMT_SA",
            "RADIOTAP_HDR_LEN",
            "RADIOTAP_LEN",
            "RADIOTAP_PRESENT",
        ];
        let mut checked = 0;
        for (name, value) in module_constants(include_str!("print_802_11.rs")) {
            if offsets.contains(&name) {
                continue;
            }
            // Rust wants the last letter of this name in upper case.
            let c_name = match name {
                "IEEE80211_RADIOTAP_CODING_LDPC_USERN" => "IEEE80211_RADIOTAP_CODING_LDPC_USERn",
                name => name,
            };
            assert_eq!(defines.get(c_name), Some(&value), "{name}");
            checked += 1;
        }
        assert_eq!(checked, 116);
        assert_eq!(values(ST_STR), c_table_values(&source, "st_str", &defines));
        assert_eq!(
            values(CTRL_STR),
            c_table_values(&source, "ctrl_str", &defines)
        );
        assert_eq!(
            AUTH_ALG_TEXT.to_vec(),
            c_string_array(&source, "auth_alg_text")
        );
        assert_eq!(STATUS_TEXT.to_vec(), c_string_array(&source, "status_text"));
        assert_eq!(REASON_TEXT.to_vec(), c_string_array(&source, "reason_text"));
        assert_eq!(STATUS_TEXT.len(), 108);
        assert_eq!(REASON_TEXT.len(), 67);
        assert_eq!(
            HT_BANDWIDTH.to_vec(),
            c_string_array(&source, "ht_bandwidth")
        );
        assert_eq!(
            VHT_BANDWIDTH.to_vec(),
            c_string_array(&source, "vht_bandwidth")
        );
        assert_eq!(VHT_BANDWIDTH.len(), 32);
        let start = source.find("ieee80211_float_htrates[").expect("htrates");
        let body = source.get(start..).expect("htrates");
        let body = body
            .get(..body.find("};").expect("htrates"))
            .expect("htrates");
        let rates: Vec<f32> = body
            .split(|c: char| !(c.is_ascii_digit() || c == '.' || c == 'f'))
            .filter_map(|word| word.strip_suffix('f')?.parse().ok())
            .collect();
        let table: Vec<f32> = IEEE80211_FLOAT_HTRATES
            .iter()
            .flatten()
            .flatten()
            .copied()
            .collect();
        assert_eq!(table, rates);
        assert_eq!(table.len(), 4 * (usize::from(MAX_MCS_INDEX) + 1));
        assert_eq!(
            c_struct_size(&source, "ieee80211_radiotap_header"),
            RADIOTAP_HDR_LEN as u32
        );
        assert_eq!(owned(HT_ACTIONS), action_macro(&source, "PRINT_HT_ACTION"));
        assert_eq!(owned(BA_ACTIONS), action_macro(&source, "PRINT_BA_ACTION"));
        assert_eq!(
            owned(MESH_ACTIONS),
            action_macro(&source, "PRINT_MESH_ACTION")
        );
        assert_eq!(
            owned(MULTIHOP_ACTIONS),
            action_macro(&source, "PRINT_MULTIHOP_ACTION")
        );
        assert_eq!(
            owned(SELFPROT_ACTIONS),
            action_macro(&source, "PRINT_SELFPROT_ACTION")
        );
        // The limits of parse_elements are the buffers of the original.
        for field in ["ssid[33]", "rate[16]", "text[254]", "bitmap[251]"] {
            assert!(source.contains(field), "{field}");
        }
    }

    fn cut(data: &[u8], len: usize) -> &[u8] {
        data.get(..len).expect("len")
    }

    const DA: [u8; 6] = [0xda; 6];
    const SA: [u8; 6] = [0x5a; 6];
    const BSSID: [u8; 6] = [0xb5; 6];

    fn mac(byte: u8) -> String {
        vec![format!("{byte:02x}"); 6].join(":")
    }

    /// A management frame with a duration of 0x0102.
    fn mgmt(fc: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = fc.to_le_bytes().to_vec();
        frame.extend([0x02, 0x01]);
        frame.extend(DA);
        frame.extend(SA);
        frame.extend(BSSID);
        frame.extend([0, 0]);
        frame.extend(body);
        frame
    }

    /// Prints `frame` with -n and the flags that `set` gives. Returns the
    /// text, the result and the length of the link-layer header.
    fn run(
        frame: &[u8],
        caplen: usize,
        set: impl FnOnce(&mut Netdissect),
    ) -> (String, PrintResult, u32) {
        let data = frame.get(..caplen).expect("caplen");
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: caplen as u32,
            len: frame.len() as u32,
        };
        let mut out = Vec::new();
        let (result, ll_hdr_len) = {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            set(&mut ndo);
            let result = ieee802_11_if_print(&mut ndo, &h, data);
            (result, ndo.ll_hdr_len)
        };
        (String::from_utf8(out).expect("text"), result, ll_hdr_len)
    }

    fn print(frame: &[u8]) -> String {
        let (text, result, _) = run(frame, frame.len(), |_| ());
        result.expect("printed");
        text
    }

    fn print_e(frame: &[u8], vflag: u32) -> String {
        let (text, result, _) = run(frame, frame.len(), |ndo| {
            ndo.eflag = 1;
            ndo.vflag = vflag;
        });
        result.expect("printed");
        text
    }

    /// The fixed fields of a beacon with the capabilities `cap`.
    fn beacon_body(cap: u16, elements: &[u8]) -> Vec<u8> {
        let mut body = vec![0; 10];
        body.extend(cap.to_le_bytes());
        body.extend(elements);
        body
    }

    #[test]
    fn beacons_show_the_first_elements() {
        let elements = [
            &[1, 0][..],
            &[0, 3, b'n', b'e', b't'],
            &[1, 2, 0x82, 0x0c],
            &[3, 1, 6],
            &[0, 1, b'x'],
            &[1, 1, 0x02],
            &[3, 1, 11],
            &[3, 2, 1, 1],
            &[221, 1, 0],
        ]
        .concat();
        let frame = mgmt(0x0080, &beacon_body(0x0011, &elements));
        let (text, result, ll_hdr_len) = run(&frame, frame.len(), |_| ());
        result.expect("printed");
        assert_eq!(text, "Beacon (net) [1.0* 6.0 Mbit] ESS CH: 6, PRIVACY");
        assert_eq!(ll_hdr_len, 24);
        // A probe response has no ESS or IBSS.
        let frame = mgmt(0x0050, &beacon_body(0x0002, &elements));
        assert_eq!(print(&frame), "Probe Response (net) [1.0* 6.0 Mbit] CH: 6");
        // The SSID stops at a NUL.
        let frame = mgmt(0x0080, &beacon_body(0x0002, &[0, 3, b'a', 0, b'b']));
        assert_eq!(print(&frame), "Beacon (a) IBSS");
    }

    #[test]
    fn bad_elements_end_the_body() {
        // An element longer than the rest of the frame.
        let frame = mgmt(0x0080, &beacon_body(0x0001, &[0, 1, b'a', 3, 5, 6]));
        assert_eq!(print(&frame), "Beacon (a) ESS [|802.11]");
        // An element cut by the capture.
        let frame = mgmt(0x0080, &beacon_body(0x0001, &[0, 1, b'a', 1, 2, 2, 4]));
        let (text, result, _) = run(&frame, frame.len() - 1, |_| ());
        result.expect("printed");
        assert_eq!(text, "Beacon (a) ESS [|802.11]");
        // Elements longer than the buffers of the original.
        let long = |id: u8, len: u8| {
            let mut element = vec![id, len];
            element.resize(2 + usize::from(len), b'z');
            mgmt(0x0040, &element)
        };
        assert_eq!(
            print(&long(0, 32)),
            format!("Probe Request ({})", "z".repeat(32))
        );
        assert_eq!(print(&long(0, 33)), "Probe Request [|802.11]");
        assert_eq!(print(&long(1, 17)), "Probe Request [|802.11]");
        assert_eq!(print(&long(16, 253)), "Probe Request");
        assert_eq!(print(&long(16, 254)), "Probe Request [|802.11]");
        assert_eq!(print(&long(5, 254)), "Probe Request");
        assert_eq!(print(&long(5, 255)), "Probe Request [|802.11]");
        // A lone byte where an element starts.
        assert_eq!(print(&mgmt(0x0040, &[0])), "Probe Request [|802.11]");
        // The fixed fields cut.
        assert_eq!(print(&mgmt(0x0080, &[0; 11])), "Beacon [|802.11]");
    }

    #[test]
    fn associations_print_their_fields() {
        let mut body = vec![0, 0, 0, 0];
        body.extend([0, 2, b'i', b'd', 1, 1, 0x96]);
        assert_eq!(
            print(&mgmt(0x0000, &body)),
            "Assoc Request (id) [11.0* Mbit]"
        );
        let response = [0x10, 0, 1, 0, 0x05, 0xc0];
        assert_eq!(
            print(&mgmt(0x0010, &response)),
            "Assoc Response AID(5) : PRIVACY : Unspecified failure"
        );
        let response = [0, 0, 200, 0, 0x05, 0x00];
        assert_eq!(
            print(&mgmt(0x0030, &response)),
            "ReAssoc Response AID(5) :: n/a"
        );
        let mut body = vec![0, 0, 0, 0, 1, 2, 3, 4, 5, 6];
        body.extend([0, 1, b'r']);
        assert_eq!(
            print(&mgmt(0x0020, &body)),
            "ReAssoc Request (r) AP : 01:02:03:04:05:06"
        );
        assert_eq!(print(&mgmt(0x0020, &[0; 9])), "ReAssoc Request [|802.11]");
    }

    #[test]
    fn authentication_shows_the_status_of_responses() {
        let auth = |alg: u16, seq: u16, status: u16| {
            let body = [alg.to_le_bytes(), seq.to_le_bytes(), status.to_le_bytes()].concat();
            print(&mgmt(0x00b0, &body))
        };
        assert_eq!(
            auth(1, 3, 0),
            "Authentication (Shared Key)-3 [Challenge Text] Successful"
        );
        assert_eq!(
            auth(1, 2, 0),
            "Authentication (Shared Key)-2 [Challenge Text] "
        );
        assert_eq!(auth(0, 2, 0), "Authentication (Open System)-2: ");
        assert_eq!(
            auth(5, 0x11, 1),
            "Authentication (Reserved)-11: Unspecified failure"
        );
        assert_eq!(auth(2, 1, 500), "Authentication (EAP)-1: n/a");
        assert_eq!(print(&mgmt(0x00b0, &[0; 5])), "Authentication [|802.11]");
    }

    #[test]
    fn reasons_and_actions_name_the_source() {
        assert_eq!(
            print(&mgmt(0x00a0, &[1, 0])),
            "Disassociation: Unspecified reason"
        );
        assert_eq!(print(&mgmt(0x00a0, &[67, 0])), "Disassociation: Reserved");
        assert_eq!(print(&mgmt(0x00a0, &[1])), "Disassociation [|802.11]");
        let sa = mac(0x5a);
        assert_eq!(
            print(&mgmt(0x00c0, &[2, 0])),
            format!("DeAuthentication ({sa}): Previous authentication no longer valid")
        );
        let header = format!("BSSID:{} DA:{} SA:{sa} ", mac(0xb5), mac(0xda));
        assert_eq!(
            print_e(&mgmt(0x00c0, &[2, 0]), 0),
            format!("{header}DeAuthentication: Previous authentication no longer valid")
        );
        let action = |category: u8, action: u8| print(&mgmt(0x00d0, &[category, action]));
        assert_eq!(
            action(0, 4),
            format!("Action ({sa}): Spectrum Management Act#4")
        );
        assert_eq!(action(1, 4), format!("Action ({sa}): QoS Act#4"));
        assert_eq!(action(2, 4), format!("Action ({sa}): DLS Act#4"));
        assert_eq!(action(3, 1), format!("Action ({sa}): BA ADDBA Response"));
        assert_eq!(action(3, 3), format!("Action ({sa}): BA Act#3"));
        assert_eq!(action(7, 1), format!("Action ({sa}): HT MIMOPwrSave"));
        assert_eq!(
            action(13, 10),
            format!("Action ({sa}): MeshAction TBTT Adjustment Response")
        );
        assert_eq!(action(14, 5), format!("Action ({sa}): MultihopActionAct#5"));
        assert_eq!(
            action(15, 0),
            format!("Action ({sa}): SelfprotectAction Act#0")
        );
        assert_eq!(action(127, 9), format!("Action ({sa}): Vendor Act#9"));
        assert_eq!(
            action(200, 7),
            format!("Action ({sa}): Reserved(200) Act#7")
        );
        assert_eq!(
            print_e(&mgmt(0x00d0, &[1, 4]), 0),
            format!("{header}Action: QoS Act#4")
        );
        assert_eq!(print(&mgmt(0x00d0, &[1])), "Action [|802.11]");
        // Bodies without a printer.
        assert_eq!(print(&mgmt(0x0090, &[1])), "ATIM");
        assert_eq!(
            print(&mgmt(0x00e0, &[1])),
            "Unhandled Management subtype(e)"
        );
    }

    #[test]
    fn protected_bodies_show_the_wep_parameters() {
        let iv = [0x0a, 0, 0, 0x45];
        assert_eq!(print(&mgmt(0x4080, &iv)), "Beacon IV:  a Pad 5 KeyID 1");
        assert_eq!(print(&mgmt(0x4080, cut(&iv, 3))), "Beacon [|802.11]");
        let mut data = vec![0x08, 0x40, 0, 0];
        data.extend([0; 20]);
        data.extend([0x01, 0x02, 0x03, 0xff, 0xaa]);
        assert_eq!(print(&data), "Data IV:30201 Pad 3f KeyID 3");
        data.truncate(27);
        assert_eq!(print(&data), "Data [|802.11]");
    }

    /// A control frame with a duration of 0x0102, addresses from 0x11 up
    /// and two more bytes.
    fn ctrl(subtype: u8, len: usize) -> Vec<u8> {
        let mut frame = vec![0x04 | subtype << 4, 0, 0x02, 0x01];
        frame.extend([0x11; 6]);
        frame.extend([0x22; 6]);
        frame.extend([0x04, 0x00, 0x10, 0x00]);
        frame.truncate(len);
        frame
    }

    #[test]
    fn control_frames_print_their_addresses() {
        let (ra, ta) = (mac(0x11), mac(0x22));
        let (text, result, ll_hdr_len) = run(&ctrl(0xb, 16), 16, |_| ());
        result.expect("printed");
        assert_eq!(text, format!("Request-To-Send TA:{ta} "));
        assert_eq!(ll_hdr_len, 16);
        assert_eq!(print(&ctrl(0xc, 10)), format!("Clear-To-Send RA:{ra} "));
        assert_eq!(print(&ctrl(0xd, 10)), format!("Acknowledgment RA:{ra} "));
        assert_eq!(print(&ctrl(0x9, 16)), format!("BA RA:{ra} "));
        assert_eq!(print(&ctrl(0xe, 16)), format!("CF-End RA:{ra} "));
        assert_eq!(print(&ctrl(0xf, 16)), format!("CF-End+CF-Ack RA:{ra} "));
        assert_eq!(
            print(&ctrl(0x8, 20)),
            format!("BAR RA:{ra} TA:{ta} CTL(4) SEQ(16) ")
        );
        assert_eq!(print(&ctrl(0x7, 16)), "Control Wrapper");
        // The AID of a PS-Poll is at the place of the duration.
        assert_eq!(print(&ctrl(0xa, 16)), "Power Save-Poll AID(102)");
        assert_eq!(
            print_e(&ctrl(0xa, 16), 1),
            format!("BSSID:{ra} TA:{ta} Power Save-Poll AID(102)")
        );
        assert_eq!(
            print_e(&ctrl(0xb, 16), 1),
            format!("258us RA:{ra} TA:{ta} Request-To-Send")
        );
        assert_eq!(print_e(&ctrl(0xc, 10), 0), format!("RA:{ra} Clear-To-Send"));
        assert_eq!(print_e(&ctrl(0x9, 16), 0), format!("RA:{ra} TA:{ta} BA"));
        assert_eq!(
            print_e(&ctrl(0xe, 16), 0),
            format!("RA:{ra} BSSID:{ta} CF-End")
        );
        assert_eq!(
            print_e(&ctrl(0x8, 20), 0),
            format!(" RA:{ra} TA:{ta} CTL(4) SEQ(16) BAR")
        );
        assert_eq!(print_e(&ctrl(0x7, 16), 0), "Control Wrapper");
        // A frame shorter than its header.
        let (text, result, ll_hdr_len) = run(&ctrl(0xb, 15), 15, |_| ());
        result.expect("printed");
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11]", 16));
    }

    #[test]
    fn unknown_frames_and_short_captures() {
        let (text, result, ll_hdr_len) = run(&[0x34, 0, 0, 0], 4, |_| ());
        result.expect("printed");
        assert_eq!(
            (text.as_str(), ll_hdr_len),
            ("unknown 802.11 ctrl frame subtype (3)", 0)
        );
        assert_eq!(print(&[0x0c, 0]), "unknown 802.11 frame type (3)");
        let (text, result, ll_hdr_len) = run(&[0x80, 0, 0], 1, |_| ());
        result.expect("printed");
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11]", 1));
    }

    #[test]
    fn data_headers_follow_the_ds_bits() {
        let data = |fc: u16| {
            let mut frame = fc.to_le_bytes().to_vec();
            frame.extend([0x02, 0x01]);
            for byte in [0x01, 0x02, 0x03] {
                frame.extend([byte; 6]);
            }
            frame.extend([0, 0]);
            frame.extend([0x04; 6]);
            frame.extend([0, 0]);
            frame
        };
        let (a1, a2, a3, a4) = (mac(1), mac(2), mac(3), mac(4));
        // Frames without data end after the header.
        let (text, result, ll_hdr_len) = run(&data(0x0048), 24, |_| ());
        result.expect("printed");
        assert_eq!((text.as_str(), ll_hdr_len), ("", 24));
        assert_eq!(
            print_e(&data(0x0048), 0),
            format!("DA:{a1} SA:{a2} BSSID:{a3} ")
        );
        assert_eq!(
            print_e(&data(0x0248), 0),
            format!("DA:{a1} BSSID:{a2} SA:{a3} ")
        );
        assert_eq!(
            print_e(&data(0x0148), 0),
            format!("BSSID:{a1} SA:{a2} DA:{a3} ")
        );
        assert_eq!(
            print_e(&data(0x0348), 0),
            format!("RA:{a1} TA:{a2} DA:{a3} SA:{a4} ")
        );
        assert_eq!(
            print_e(&data(0x0058), 0),
            format!("CF Ack DA:{a1} SA:{a2} BSSID:{a3} ")
        );
        assert_eq!(
            print_e(&data(0x0068), 0),
            format!("CF Poll DA:{a1} SA:{a2} BSSID:{a3} ")
        );
        assert_eq!(
            print_e(&data(0x00f8), 0),
            format!("CF Ack/Poll+QoS DA:{a1} SA:{a2} BSSID:{a3} ")
        );
        assert_eq!(
            print_e(&data(0x00c8), 0),
            format!("CF +QoS DA:{a1} SA:{a2} BSSID:{a3} ")
        );
        let (text, result, ll_hdr_len) = run(&data(0x03c8), 32, |_| ());
        result.expect("printed");
        assert_eq!((text.as_str(), ll_hdr_len), ("", 32));
        assert_eq!(
            print_e(&data(0x3c48), 1),
            format!("More Data More Fragments Pwr Mgmt Retry 258us DA:{a1} SA:{a2} BSSID:{a3} ")
        );
        assert_eq!(
            print_e(&data(0xc048), 1),
            format!("Strictly Ordered Protected 258us DA:{a1} SA:{a2} BSSID:{a3} ")
        );
    }

    #[test]
    fn mesh_control_follows_qos_data_with_h() {
        let mut frame = vec![0xc8, 0x00, 0x02, 0x01];
        for byte in [0x01, 0x02, 0x03] {
            frame.extend([byte; 6]);
        }
        frame.extend([0, 0, 0, 0]);
        // Mesh flags with one more address, TTL, sequence and A4.
        frame.extend([0x01, 5, 7, 0, 0, 0]);
        frame.extend([0x0a; 6]);
        let run_h = |frame: &[u8], caplen: usize| {
            run(frame, caplen, |ndo| {
                ndo.big_hflag = 1;
                ndo.eflag = 1;
            })
        };
        let (text, result, ll_hdr_len) = run_h(&frame, frame.len());
        result.expect("printed");
        let addrs = format!("DA:{} SA:{} BSSID:{} ", mac(1), mac(2), mac(3));
        assert_eq!(
            text,
            format!(
                "MeshData (AE 1 TTL 5 seq 7 A4:{}) CF +QoS {addrs}",
                mac(0x0a)
            )
        );
        assert_eq!(ll_hdr_len, 38);
        // Flags with other bits set leave no mesh control.
        let mut other = frame.clone();
        other.splice(26..27, [0x04]);
        let (text, _, ll_hdr_len) = run_h(&other, other.len());
        assert_eq!((text, ll_hdr_len), (format!("CF +QoS {addrs}"), 26));
        // The flags cut by the capture.
        let (text, _, ll_hdr_len) = run_h(&frame, 26);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11]", 26));
        // The mesh control cut by the capture.
        let (text, _, ll_hdr_len) = run_h(&frame, 37);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11]", 38));
    }

    /// Calls the printer of the frame with padding and an FCS.
    fn print_fcs(frame: &[u8], length: u32, pad: bool, fcslen: u32) -> (String, u32) {
        let mut out = Vec::new();
        let hdrlen = {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ieee802_11_print(&mut ndo, frame, length, frame.len() as u32, pad, fcslen)
                .expect("printed")
        };
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    #[test]
    fn the_fcs_and_the_padding_are_skipped() {
        // Without the cut the FCS would be an SSID element.
        let mut frame = mgmt(0x0040, &[]);
        frame.extend([0, 2, b'z', 0]);
        assert_eq!(
            print_fcs(&frame, 28, false, 4),
            ("Probe Request".to_owned(), 24)
        );
        assert_eq!(
            print_fcs(&frame, 28, false, 0),
            ("Probe Request (z)".to_owned(), 24)
        );
        assert_eq!(
            print_fcs(&frame, 3, false, 4),
            (" [|802.11]".to_owned(), 28)
        );
        assert_eq!(
            print_fcs(cut(&frame, 5), 5, false, 4),
            (" [|802.11]".to_owned(), 5)
        );
        // The header of a CTS is padded to 12 bytes.
        let cts = ctrl(0xc, 12);
        assert_eq!(
            print_fcs(&cts, 12, true, 0),
            (format!("Clear-To-Send RA:{} ", mac(0x11)), 12)
        );
        assert_eq!(
            print_fcs(cut(&cts, 11), 11, true, 0),
            (" [|802.11]".to_owned(), 12)
        );
    }

    /// A radiotap header with the presence bitmaps `present` and the
    /// fields `fields` after them, followed by an ACK frame and its FCS.
    fn radiotap(present: &[u32], fields: &[u8]) -> Vec<u8> {
        let len = 4 + 4 * present.len() + fields.len();
        let mut frame = vec![0, 0];
        frame.extend(u16::try_from(len).expect("len").to_le_bytes());
        for word in present {
            frame.extend(word.to_le_bytes());
        }
        frame.extend(fields);
        frame.extend(ctrl(0xd, 10));
        frame.extend([0xfc; 4]);
        frame
    }

    fn run_with(
        if_print: fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult,
        frame: &[u8],
        caplen: usize,
    ) -> (String, PrintResult, u32) {
        let data = cut(frame, caplen);
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: caplen as u32,
            len: frame.len() as u32,
        };
        let mut out = Vec::new();
        let (result, ll_hdr_len) = {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            let result = if_print(&mut ndo, &h, data);
            (result, ndo.ll_hdr_len)
        };
        (String::from_utf8(out).expect("text"), result, ll_hdr_len)
    }

    fn radio(frame: &[u8]) -> (String, u32) {
        let (text, result, ll_hdr_len) = run_with(ieee802_11_radio_if_print, frame, frame.len());
        result.expect("printed");
        (text, ll_hdr_len)
    }

    /// The bitmap with the fields `bits`.
    fn bits(bits: &[u32]) -> u32 {
        bits.iter().map(|&n| 1 << n).sum()
    }

    #[test]
    fn radiotap_fields_are_aligned_to_their_size() {
        // TSFT at 8, flags at 16, rate at 17, channel at 18, signal at 22
        // and antenna at 23.
        let mut fields = 1000u64.to_le_bytes().to_vec();
        fields.extend([0x12, 0x0b]);
        fields.extend(2437u16.to_le_bytes());
        fields.extend(0x00a0u16.to_le_bytes());
        fields.extend([0xd8, 1]);
        let frame = radiotap(&[bits(&[0, 1, 2, 3, 5, 11])], &fields);
        let ack = format!("Acknowledgment RA:{} ", mac(0x11));
        // The FCS flag cuts the 4 bytes after the ACK.
        assert_eq!(
            radio(&frame),
            (
                format!(
                    "1000us tsft short preamble 5.5 Mb/s 2437 MHz 11b -40dBm signal antenna 1 {ack}"
                ),
                34
            )
        );
        // The other fields that print, and two that do not. The lock
        // quality is at 12, the attenuation at 14 and the A-MPDU status
        // at 20.
        let mut fields = vec![1, 2, 0xa6, 0];
        fields.extend(300u16.to_le_bytes());
        fields.extend(5i16.to_le_bytes());
        fields.extend([0xfd, 20, 0xff, 0xff]);
        fields.extend([0xff; 8]);
        let frame = radiotap(&[bits(&[4, 6, 7, 8, 9, 10, 14, 20])], &fields);
        assert_eq!(
            radio(&frame).0,
            format!(
                "fhset 1 fhpat 2 -90dBm noise 300 sq -5 tx power 3dB tx attenuation \
                 20dBm tx power {ack}"
            )
        );
        let frame = radiotap(&[bits(&[1, 2, 12, 13])], &[0x6d, 0x85, 30, 7]);
        assert_eq!(
            radio(&frame).0,
            format!("cfp wep fragmented bad-fcs MCS 5 30dB signal 7dB noise {ack}")
        );
    }

    #[test]
    fn radiotap_channels_name_the_band() {
        let chaninfo = |flags: u32, presentflags: u32| {
            let mut out = Vec::new();
            {
                let mut ndo = Netdissect::new(&mut out);
                print_chaninfo(&mut ndo, 5000, flags, presentflags).expect("printed");
            }
            String::from_utf8(out).expect("text")
        };
        assert_eq!(chaninfo(0x0880, 0), "5000 MHz FHSS ");
        assert_eq!(chaninfo(0x0140, 0), "5000 MHz 11a ");
        assert_eq!(chaninfo(0x4140, 0), "5000 MHz 11a/10Mhz ");
        assert_eq!(chaninfo(0x8140, 0), "5000 MHz 11a/5Mhz ");
        assert_eq!(chaninfo(0x0150, 0), "5000 MHz 11a Turbo ");
        assert_eq!(chaninfo(0x00e0, 0), "5000 MHz 11g ");
        assert_eq!(chaninfo(0x0480, 0), "5000 MHz 11g ");
        assert_eq!(chaninfo(0x40c0, 0), "5000 MHz 11g/10Mhz ");
        assert_eq!(chaninfo(0x80c0, 0), "5000 MHz 11g/5Mhz ");
        assert_eq!(chaninfo(0x0000, 0), "5000 MHz ");
        assert_eq!(chaninfo(0x50140, 1 << 19), "5000 MHz 11n ht/20 ");
        assert_eq!(chaninfo(0x40000, 0), "5000 MHz ht/40- ");
        assert_eq!(chaninfo(0x20000, 0), "5000 MHz ht/40+ ");
        // XChannel replaces Channel. It starts at 12 after its alignment.
        let mut fields = vec![0xff; 4];
        fields.extend(0x20480u32.to_le_bytes());
        fields.extend(2412u16.to_le_bytes());
        fields.extend([1, 2]);
        let frame = radiotap(&[bits(&[3, 18])], &fields);
        assert!(
            radio(&frame)
                .0
                .starts_with("2412 MHz 11g ht/40+ Acknowledgment")
        );
        // With MCS the channel is 11n.
        let mut fields = 5180u16.to_le_bytes().to_vec();
        fields.extend(0x0140u16.to_le_bytes());
        fields.extend([0x07, 0x05, 7]);
        let frame = radiotap(&[bits(&[3, 19])], &fields);
        assert!(
            radio(&frame)
                .0
                .starts_with("5180 MHz 11n 150.0 Mb/s MCS 7 40 MHz short GI Acknowledgment")
        );
    }

    #[test]
    fn radiotap_mcs_and_vht() {
        let mcs = |known: u8, flags: u8, index: u8| {
            let text = radio(&radiotap(&[bits(&[19])], &[known, flags, index])).0;
            text.split("Acknowledgment")
                .next()
                .expect("text")
                .to_owned()
        };
        // MCS 0 at 20 MHz with the long guard interval is 6.5 Mb/s.
        assert_eq!(mcs(0x03, 0x00, 0), "6.5 Mb/s MCS 0 20 MHz ");
        assert_eq!(mcs(0x06, 0x04, 0), "7.2 Mb/s MCS 0 short GI ");
        assert_eq!(mcs(0x02, 0x00, 7), "MCS 7 ");
        assert_eq!(mcs(0x03, 0x02, 77), "MCS 77 20 MHz (L) ");
        assert_eq!(mcs(0x01, 0x03, 7), "20 MHz (U) ");
        assert_eq!(mcs(0x38, 0x58, 1), "greenfield LDPC FEC RX-STBC2 ");
        assert_eq!(mcs(0x38, 0x00, 1), "mixed BCC FEC RX-STBC0 ");
        let mut fields = 0x0044u16.to_le_bytes().to_vec();
        fields.extend([0x04, 4, 0x92, 0, 0x31, 0, 0x04, 0, 0, 0]);
        let text = radio(&radiotap(&[bits(&[21])], &fields)).0;
        assert!(text.starts_with("User 0 MCS 9 BCC FEC User 2 MCS 3 LDPC FEC 80 MHz short GI Ack"));
        fields.splice(0..4, [0x04, 0x00, 0x00, 26]);
        let text = radio(&radiotap(&[bits(&[21])], &fields)).0;
        assert!(text.starts_with("User 0 MCS 9 BCC FEC User 2 MCS 3 LDPC FEC long GI Ack"));
    }

    #[test]
    fn radiotap_bitmaps_and_namespaces() {
        let ack = format!("Acknowledgment RA:{} ", mac(0x11));
        // A field of unknown size ends the header.
        let frame = radiotap(&[bits(&[2, 15, 16])], &[2]);
        assert_eq!(radio(&frame).0, format!("1.0 Mb/s [bit 15] {ack}"));
        // A second bitmap goes on with bit 32.
        let frame = radiotap(&[bits(&[11, 31]), 1], &[2, 0]);
        assert_eq!(radio(&frame).0, format!("antenna 2 [bit 32] {ack}"));
        // A switch back to the radiotap namespace starts at bit 0 again.
        let frame = radiotap(&[bits(&[11, 29, 31]), bits(&[12])], &[2, 30]);
        assert_eq!(radio(&frame).0, format!("antenna 2 30dB signal {ack}"));
        // A vendor namespace with 3 bytes, after the OUI and the
        // sub-namespace at 17 and the length at 22.
        let mut fields = vec![2, 0, 0, 0, 0, 0];
        fields.extend(3u16.to_le_bytes());
        fields.extend([0xff, 0xff, 0xff, 7]);
        let frame = radiotap(
            &[bits(&[11, 30, 31]), bits(&[0, 29, 31]), bits(&[13])],
            &fields,
        );
        let (text, ll_hdr_len) = radio(&frame);
        assert_eq!(
            (text, ll_hdr_len),
            (format!("antenna 2 7dB noise {ack}"), 28 + 10)
        );
        // A vendor namespace without room for its length.
        let frame = radiotap(&[bits(&[11, 30])], &[2, 0, 0, 0, 0]);
        assert_eq!(radio(&frame).0, format!("antenna 2  [|802.11_radio]{ack}"));
        // Skipped vendor fields longer than the header.
        let mut fields = vec![2, 0, 0, 0, 0, 0];
        fields.extend(9u16.to_le_bytes());
        let frame = radiotap(&[bits(&[11, 30, 31]), bits(&[13])], &fields);
        assert_eq!(radio(&frame).0, format!("antenna 2 {ack}"));
        // A field cut by the length of the header.
        let frame = radiotap(&[bits(&[1, 0])], &[0x10, 0, 0, 0]);
        assert_eq!(radio(&frame).0, format!(" [|802.11_radio]{ack}"));
        // The FCS flag stays unset when the cut comes first.
        assert_eq!(radio(&frame).1, 12 + 10);
    }

    #[test]
    fn radiotap_headers_that_do_not_fit() {
        let frame = radiotap(&[bits(&[11])], &[2]);
        let trunc = " [|802.11_radio]";
        let (text, result, ll_hdr_len) = run_with(ieee802_11_radio_if_print, &frame, 7);
        result.expect("printed");
        assert_eq!((text.as_str(), ll_hdr_len), (trunc, 7));
        let (text, _, ll_hdr_len) = run_with(ieee802_11_radio_if_print, &frame, 8);
        assert_eq!((text.as_str(), ll_hdr_len), (trunc, 8));
        let mut short = frame.clone();
        short.splice(2..4, [7, 0]);
        assert_eq!(radio(&short), (trunc.to_owned(), short.len() as u32));
        // Bitmaps that go on past the header.
        let frame = radiotap(&[bits(&[31]), bits(&[31])], &[]);
        let mut frame = frame;
        frame.splice(2..4, [12, 0]);
        assert_eq!(radio(&frame), (trunc.to_owned(), frame.len() as u32));
        // A frame cut inside its 802.11 header.
        let frame = radiotap(&[bits(&[11])], &[2]);
        let (text, _, ll_hdr_len) = run_with(ieee802_11_radio_if_print, &frame, 15);
        assert_eq!(
            (text.as_str(), ll_hdr_len),
            ("antenna 2  [|802.11]", 9 + 10)
        );
    }

    #[test]
    fn avs_and_prism_headers() {
        let ack = format!("Acknowledgment RA:{} ", mac(0x11));
        let avs = |len: u32| {
            let mut frame = 0x80211001u32.to_be_bytes().to_vec();
            frame.extend(len.to_be_bytes());
            frame.resize(64, 0);
            frame.extend(ctrl(0xd, 10));
            frame
        };
        let frame = avs(64);
        let (text, result, ll_hdr_len) =
            run_with(ieee802_11_radio_avs_if_print, &frame, frame.len());
        result.expect("printed");
        assert_eq!((text, ll_hdr_len), (ack.clone(), 74));
        let (text, _, ll_hdr_len) = run_with(ieee802_11_radio_avs_if_print, &avs(7), 74);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11_radio_avs]", 74));
        let (text, _, ll_hdr_len) = run_with(ieee802_11_radio_avs_if_print, &avs(75), 74);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11_radio_avs]", 74));
        let (text, _, ll_hdr_len) = run_with(ieee802_11_radio_avs_if_print, &frame, 7);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11_radio_avs]", 7));
        // Prism passes headers with the AVS cookies on.
        let mut v2 = avs(64);
        v2.splice(0..4, 0x80211002u32.to_be_bytes());
        let (text, _, ll_hdr_len) = run_with(prism_if_print, &v2, v2.len());
        assert_eq!((text, ll_hdr_len), (ack.clone(), 74));
        let mut prism = vec![0; 144];
        prism.extend(ctrl(0xd, 10));
        let (text, _, ll_hdr_len) = run_with(prism_if_print, &prism, prism.len());
        assert_eq!((text, ll_hdr_len), (ack, 154));
        let (text, _, ll_hdr_len) = run_with(prism_if_print, &prism, 143);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|prism]", 143));
        let (text, _, ll_hdr_len) = run_with(prism_if_print, &prism, 3);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|prism]", 3));
        // The Prism header counts even when the frame is cut.
        let (text, _, ll_hdr_len) = run_with(prism_if_print, &prism, 145);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.11]", 145));
    }
}
