// Copyright (c) 1991, 1993, 1994, 1995, 1996, 1997
//      The Regents of the University of California.  All rights reserved.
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
// L2TP support contributed by Motonori Shindo (mshindo@mshindo.net)
//
// specification: RFC 2661

//! The Layer Two Tunneling Protocol of RFC 2661. print-l2tp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_ppp::ppp_print;
use crate::util_print::{fn_print_char, nd_print_trunc, tok2str_or_else};

/// Type, 0 for data and 1 for control.
const L2TP_FLAG_TYPE: u16 = 0x8000;
const L2TP_FLAG_LENGTH: u16 = 0x4000;
const L2TP_FLAG_SEQUENCE: u16 = 0x0800;
const L2TP_FLAG_OFFSET: u16 = 0x0200;
const L2TP_FLAG_PRIORITY: u16 = 0x0100;

const L2TP_VERSION_MASK: u16 = 0x000f;
const L2TP_VERSION_L2F: u16 = 0x0001;
const L2TP_VERSION_L2TP: u16 = 0x0002;

const L2TP_AVP_HDR_FLAG_MANDATORY: u16 = 0x8000;
const L2TP_AVP_HDR_FLAG_HIDDEN: u16 = 0x4000;
const L2TP_AVP_HDR_LEN_MASK: u16 = 0x03ff;

const L2TP_FRAMING_CAP_SYNC_MASK: u32 = 0x00000001;
const L2TP_FRAMING_CAP_ASYNC_MASK: u32 = 0x00000002;

const L2TP_FRAMING_TYPE_SYNC_MASK: u32 = 0x00000001;
const L2TP_FRAMING_TYPE_ASYNC_MASK: u32 = 0x00000002;

const L2TP_BEARER_CAP_DIGITAL_MASK: u32 = 0x00000001;
const L2TP_BEARER_CAP_ANALOG_MASK: u32 = 0x00000002;

const L2TP_BEARER_TYPE_DIGITAL_MASK: u32 = 0x00000001;
const L2TP_BEARER_TYPE_ANALOG_MASK: u32 = 0x00000002;

// The Authen Types.
const L2TP_AUTHEN_TYPE_RESERVED: u16 = 0x0000;
const L2TP_AUTHEN_TYPE_TEXTUAL: u16 = 0x0001;
const L2TP_AUTHEN_TYPE_CHAP: u16 = 0x0002;
const L2TP_AUTHEN_TYPE_PAP: u16 = 0x0003;
const L2TP_AUTHEN_TYPE_NO_AUTH: u16 = 0x0004;
/// L2TP_AUTHEN_TYPE_MSCHAPv1 of the original.
const L2TP_AUTHEN_TYPE_MSCHAPV1: u16 = 0x0005;

const L2TP_PROXY_AUTH_ID_MASK: u16 = 0x00ff;

// The message types.
const L2TP_MSGTYPE_SCCRQ: u16 = 1;
const L2TP_MSGTYPE_SCCRP: u16 = 2;
const L2TP_MSGTYPE_SCCCN: u16 = 3;
const L2TP_MSGTYPE_STOPCCN: u16 = 4;
const L2TP_MSGTYPE_HELLO: u16 = 6;
const L2TP_MSGTYPE_OCRQ: u16 = 7;
const L2TP_MSGTYPE_OCRP: u16 = 8;
const L2TP_MSGTYPE_OCCN: u16 = 9;
const L2TP_MSGTYPE_ICRQ: u16 = 10;
const L2TP_MSGTYPE_ICRP: u16 = 11;
const L2TP_MSGTYPE_ICCN: u16 = 12;
const L2TP_MSGTYPE_CDN: u16 = 14;
const L2TP_MSGTYPE_WEN: u16 = 15;
const L2TP_MSGTYPE_SLI: u16 = 16;

const L2TP_MSGTYPE2STR: &[(u16, &str)] = &[
    (L2TP_MSGTYPE_SCCRQ, "SCCRQ"),
    (L2TP_MSGTYPE_SCCRP, "SCCRP"),
    (L2TP_MSGTYPE_SCCCN, "SCCCN"),
    (L2TP_MSGTYPE_STOPCCN, "StopCCN"),
    (L2TP_MSGTYPE_HELLO, "HELLO"),
    (L2TP_MSGTYPE_OCRQ, "OCRQ"),
    (L2TP_MSGTYPE_OCRP, "OCRP"),
    (L2TP_MSGTYPE_OCCN, "OCCN"),
    (L2TP_MSGTYPE_ICRQ, "ICRQ"),
    (L2TP_MSGTYPE_ICRP, "ICRP"),
    (L2TP_MSGTYPE_ICCN, "ICCN"),
    (L2TP_MSGTYPE_CDN, "CDN"),
    (L2TP_MSGTYPE_WEN, "WEN"),
    (L2TP_MSGTYPE_SLI, "SLI"),
];

const L2TP_AVP_MSGTYPE: u16 = 0;
const L2TP_AVP_RESULT_CODE: u16 = 1;
const L2TP_AVP_PROTO_VER: u16 = 2;
const L2TP_AVP_FRAMING_CAP: u16 = 3;
const L2TP_AVP_BEARER_CAP: u16 = 4;
const L2TP_AVP_TIE_BREAKER: u16 = 5;
const L2TP_AVP_FIRM_VER: u16 = 6;
const L2TP_AVP_HOST_NAME: u16 = 7;
const L2TP_AVP_VENDOR_NAME: u16 = 8;
const L2TP_AVP_ASSND_TUN_ID: u16 = 9;
const L2TP_AVP_RECV_WIN_SIZE: u16 = 10;
const L2TP_AVP_CHALLENGE: u16 = 11;
const L2TP_AVP_Q931_CC: u16 = 12;
const L2TP_AVP_CHALLENGE_RESP: u16 = 13;
const L2TP_AVP_ASSND_SESS_ID: u16 = 14;
const L2TP_AVP_CALL_SER_NUM: u16 = 15;
const L2TP_AVP_MINIMUM_BPS: u16 = 16;
const L2TP_AVP_MAXIMUM_BPS: u16 = 17;
const L2TP_AVP_BEARER_TYPE: u16 = 18;
const L2TP_AVP_FRAMING_TYPE: u16 = 19;
/// Obsolete.
const L2TP_AVP_PACKET_PROC_DELAY: u16 = 20;
const L2TP_AVP_CALLED_NUMBER: u16 = 21;
const L2TP_AVP_CALLING_NUMBER: u16 = 22;
const L2TP_AVP_SUB_ADDRESS: u16 = 23;
const L2TP_AVP_TX_CONN_SPEED: u16 = 24;
const L2TP_AVP_PHY_CHANNEL_ID: u16 = 25;
const L2TP_AVP_INI_RECV_LCP: u16 = 26;
const L2TP_AVP_LAST_SENT_LCP: u16 = 27;
const L2TP_AVP_LAST_RECV_LCP: u16 = 28;
const L2TP_AVP_PROXY_AUTH_TYPE: u16 = 29;
const L2TP_AVP_PROXY_AUTH_NAME: u16 = 30;
const L2TP_AVP_PROXY_AUTH_CHAL: u16 = 31;
const L2TP_AVP_PROXY_AUTH_ID: u16 = 32;
const L2TP_AVP_PROXY_AUTH_RESP: u16 = 33;
const L2TP_AVP_CALL_ERRORS: u16 = 34;
const L2TP_AVP_ACCM: u16 = 35;
const L2TP_AVP_RANDOM_VECTOR: u16 = 36;
const L2TP_AVP_PRIVATE_GRP_ID: u16 = 37;
const L2TP_AVP_RX_CONN_SPEED: u16 = 38;
const L2TP_AVP_SEQ_REQUIRED: u16 = 39;
/// PPP Disconnect Cause Code of RFC 3145.
const L2TP_AVP_PPP_DISCON_CC: u16 = 46;

const L2TP_AVP2STR: &[(u16, &str)] = &[
    (L2TP_AVP_MSGTYPE, "MSGTYPE"),
    (L2TP_AVP_RESULT_CODE, "RESULT_CODE"),
    (L2TP_AVP_PROTO_VER, "PROTO_VER"),
    (L2TP_AVP_FRAMING_CAP, "FRAMING_CAP"),
    (L2TP_AVP_BEARER_CAP, "BEARER_CAP"),
    (L2TP_AVP_TIE_BREAKER, "TIE_BREAKER"),
    (L2TP_AVP_FIRM_VER, "FIRM_VER"),
    (L2TP_AVP_HOST_NAME, "HOST_NAME"),
    (L2TP_AVP_VENDOR_NAME, "VENDOR_NAME"),
    (L2TP_AVP_ASSND_TUN_ID, "ASSND_TUN_ID"),
    (L2TP_AVP_RECV_WIN_SIZE, "RECV_WIN_SIZE"),
    (L2TP_AVP_CHALLENGE, "CHALLENGE"),
    (L2TP_AVP_Q931_CC, "Q931_CC"),
    (L2TP_AVP_CHALLENGE_RESP, "CHALLENGE_RESP"),
    (L2TP_AVP_ASSND_SESS_ID, "ASSND_SESS_ID"),
    (L2TP_AVP_CALL_SER_NUM, "CALL_SER_NUM"),
    (L2TP_AVP_MINIMUM_BPS, "MINIMUM_BPS"),
    (L2TP_AVP_MAXIMUM_BPS, "MAXIMUM_BPS"),
    (L2TP_AVP_BEARER_TYPE, "BEARER_TYPE"),
    (L2TP_AVP_FRAMING_TYPE, "FRAMING_TYPE"),
    (L2TP_AVP_PACKET_PROC_DELAY, "PACKET_PROC_DELAY"),
    (L2TP_AVP_CALLED_NUMBER, "CALLED_NUMBER"),
    (L2TP_AVP_CALLING_NUMBER, "CALLING_NUMBER"),
    (L2TP_AVP_SUB_ADDRESS, "SUB_ADDRESS"),
    (L2TP_AVP_TX_CONN_SPEED, "TX_CONN_SPEED"),
    (L2TP_AVP_PHY_CHANNEL_ID, "PHY_CHANNEL_ID"),
    (L2TP_AVP_INI_RECV_LCP, "INI_RECV_LCP"),
    (L2TP_AVP_LAST_SENT_LCP, "LAST_SENT_LCP"),
    (L2TP_AVP_LAST_RECV_LCP, "LAST_RECV_LCP"),
    (L2TP_AVP_PROXY_AUTH_TYPE, "PROXY_AUTH_TYPE"),
    (L2TP_AVP_PROXY_AUTH_NAME, "PROXY_AUTH_NAME"),
    (L2TP_AVP_PROXY_AUTH_CHAL, "PROXY_AUTH_CHAL"),
    (L2TP_AVP_PROXY_AUTH_ID, "PROXY_AUTH_ID"),
    (L2TP_AVP_PROXY_AUTH_RESP, "PROXY_AUTH_RESP"),
    (L2TP_AVP_CALL_ERRORS, "CALL_ERRORS"),
    (L2TP_AVP_ACCM, "ACCM"),
    (L2TP_AVP_RANDOM_VECTOR, "RANDOM_VECTOR"),
    (L2TP_AVP_PRIVATE_GRP_ID, "PRIVATE_GRP_ID"),
    (L2TP_AVP_RX_CONN_SPEED, "RX_CONN_SPEED"),
    (L2TP_AVP_SEQ_REQUIRED, "SEQ_REQUIRED"),
    (L2TP_AVP_PPP_DISCON_CC, "PPP_DISCON_CC"),
];

const L2TP_AUTHENTYPE2STR: &[(u16, &str)] = &[
    (L2TP_AUTHEN_TYPE_RESERVED, "Reserved"),
    (L2TP_AUTHEN_TYPE_TEXTUAL, "Textual"),
    (L2TP_AUTHEN_TYPE_CHAP, "CHAP"),
    (L2TP_AUTHEN_TYPE_PAP, "PAP"),
    (L2TP_AUTHEN_TYPE_NO_AUTH, "No Auth"),
    (L2TP_AUTHEN_TYPE_MSCHAPV1, "MS-CHAPv1"),
];

const L2TP_PPP_DISCON_CC_DIRECTION_GLOBAL: u8 = 0;
const L2TP_PPP_DISCON_CC_DIRECTION_AT_PEER: u8 = 1;
const L2TP_PPP_DISCON_CC_DIRECTION_AT_LOCAL: u8 = 2;

const L2TP_CC_DIRECTION2STR: &[(u8, &str)] = &[
    (L2TP_PPP_DISCON_CC_DIRECTION_GLOBAL, "global error"),
    (L2TP_PPP_DISCON_CC_DIRECTION_AT_PEER, "at peer"),
    (L2TP_PPP_DISCON_CC_DIRECTION_AT_LOCAL, "at local"),
];

/// The size of the AVP header, the flags with the length, the vendor and
/// the attribute.
const AVP_HEADER_SIZE: u32 = 6;

// The generic print out routines.

/// print-l2tp.c, print_string.
fn print_string(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    for i in 0..length as usize {
        fn_print_char(ndo, get_u8(dat, i)?)?;
    }
    Ok(())
}

/// print-l2tp.c, print_octets.
fn print_octets(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    for i in 0..length as usize {
        nd_print!(ndo, "{:02x}", get_u8(dat, i)?)?;
    }
    Ok(())
}

fn too_short(ndo: &mut Netdissect) -> PrintResult {
    nd_print!(ndo, "AVP too short")
}

/// Prints the letter of each set flag of a 32-bit value, the analog or
/// asynchronous one first. print-l2tp.c, l2tp_framing_cap_print,
/// l2tp_bearer_cap_print, l2tp_bearer_type_print and
/// l2tp_framing_type_print.
fn flags_print(
    ndo: &mut Netdissect,
    dat: &[u8],
    length: u32,
    flags: [(u32, &str); 2],
) -> PrintResult {
    if length < 4 {
        return too_short(ndo);
    }
    let value = get_be_u32(dat, 0)?;
    for (mask, letter) in flags {
        if value & mask != 0 {
            nd_print!(ndo, "{letter}")?;
        }
    }
    Ok(())
}

// The AVP-specific print out routines.

/// print-l2tp.c, l2tp_result_code_print.
fn l2tp_result_code_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    // The Result Code.
    if length < 2 {
        return too_short(ndo);
    }
    nd_print!(ndo, "{}", get_be_u16(dat, 0)?)?;
    // The optional Error Code.
    match length - 2 {
        0 => return Ok(()),
        1 => return nd_print!(ndo, " AVP too short"),
        _ => {}
    }
    nd_print!(ndo, "/{}", get_be_u16(dat, 2)?)?;
    // The optional Error Message.
    if length == 4 {
        return Ok(());
    }
    nd_print!(ndo, " ")?;
    print_string(ndo, after(dat, 4), length - 4)
}

/// print-l2tp.c, l2tp_q931_cc_print.
fn l2tp_q931_cc_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    if length < 3 {
        return too_short(ndo);
    }
    nd_print!(ndo, "{}, {:02x}", get_be_u16(dat, 0)?, get_u8(dat, 2)?)?;
    if length != 3 {
        nd_print!(ndo, " ")?;
        print_string(ndo, after(dat, 3), length - 3)?;
    }
    Ok(())
}

/// The counters of the Call Errors AVP after its reserved field.
/// print-l2tp.c, l2tp_call_errors_print.
const CALL_ERRORS: [&str; 6] = [
    "CRCErr", "FrameErr", "HardOver", "BufOver", "Timeout", "AlignErr",
];

/// The ACCM AVP after its reserved field. print-l2tp.c, l2tp_accm_print.
const ACCM: [&str; 2] = ["send", "recv"];

/// Prints the 32-bit fields named `names` after a 2-byte reserved field,
/// with `hex` for the format "%08x" and otherwise "%u". print-l2tp.c,
/// l2tp_call_errors_print and l2tp_accm_print.
fn reserved_and_u32s_print(
    ndo: &mut Netdissect,
    dat: &[u8],
    length: u32,
    names: &[&str],
    hex: bool,
) -> PrintResult {
    if length < 2 {
        return too_short(ndo);
    }
    // Skip the Reserved field.
    let mut length = length - 2;
    let mut offset = 2;
    for name in names {
        if length < 4 {
            return too_short(ndo);
        }
        let value = get_be_u32(dat, offset)?;
        if hex {
            nd_print!(ndo, "{name}={value:08x} ")?;
        } else {
            nd_print!(ndo, "{name}={value} ")?;
        }
        offset += 4;
        length -= 4;
    }
    Ok(())
}

/// print-l2tp.c, l2tp_ppp_discon_cc_print.
fn l2tp_ppp_discon_cc_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    if length < 5 {
        return too_short(ndo);
    }
    // The Disconnect Code and the Control Protocol Number.
    nd_print!(
        ndo,
        "{:04x}, {:04x} ",
        get_be_u16(dat, 0)?,
        get_be_u16(dat, 2)?
    )?;
    let direction = tok2str_or_else(L2TP_CC_DIRECTION2STR, get_u8(dat, 4)?, |v| {
        format!("Direction-#{v}")
    });
    nd_print!(ndo, "{direction}")?;
    if length != 5 {
        nd_print!(ndo, " ")?;
        print_string(ndo, after(dat, 5), length - 5)?;
    }
    Ok(())
}

/// Prints the value of an IETF-defined AVP that is not hidden.
/// print-l2tp.c, l2tp_avp_print, the switch on the attribute type.
fn ietf_avp_value_print(ndo: &mut Netdissect, attr_type: u16, dat: &[u8], len: u32) -> PrintResult {
    match attr_type {
        L2TP_AVP_MSGTYPE => {
            if len < 2 {
                return too_short(ndo);
            }
            let value = get_be_u16(dat, 0)?;
            let name = tok2str_or_else(L2TP_MSGTYPE2STR, value, |v| format!("MSGTYPE-#{v}"));
            nd_print!(ndo, "{name}")
        }
        L2TP_AVP_RESULT_CODE => l2tp_result_code_print(ndo, dat, len),
        L2TP_AVP_PROTO_VER => {
            if len < 2 {
                return too_short(ndo);
            }
            let value = get_be_u16(dat, 0)?;
            nd_print!(ndo, "{}.{}", value >> 8, value & 0xff)
        }
        L2TP_AVP_FRAMING_CAP => flags_print(
            ndo,
            dat,
            len,
            [
                (L2TP_FRAMING_CAP_ASYNC_MASK, "A"),
                (L2TP_FRAMING_CAP_SYNC_MASK, "S"),
            ],
        ),
        L2TP_AVP_BEARER_CAP => flags_print(
            ndo,
            dat,
            len,
            [
                (L2TP_BEARER_CAP_ANALOG_MASK, "A"),
                (L2TP_BEARER_CAP_DIGITAL_MASK, "D"),
            ],
        ),
        L2TP_AVP_TIE_BREAKER => {
            if len < 8 {
                return too_short(ndo);
            }
            print_octets(ndo, dat, 8)
        }
        L2TP_AVP_FIRM_VER
        | L2TP_AVP_ASSND_TUN_ID
        | L2TP_AVP_RECV_WIN_SIZE
        | L2TP_AVP_ASSND_SESS_ID => {
            if len < 2 {
                return too_short(ndo);
            }
            nd_print!(ndo, "{}", get_be_u16(dat, 0)?)
        }
        L2TP_AVP_HOST_NAME
        | L2TP_AVP_VENDOR_NAME
        | L2TP_AVP_CALLING_NUMBER
        | L2TP_AVP_CALLED_NUMBER
        | L2TP_AVP_SUB_ADDRESS
        | L2TP_AVP_PROXY_AUTH_NAME
        | L2TP_AVP_PRIVATE_GRP_ID => print_string(ndo, dat, len),
        L2TP_AVP_CHALLENGE
        | L2TP_AVP_INI_RECV_LCP
        | L2TP_AVP_LAST_SENT_LCP
        | L2TP_AVP_LAST_RECV_LCP
        | L2TP_AVP_PROXY_AUTH_CHAL
        | L2TP_AVP_PROXY_AUTH_RESP
        | L2TP_AVP_RANDOM_VECTOR => print_octets(ndo, dat, len),
        L2TP_AVP_Q931_CC => l2tp_q931_cc_print(ndo, dat, len),
        L2TP_AVP_CHALLENGE_RESP => {
            if len < 16 {
                return too_short(ndo);
            }
            print_octets(ndo, dat, 16)
        }
        L2TP_AVP_CALL_SER_NUM
        | L2TP_AVP_MINIMUM_BPS
        | L2TP_AVP_MAXIMUM_BPS
        | L2TP_AVP_TX_CONN_SPEED
        | L2TP_AVP_PHY_CHANNEL_ID
        | L2TP_AVP_RX_CONN_SPEED => {
            if len < 4 {
                return too_short(ndo);
            }
            nd_print!(ndo, "{}", get_be_u32(dat, 0)?)
        }
        L2TP_AVP_BEARER_TYPE => flags_print(
            ndo,
            dat,
            len,
            [
                (L2TP_BEARER_TYPE_ANALOG_MASK, "A"),
                (L2TP_BEARER_TYPE_DIGITAL_MASK, "D"),
            ],
        ),
        L2TP_AVP_FRAMING_TYPE => flags_print(
            ndo,
            dat,
            len,
            [
                (L2TP_FRAMING_TYPE_ASYNC_MASK, "A"),
                (L2TP_FRAMING_TYPE_SYNC_MASK, "S"),
            ],
        ),
        L2TP_AVP_PACKET_PROC_DELAY => nd_print!(ndo, "obsolete"),
        L2TP_AVP_PROXY_AUTH_TYPE => {
            if len < 2 {
                return too_short(ndo);
            }
            let value = get_be_u16(dat, 0)?;
            let name = tok2str_or_else(L2TP_AUTHENTYPE2STR, value, |v| format!("AuthType-#{v}"));
            nd_print!(ndo, "{name}")
        }
        L2TP_AVP_PROXY_AUTH_ID => {
            if len < 2 {
                return too_short(ndo);
            }
            nd_print!(ndo, "{}", get_be_u16(dat, 0)? & L2TP_PROXY_AUTH_ID_MASK)
        }
        L2TP_AVP_CALL_ERRORS => reserved_and_u32s_print(ndo, dat, len, &CALL_ERRORS, false),
        L2TP_AVP_ACCM => reserved_and_u32s_print(ndo, dat, len, &ACCM, true),
        L2TP_AVP_PPP_DISCON_CC => l2tp_ppp_discon_cc_print(ndo, dat, len),
        // L2TP_AVP_SEQ_REQUIRED has no value, and the other types have no
        // decoder.
        _ => Ok(()),
    }
}

/// Prints one AVP and returns its length, or 0 when it is cut or does
/// not fit in `length`. print-l2tp.c, l2tp_avp_print.
fn l2tp_avp_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<u32, Stop> {
    nd_print!(ndo, " ")?;
    // The flags and the length.
    let flags_len = get_be_u16(dat, 0)?;
    let len = u32::from(flags_len & L2TP_AVP_HDR_LEN_MASK);
    // Give up when the AVP cannot contain its header, or goes past the end
    // of the remaining length of the packet, or of the captured data.
    if len < AVP_HEADER_SIZE || len > length || tcheck_len(dat, 0, len as usize).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(0);
    }
    if flags_len & L2TP_AVP_HDR_FLAG_MANDATORY != 0 {
        nd_print!(ndo, "*")?;
    }
    let hidden = flags_len & L2TP_AVP_HDR_FLAG_HIDDEN != 0;
    if hidden {
        nd_print!(ndo, "?")?;
    }
    let vendor = get_be_u16(dat, 2)?;
    let attr_type = get_be_u16(dat, 4)?;
    let value = after(dat, AVP_HEADER_SIZE as usize);
    let value_len = len - AVP_HEADER_SIZE;
    if vendor != 0 {
        // A Vendor Specific Attribute.
        nd_print!(ndo, "VENDOR{vendor:04x}:ATTR{attr_type:04x}(")?;
        print_octets(ndo, value, value_len)?;
    } else {
        // An IETF-defined Attribute.
        let name = tok2str_or_else(L2TP_AVP2STR, attr_type, |v| format!("AVP-#{v}"));
        nd_print!(ndo, "{name}(")?;
        if hidden {
            nd_print!(ndo, "???")?;
        } else {
            ietf_avp_value_print(ndo, attr_type, value, value_len)?;
        }
    }
    nd_print!(ndo, ")")?;
    Ok(len)
}

/// Prints an L2TP or L2F message. print-l2tp.c, l2tp_print.
pub fn l2tp_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "l2tp";
    let flags = get_be_u16(dat, 0)?;
    match flags & L2TP_VERSION_MASK {
        L2TP_VERSION_L2TP => nd_print!(ndo, " l2tp:")?,
        // Nothing to do.
        L2TP_VERSION_L2F => return nd_print!(ndo, " l2f:"),
        // Nothing we can do.
        _ => return nd_print!(ndo, " Unknown Version, neither L2F(1) nor L2TP(2)"),
    }
    let flag_t = flags & L2TP_FLAG_TYPE != 0;
    let flag_l = flags & L2TP_FLAG_LENGTH != 0;
    let flag_s = flags & L2TP_FLAG_SEQUENCE != 0;
    let flag_o = flags & L2TP_FLAG_OFFSET != 0;
    let mut letters = String::new();
    for (set, letter) in [
        (flag_t, 'T'),
        (flag_l, 'L'),
        (flag_s, 'S'),
        (flag_o, 'O'),
        (flags & L2TP_FLAG_PRIORITY != 0, 'P'),
    ] {
        if set {
            letters.push(letter);
        }
    }
    nd_print!(ndo, "[{letters}]")?;
    // The total octets consumed.
    let mut cnt: u32 = 2;
    let l2tp_len = if flag_l {
        cnt += 2;
        get_be_u16(dat, 2)?
    } else {
        0
    };
    // The Tunnel ID and the Session ID.
    nd_print!(ndo, "({}/", get_be_u16(dat, cnt as usize)?)?;
    nd_print!(ndo, "{})", get_be_u16(dat, cnt as usize + 2)?)?;
    cnt += 4;
    if flag_s {
        nd_print!(ndo, "Ns={},", get_be_u16(dat, cnt as usize)?)?;
        nd_print!(ndo, "Nr={}", get_be_u16(dat, cnt as usize + 2)?)?;
        cnt += 4;
    }
    if flag_o {
        // The Offset Size, then the offset padding octets that must be in
        // the packet buffer.
        let pad = get_be_u16(dat, cnt as usize)?;
        // ND_TCHECK_LEN goes to the label trunc, which returns normally.
        if tcheck_len(dat, cnt as usize + 2, pad.into()).is_err() {
            return nd_print_trunc(ndo);
        }
        cnt += 2 + u32::from(pad);
    }
    let length = if flag_l {
        if length < l2tp_len.into() {
            return nd_print!(ndo, " Length {l2tp_len} larger than packet");
        }
        l2tp_len.into()
    } else {
        length
    };
    if length < cnt {
        return nd_print!(ndo, " Length {length} smaller than header length");
    }
    if !flag_t {
        nd_print!(ndo, " {{")?;
        ppp_print(ndo, after(dat, cnt as usize), length - cnt)?;
        return nd_print!(ndo, "}}");
    }
    if !flag_l {
        return nd_print!(ndo, " No length");
    }
    if length == cnt {
        return nd_print!(ndo, " ZLB");
    }
    // Print the AVPs.
    while length != cnt {
        let avp_length = l2tp_avp_print(ndo, after(dat, cnt as usize), length - cnt)?;
        if avp_length == 0 {
            // Truncated.
            break;
        }
        cnt += avp_length;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], length: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = l2tp_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8]) -> String {
        let (out, result) = print(data, data.len().try_into().expect("length"));
        assert!(result.is_ok(), "{out}");
        out
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-l2tp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_l2tp.rs"));
        for (&name, value) in &constants {
            let c_name = match name {
                "L2TP_AUTHEN_TYPE_MSCHAPV1" => "L2TP_AUTHEN_TYPE_MSCHAPv1",
                "AVP_HEADER_SIZE" => continue,
                _ => name,
            };
            assert_eq!(defines.get(c_name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 85);
        let tables = [
            ("l2tp_msgtype2str", values(L2TP_MSGTYPE2STR)),
            ("l2tp_avp2str", values(L2TP_AVP2STR)),
            ("l2tp_authentype2str", values(L2TP_AUTHENTYPE2STR)),
            ("l2tp_cc_direction2str", values(L2TP_CC_DIRECTION2STR)),
        ];
        for (name, table) in tables {
            assert_eq!(c_table_values(&source, name, &defines), table, "{name}");
        }
    }

    /// The control header with the T and L flags, the length `len`, the
    /// tunnel 560 and the session 2056, as in l2tp-avp-overflow.out.
    fn control(len: u16) -> Vec<u8> {
        let mut data = vec![0xc0, 0x02];
        data.extend_from_slice(&len.to_be_bytes());
        data.extend_from_slice(&[0x02, 0x30, 0x08, 0x08]);
        data
    }

    fn avp(flags: u16, vendor: u16, attr: u16, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len()).expect("length") + 6;
        let mut data = (flags | len).to_be_bytes().to_vec();
        data.extend_from_slice(&vendor.to_be_bytes());
        data.extend_from_slice(&attr.to_be_bytes());
        data.extend_from_slice(value);
        data
    }

    fn message(avps: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = avps.concat();
        let mut data = control(u16::try_from(body.len()).expect("length") + 8);
        data.extend_from_slice(&body);
        data
    }

    #[test]
    fn headers() {
        assert_eq!(whole(&[0x00, 0x01]), " l2f:");
        assert_eq!(
            whole(&[0x00, 0x03]),
            " Unknown Version, neither L2F(1) nor L2TP(2)"
        );
        assert_eq!(whole(&control(8)), " l2tp:[TL](560/2056) ZLB");
        assert_eq!(
            whole(&control(9)),
            " l2tp:[TL](560/2056) Length 9 larger than packet"
        );
        assert_eq!(
            whole(&control(7)),
            " l2tp:[TL](560/2056) Length 7 smaller than header length"
        );
        assert_eq!(whole(&[0x80, 0x02, 0, 1, 0, 2]), " l2tp:[T](1/2) No length");
        assert_eq!(
            whole(&[0x4b, 0x02, 0, 14, 0, 1, 0, 2, 0, 3, 0, 4, 0, 0]),
            " l2tp:[LSOP](1/2)Ns=3,Nr=4 { [|ppp]}"
        );
        let (out, result) = print(&[0x02, 0x02, 0, 1, 0, 2, 0, 3, 0xff], 9);
        // The cut padding goes to the label trunc of l2tp_print, which
        // returns normally.
        assert_eq!(out, " l2tp:[O](1/2) [|l2tp]");
        assert!(result.is_ok());
        let (out, result) = print(&[0x02], 1);
        assert_eq!(out, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn avps_of_the_test_of_the_original() {
        // The packets of l2tp-avp-overflow.pcap end with an AVP that is cut.
        let mut data = control(16);
        data.extend_from_slice(&avp(0, 0, 60963, &[]));
        data.extend_from_slice(&[0x80, 0x10]);
        assert_eq!(whole(&data), " l2tp:[TL](560/2056) AVP-#60963()  [|l2tp]");
        assert_eq!(
            whole(&message(&[avp(0, 0, L2TP_AVP_ACCM, &[0, 0, 1, 2])])),
            " l2tp:[TL](560/2056) ACCM(AVP too short)"
        );
        assert_eq!(
            whole(&message(&[avp(0, 1, 0x23, &[0x05, 0x30])])),
            " l2tp:[TL](560/2056) VENDOR0001:ATTR0023(0530)"
        );
    }

    #[test]
    fn avp_values() {
        let one = |attr: u16, value: &[u8]| {
            let out = whole(&message(&[avp(0, 0, attr, value)]));
            out.strip_prefix(" l2tp:[TL](560/2056) ")
                .expect("header")
                .to_owned()
        };
        assert_eq!(one(L2TP_AVP_MSGTYPE, &[0, 4]), "MSGTYPE(StopCCN)");
        assert_eq!(one(L2TP_AVP_MSGTYPE, &[0, 5]), "MSGTYPE(MSGTYPE-#5)");
        assert_eq!(one(L2TP_AVP_MSGTYPE, &[0]), "MSGTYPE(AVP too short)");
        assert_eq!(one(L2TP_AVP_RESULT_CODE, &[0, 2]), "RESULT_CODE(2)");
        assert_eq!(
            one(L2TP_AVP_RESULT_CODE, &[0, 2, 0]),
            "RESULT_CODE(2 AVP too short)"
        );
        assert_eq!(
            one(L2TP_AVP_RESULT_CODE, &[0, 2, 0, 6, b'o', b'k']),
            "RESULT_CODE(2/6 ok)"
        );
        assert_eq!(one(L2TP_AVP_PROTO_VER, &[1, 0]), "PROTO_VER(1.0)");
        assert_eq!(one(L2TP_AVP_FRAMING_CAP, &[0, 0, 0, 3]), "FRAMING_CAP(AS)");
        assert_eq!(one(L2TP_AVP_BEARER_CAP, &[0, 0, 0, 1]), "BEARER_CAP(D)");
        assert_eq!(one(L2TP_AVP_BEARER_TYPE, &[0, 0, 0, 2]), "BEARER_TYPE(A)");
        assert_eq!(
            one(L2TP_AVP_FRAMING_TYPE, &[0, 0, 0]),
            "FRAMING_TYPE(AVP too short)"
        );
        assert_eq!(
            one(L2TP_AVP_TIE_BREAKER, &[1, 2, 3, 4, 5, 6, 7, 8, 9]),
            "TIE_BREAKER(0102030405060708)"
        );
        assert_eq!(one(L2TP_AVP_ASSND_TUN_ID, &[1, 0]), "ASSND_TUN_ID(256)");
        assert_eq!(one(L2TP_AVP_HOST_NAME, b"lns\x01"), "HOST_NAME(lns^A)");
        assert_eq!(one(L2TP_AVP_CHALLENGE, &[0xab, 0xcd]), "CHALLENGE(abcd)");
        assert_eq!(
            one(L2TP_AVP_Q931_CC, &[0, 16, 3, b'x']),
            "Q931_CC(16, 03 x)"
        );
        assert_eq!(
            one(L2TP_AVP_CHALLENGE_RESP, &[0; 15]),
            "CHALLENGE_RESP(AVP too short)"
        );
        assert_eq!(
            one(L2TP_AVP_TX_CONN_SPEED, &[0, 1, 0, 0]),
            "TX_CONN_SPEED(65536)"
        );
        assert_eq!(
            one(L2TP_AVP_PACKET_PROC_DELAY, &[]),
            "PACKET_PROC_DELAY(obsolete)"
        );
        assert_eq!(
            one(L2TP_AVP_PROXY_AUTH_TYPE, &[0, 5]),
            "PROXY_AUTH_TYPE(MS-CHAPv1)"
        );
        assert_eq!(
            one(L2TP_AVP_PROXY_AUTH_TYPE, &[0, 9]),
            "PROXY_AUTH_TYPE(AuthType-#9)"
        );
        assert_eq!(
            one(L2TP_AVP_PROXY_AUTH_ID, &[0x12, 0x34]),
            "PROXY_AUTH_ID(52)"
        );
        let mut errors = vec![0, 0];
        for value in 1..=6u32 {
            errors.extend_from_slice(&value.to_be_bytes());
        }
        assert_eq!(
            one(L2TP_AVP_CALL_ERRORS, &errors),
            "CALL_ERRORS(CRCErr=1 FrameErr=2 HardOver=3 BufOver=4 Timeout=5 AlignErr=6 )"
        );
        assert_eq!(
            one(L2TP_AVP_CALL_ERRORS, &[0, 0, 0, 0, 0, 1, 0]),
            "CALL_ERRORS(CRCErr=1 AVP too short)"
        );
        assert_eq!(
            one(L2TP_AVP_ACCM, &[0, 0, 0, 0, 0, 0xa, 0, 0, 0, 0xb]),
            "ACCM(send=0000000a recv=0000000b )"
        );
        assert_eq!(one(L2TP_AVP_SEQ_REQUIRED, &[]), "SEQ_REQUIRED()");
        assert_eq!(
            one(L2TP_AVP_PPP_DISCON_CC, &[0, 1, 0xc0, 0x21, 2, b'z']),
            "PPP_DISCON_CC(0001, c021 at local z)"
        );
        assert_eq!(
            one(L2TP_AVP_PPP_DISCON_CC, &[0, 1, 0xc0, 0x21, 7]),
            "PPP_DISCON_CC(0001, c021 Direction-#7)"
        );
        assert_eq!(
            one(L2TP_AVP_PPP_DISCON_CC, &[0, 1, 0xc0, 0x21]),
            "PPP_DISCON_CC(AVP too short)"
        );
        let flagged = whole(&message(&[
            avp(
                L2TP_AVP_HDR_FLAG_MANDATORY | L2TP_AVP_HDR_FLAG_HIDDEN,
                0,
                L2TP_AVP_HOST_NAME,
                b"a",
            ),
            avp(L2TP_AVP_HDR_FLAG_HIDDEN, 9, 1, &[2]),
        ]));
        assert_eq!(
            flagged,
            " l2tp:[TL](560/2056) *?HOST_NAME(???) ?VENDOR0009:ATTR0001(02)"
        );
    }

    #[test]
    fn bad_avp_lengths() {
        let mut short = message(&[avp(0, 0, L2TP_AVP_HOST_NAME, &[])]);
        // A length of 5 cannot contain the header.
        if let Some(byte) = short.get_mut(9) {
            *byte = 5;
        }
        assert_eq!(whole(&short), " l2tp:[TL](560/2056)  [|l2tp]");
        let mut long = message(&[avp(0, 0, L2TP_AVP_HOST_NAME, &[])]);
        // The AVP goes past the length of the message.
        if let Some(byte) = long.get_mut(9) {
            *byte = 7;
        }
        long.push(0);
        assert_eq!(whole(&long), " l2tp:[TL](560/2056)  [|l2tp]");
    }
}
