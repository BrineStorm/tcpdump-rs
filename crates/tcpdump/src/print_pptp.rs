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
// PPTP support contributed by Motonori Shindo (mshindo@mshindo.net)
//
// specification: RFC 2637

//! The control messages of the Point-to-Point Tunneling Protocol, RFC
//! 2637. print-pptp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_protocol, nd_printjnp, tok2str};

const PPTP_MSG_TYPE_CTRL: u16 = 1;
const PPTP_MSG_TYPE_MGMT: u16 = 2;
const PPTP_MAGIC_COOKIE: u32 = 0x1a2b3c4d;

const PPTP_CTRL_MSG_TYPE_SCCRQ: u16 = 1;
const PPTP_CTRL_MSG_TYPE_SCCRP: u16 = 2;
const PPTP_CTRL_MSG_TYPE_STOPCCRQ: u16 = 3;
const PPTP_CTRL_MSG_TYPE_STOPCCRP: u16 = 4;
const PPTP_CTRL_MSG_TYPE_ECHORQ: u16 = 5;
const PPTP_CTRL_MSG_TYPE_ECHORP: u16 = 6;
const PPTP_CTRL_MSG_TYPE_OCRQ: u16 = 7;
const PPTP_CTRL_MSG_TYPE_OCRP: u16 = 8;
const PPTP_CTRL_MSG_TYPE_ICRQ: u16 = 9;
const PPTP_CTRL_MSG_TYPE_ICRP: u16 = 10;
const PPTP_CTRL_MSG_TYPE_ICCN: u16 = 11;
const PPTP_CTRL_MSG_TYPE_CCRQ: u16 = 12;
const PPTP_CTRL_MSG_TYPE_CDN: u16 = 13;
const PPTP_CTRL_MSG_TYPE_WEN: u16 = 14;
const PPTP_CTRL_MSG_TYPE_SLI: u16 = 15;

const PPTP_FRAMING_CAP_ASYNC_MASK: u32 = 0x00000001;
const PPTP_FRAMING_CAP_SYNC_MASK: u32 = 0x00000002;
const PPTP_BEARER_CAP_ANALOG_MASK: u32 = 0x00000001;
const PPTP_BEARER_CAP_DIGITAL_MASK: u32 = 0x00000002;

/// The names of the control messages by their type.
const PPTP_MESSAGE_TYPE_STRING: [&str; 16] = [
    "NOT_DEFINED",
    "SCCRQ",
    "SCCRP",
    "StopCCRQ",
    "StopCCRP",
    "ECHORQ",
    "ECHORP",
    "OCRQ",
    "OCRP",
    "ICRQ",
    "ICRP",
    "ICCN",
    "CCRQ",
    "CDN",
    "WEN",
    "SLI",
];

/// The header of struct pptp_hdr. The message follows it.
struct Hdr;

impl Hdr {
    const LENGTH: usize = 0;
    const MSG_TYPE: usize = 2;
    const MAGIC_COOKIE: usize = 4;
    const CTRL_MSG_TYPE: usize = 8;
    const RESERVED0: usize = 10;
    const SIZE: usize = 12;
}

/// The offsets of struct pptp_msg_sccrq and pptp_msg_sccrp, which share
/// their layout.
struct Sccr;

impl Sccr {
    const PROTO_VER: usize = 0;
    const RESERVED1: usize = 2;
    const RESULT_CODE: usize = 2;
    const ERR_CODE: usize = 3;
    const FRAMING_CAP: usize = 4;
    const BEARER_CAP: usize = 8;
    const MAX_CHANNEL: usize = 12;
    const FIRM_REV: usize = 14;
    const HOSTNAME: usize = 16;
    const VENDOR: usize = 80;
    #[cfg(test)]
    const SIZE: usize = 144;
}

/// struct pptp_msg_ocrq.
struct Ocrq;

impl Ocrq {
    const MIN_BPS: usize = 4;
    const MAX_BPS: usize = 8;
    const BEARER_TYPE: usize = 12;
    const FRAMING_TYPE: usize = 16;
    const RECV_WINSIZ: usize = 20;
    const PKT_PROC_DELAY: usize = 22;
    const PHONE_NO_LEN: usize = 24;
    const RESERVED1: usize = 26;
    const PHONE_NO: usize = 28;
    const SUBADDR: usize = 92;
    #[cfg(test)]
    const SIZE: usize = 156;
}

/// struct pptp_msg_ocrp.
struct Ocrp;

impl Ocrp {
    const CAUSE_CODE: usize = 6;
    const CONN_SPEED: usize = 8;
    const RECV_WINSIZ: usize = 12;
    const PKT_PROC_DELAY: usize = 14;
    const PHY_CHAN_ID: usize = 16;
    #[cfg(test)]
    const SIZE: usize = 20;
}

/// struct pptp_msg_icrq.
struct Icrq;

impl Icrq {
    const BEARER_TYPE: usize = 4;
    const PHY_CHAN_ID: usize = 8;
    const DIALED_NO_LEN: usize = 12;
    const DIALING_NO_LEN: usize = 14;
    const DIALED_NO: usize = 16;
    const DIALING_NO: usize = 80;
    const SUBADDR: usize = 144;
    #[cfg(test)]
    const SIZE: usize = 208;
}

/// struct pptp_msg_iccn.
struct Iccn;

impl Iccn {
    const CONN_SPEED: usize = 4;
    const RECV_WINSIZ: usize = 8;
    const PKT_PROC_DELAY: usize = 10;
    const FRAMING_TYPE: usize = 12;
    #[cfg(test)]
    const SIZE: usize = 16;
}

/// struct pptp_msg_cdn.
struct Cdn;

impl Cdn {
    const CAUSE_CODE: usize = 4;
    const RESERVED1: usize = 6;
    const CALL_STATS: usize = 8;
    #[cfg(test)]
    const SIZE: usize = 136;
}

const PPTP_BTYPE_STR: &[(u32, &str)] = &[(1, "A"), (2, "D"), (3, "Any")];

const PPTP_ERRCODE_STR: &[(u8, &str)] = &[
    (0, "None"),
    (1, "Not-Connected"),
    (2, "Bad-Format"),
    (3, "Bad-Value"),
    (4, "No-Resource"),
    (5, "Bad-Call-ID"),
    (6, "PAC-Error"),
];

const PPTP_FTYPE_STR: &[(u32, &str)] = &[(1, "A"), (2, "S"), (3, "E")];

const PPTP_SCRRP_STR: &[(u8, &str)] = &[
    (1, "Successful channel establishment"),
    (2, "General error"),
    (3, "Command channel already exists"),
    (
        4,
        "Requester is not authorized to establish a command channel",
    ),
    (5, "The protocol version of the requester is not supported"),
];

const PPTP_ECHORP_STR: &[(u8, &str)] = &[(1, "OK"), (2, "General Error")];

const PPTP_OCRP_STR: &[(u8, &str)] = &[
    (1, "Connected"),
    (2, "General Error"),
    (3, "No Carrier"),
    (4, "Busy"),
    (5, "No Dial Tone"),
    (6, "Time-out"),
    (7, "Do Not Accept"),
];

const PPTP_ICRP_STR: &[(u8, &str)] = &[(1, "Connect"), (2, "General Error"), (3, "Do Not Accept")];

const PPTP_CDN_STR: &[(u8, &str)] = &[
    (1, "Lost Carrier"),
    (2, "General Error"),
    (3, "Admin Shutdown"),
    (4, "Request"),
];

/// Prints the 1-byte reserved field at `p` unless it is zero.
/// print-pptp.c, PRINT_RESERVED_IF_NOT_ZERO_1.
fn reserved_1(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let reserved = get_u8(bp, p)?;
    if reserved != 0 {
        nd_print!(ndo, " [ERROR: reserved={reserved} must be zero]")?;
    }
    Ok(())
}

/// Prints the 2-byte reserved field at `p` unless it is zero.
/// print-pptp.c, PRINT_RESERVED_IF_NOT_ZERO_2.
fn reserved_2(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let reserved = get_be_u16(bp, p)?;
    if reserved != 0 {
        nd_print!(ndo, " [ERROR: reserved={reserved} must be zero]")?;
    }
    Ok(())
}

/// Prints the 2-byte field at `p` as ` NAME(value)`, the way most of the
/// pptp_*_print functions of the original do.
fn u16_print(ndo: &mut Netdissect, name: &str, bp: &[u8], p: usize) -> PrintResult {
    nd_print!(ndo, " {name}({})", get_be_u16(bp, p)?)
}

/// Prints the 4-byte field at `p` as ` NAME(value)`.
fn u32_print(ndo: &mut Netdissect, name: &str, bp: &[u8], p: usize) -> PrintResult {
    nd_print!(ndo, " {name}({})", get_be_u32(bp, p)?)
}

/// Prints up to `n` bytes of text at `p` as ` NAME(text)`.
/// print-pptp.c, pptp_hostname_print and the others.
fn text_print(ndo: &mut Netdissect, name: &str, bp: &[u8], p: usize, n: u32) -> PrintResult {
    nd_print!(ndo, " {name}(")?;
    nd_printjnp(ndo, bp, p, n)?;
    nd_print!(ndo, ")")
}

/// print-pptp.c, pptp_bearer_cap_print.
fn bearer_cap_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let cap = get_be_u32(bp, p)?;
    let digital = if cap & PPTP_BEARER_CAP_DIGITAL_MASK != 0 {
        "D"
    } else {
        ""
    };
    let analog = if cap & PPTP_BEARER_CAP_ANALOG_MASK != 0 {
        "A"
    } else {
        ""
    };
    nd_print!(ndo, " BEARER_CAP({digital}{analog})")
}

/// print-pptp.c, pptp_bearer_type_print.
fn bearer_type_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let bearer = tok2str(PPTP_BTYPE_STR, get_be_u32(bp, p)?).unwrap_or("?");
    nd_print!(ndo, " BEARER_TYPE({bearer})")
}

/// print-pptp.c, pptp_framing_cap_print.
fn framing_cap_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    nd_print!(ndo, " FRAME_CAP(")?;
    if get_be_u32(bp, p)? & PPTP_FRAMING_CAP_ASYNC_MASK != 0 {
        nd_print!(ndo, "A")?;
    }
    if get_be_u32(bp, p)? & PPTP_FRAMING_CAP_SYNC_MASK != 0 {
        nd_print!(ndo, "S")?;
    }
    nd_print!(ndo, ")")
}

/// print-pptp.c, pptp_framing_type_print.
fn framing_type_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let framing = tok2str(PPTP_FTYPE_STR, get_be_u32(bp, p)?).unwrap_or("?");
    nd_print!(ndo, " FRAME_TYPE({framing})")
}

/// print-pptp.c, pptp_proto_ver_print.
fn proto_ver_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let version = get_be_u16(bp, p)?;
    nd_print!(ndo, " PROTO_VER({}.{})", version >> 8, version & 0xff)
}

/// Prints the result code at `p` with its meaning in `dict` from -v on.
/// The original picks the dictionary by the message type.
/// print-pptp.c, pptp_result_code_print.
fn result_code_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    p: usize,
    dict: &[(u8, &'static str)],
) -> PrintResult {
    let code = get_u8(bp, p)?;
    nd_print!(ndo, " RESULT_CODE({code}")?;
    if ndo.vflag != 0 {
        nd_print!(ndo, ":{}", tok2str(dict, code).unwrap_or("?"))?;
    }
    nd_print!(ndo, ")")
}

/// print-pptp.c, pptp_err_code_print.
fn err_code_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let code = get_u8(bp, p)?;
    nd_print!(ndo, " ERR_CODE({code}")?;
    if ndo.vflag != 0 {
        nd_print!(ndo, ":{}", tok2str(PPTP_ERRCODE_STR, code).unwrap_or("?"))?;
    }
    nd_print!(ndo, ")")
}

/// The fields after the result of a Start-Control-Connection message.
/// print-pptp.c, pptp_sccrq_print and pptp_sccrp_print.
fn sccr_tail_print(ndo: &mut Netdissect, bp: &[u8], d: usize) -> PrintResult {
    framing_cap_print(ndo, bp, d + Sccr::FRAMING_CAP)?;
    bearer_cap_print(ndo, bp, d + Sccr::BEARER_CAP)?;
    u16_print(ndo, "MAX_CHAN", bp, d + Sccr::MAX_CHANNEL)?;
    u16_print(ndo, "FIRM_REV", bp, d + Sccr::FIRM_REV)?;
    text_print(ndo, "HOSTNAME", bp, d + Sccr::HOSTNAME, 64)?;
    text_print(ndo, "VENDOR", bp, d + Sccr::VENDOR, 64)
}

/// Prints the control message of `ctrl_msg_type` at `d`. Every message
/// starts with an ID of 2 or 4 bytes, and most go on with a reserved
/// field or a result and an error code.
fn message_print(ndo: &mut Netdissect, bp: &[u8], ctrl_msg_type: u16, d: usize) -> PrintResult {
    match ctrl_msg_type {
        PPTP_CTRL_MSG_TYPE_SCCRQ => {
            proto_ver_print(ndo, bp, d + Sccr::PROTO_VER)?;
            reserved_2(ndo, bp, d + Sccr::RESERVED1)?;
            sccr_tail_print(ndo, bp, d)
        }
        PPTP_CTRL_MSG_TYPE_SCCRP => {
            proto_ver_print(ndo, bp, d + Sccr::PROTO_VER)?;
            result_code_print(ndo, bp, d + Sccr::RESULT_CODE, PPTP_SCRRP_STR)?;
            err_code_print(ndo, bp, d + Sccr::ERR_CODE)?;
            sccr_tail_print(ndo, bp, d)
        }
        PPTP_CTRL_MSG_TYPE_STOPCCRQ => {
            let reason = get_u8(bp, d)?;
            nd_print!(ndo, " REASON({reason}")?;
            if ndo.vflag != 0 {
                let meaning = match reason {
                    1 => "None",
                    2 => "Stop-Protocol",
                    3 => "Stop-Local-Shutdown",
                    _ => "?",
                };
                nd_print!(ndo, ":{meaning}")?;
            }
            nd_print!(ndo, ")")?;
            reserved_1(ndo, bp, d + 1)?;
            reserved_2(ndo, bp, d + 2)
        }
        PPTP_CTRL_MSG_TYPE_STOPCCRP => {
            result_code_print(ndo, bp, d, PPTP_ECHORP_STR)?;
            err_code_print(ndo, bp, d + 1)?;
            reserved_2(ndo, bp, d + 2)
        }
        PPTP_CTRL_MSG_TYPE_ECHORQ => u32_print(ndo, "ID", bp, d),
        PPTP_CTRL_MSG_TYPE_ECHORP => {
            u32_print(ndo, "ID", bp, d)?;
            result_code_print(ndo, bp, d + 4, PPTP_ECHORP_STR)?;
            err_code_print(ndo, bp, d + 5)?;
            reserved_2(ndo, bp, d + 6)
        }
        PPTP_CTRL_MSG_TYPE_OCRQ => {
            u16_print(ndo, "CALL_ID", bp, d)?;
            u16_print(ndo, "CALL_SER_NUM", bp, d + 2)?;
            u32_print(ndo, "MIN_BPS", bp, d + Ocrq::MIN_BPS)?;
            u32_print(ndo, "MAX_BPS", bp, d + Ocrq::MAX_BPS)?;
            bearer_type_print(ndo, bp, d + Ocrq::BEARER_TYPE)?;
            framing_type_print(ndo, bp, d + Ocrq::FRAMING_TYPE)?;
            u16_print(ndo, "RECV_WIN", bp, d + Ocrq::RECV_WINSIZ)?;
            u16_print(ndo, "PROC_DELAY", bp, d + Ocrq::PKT_PROC_DELAY)?;
            u16_print(ndo, "PHONE_NO_LEN", bp, d + Ocrq::PHONE_NO_LEN)?;
            reserved_2(ndo, bp, d + Ocrq::RESERVED1)?;
            let len = get_be_u16(bp, d + Ocrq::PHONE_NO_LEN)?.min(64);
            text_print(ndo, "PHONE_NO", bp, d + Ocrq::PHONE_NO, u32::from(len))?;
            text_print(ndo, "SUB_ADDR", bp, d + Ocrq::SUBADDR, 64)
        }
        PPTP_CTRL_MSG_TYPE_OCRP => {
            u16_print(ndo, "CALL_ID", bp, d)?;
            u16_print(ndo, "PEER_CALL_ID", bp, d + 2)?;
            result_code_print(ndo, bp, d + 4, PPTP_OCRP_STR)?;
            err_code_print(ndo, bp, d + 5)?;
            u16_print(ndo, "CAUSE_CODE", bp, d + Ocrp::CAUSE_CODE)?;
            u32_print(ndo, "CONN_SPEED", bp, d + Ocrp::CONN_SPEED)?;
            u16_print(ndo, "RECV_WIN", bp, d + Ocrp::RECV_WINSIZ)?;
            u16_print(ndo, "PROC_DELAY", bp, d + Ocrp::PKT_PROC_DELAY)?;
            u32_print(ndo, "PHY_CHAN_ID", bp, d + Ocrp::PHY_CHAN_ID)
        }
        PPTP_CTRL_MSG_TYPE_ICRQ => {
            u16_print(ndo, "CALL_ID", bp, d)?;
            u16_print(ndo, "CALL_SER_NUM", bp, d + 2)?;
            bearer_type_print(ndo, bp, d + Icrq::BEARER_TYPE)?;
            u32_print(ndo, "PHY_CHAN_ID", bp, d + Icrq::PHY_CHAN_ID)?;
            u16_print(ndo, "DIALED_NO_LEN", bp, d + Icrq::DIALED_NO_LEN)?;
            u16_print(ndo, "DIALING_NO_LEN", bp, d + Icrq::DIALING_NO_LEN)?;
            let len = get_be_u16(bp, d + Icrq::DIALED_NO_LEN)?.min(64);
            text_print(ndo, "DIALED_NO", bp, d + Icrq::DIALED_NO, u32::from(len))?;
            let len = get_be_u16(bp, d + Icrq::DIALING_NO_LEN)?.min(64);
            text_print(ndo, "DIALING_NO", bp, d + Icrq::DIALING_NO, u32::from(len))?;
            text_print(ndo, "SUB_ADDR", bp, d + Icrq::SUBADDR, 64)
        }
        PPTP_CTRL_MSG_TYPE_ICRP => {
            u16_print(ndo, "CALL_ID", bp, d)?;
            u16_print(ndo, "PEER_CALL_ID", bp, d + 2)?;
            result_code_print(ndo, bp, d + 4, PPTP_ICRP_STR)?;
            err_code_print(ndo, bp, d + 5)?;
            u16_print(ndo, "RECV_WIN", bp, d + 6)?;
            u16_print(ndo, "PROC_DELAY", bp, d + 8)?;
            reserved_2(ndo, bp, d + 10)
        }
        PPTP_CTRL_MSG_TYPE_ICCN => {
            u16_print(ndo, "PEER_CALL_ID", bp, d)?;
            reserved_2(ndo, bp, d + 2)?;
            u32_print(ndo, "CONN_SPEED", bp, d + Iccn::CONN_SPEED)?;
            u16_print(ndo, "RECV_WIN", bp, d + Iccn::RECV_WINSIZ)?;
            u16_print(ndo, "PROC_DELAY", bp, d + Iccn::PKT_PROC_DELAY)?;
            framing_type_print(ndo, bp, d + Iccn::FRAMING_TYPE)
        }
        PPTP_CTRL_MSG_TYPE_CCRQ => {
            u16_print(ndo, "CALL_ID", bp, d)?;
            reserved_2(ndo, bp, d + 2)
        }
        PPTP_CTRL_MSG_TYPE_CDN => {
            u16_print(ndo, "CALL_ID", bp, d)?;
            result_code_print(ndo, bp, d + 2, PPTP_CDN_STR)?;
            err_code_print(ndo, bp, d + 3)?;
            u16_print(ndo, "CAUSE_CODE", bp, d + Cdn::CAUSE_CODE)?;
            reserved_2(ndo, bp, d + Cdn::RESERVED1)?;
            text_print(ndo, "CALL_STATS", bp, d + Cdn::CALL_STATS, 128)
        }
        PPTP_CTRL_MSG_TYPE_WEN => {
            u16_print(ndo, "PEER_CALL_ID", bp, d)?;
            reserved_2(ndo, bp, d + 2)?;
            let errors = [
                "CRC_ERR",
                "FRAMING_ERR",
                "HARDWARE_OVERRUN",
                "BUFFER_OVERRUN",
                "TIMEOUT_ERR",
                "ALIGN_ERR",
            ];
            for (i, name) in errors.into_iter().enumerate() {
                u32_print(ndo, name, bp, d + 4 + 4 * i)?;
            }
            Ok(())
        }
        PPTP_CTRL_MSG_TYPE_SLI => {
            u16_print(ndo, "PEER_CALL_ID", bp, d)?;
            reserved_2(ndo, bp, d + 2)?;
            nd_print!(ndo, " SEND_ACCM(0x{:08x})", get_be_u32(bp, d + 4)?)?;
            nd_print!(ndo, " RECV_ACCM(0x{:08x})", get_be_u32(bp, d + 8)?)
        }
        _ => Ok(()),
    }
}

/// Prints a PPTP control message. print-pptp.c, pptp_print.
pub fn pptp_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    ndo.protocol = "pptp";
    nd_print!(ndo, ": ")?;
    nd_print_protocol(ndo)?;
    if ndo.vflag != 0 {
        nd_print!(ndo, " Length={}", get_be_u16(bp, Hdr::LENGTH)?)?;
        let msg_type = match get_be_u16(bp, Hdr::MSG_TYPE)? {
            PPTP_MSG_TYPE_CTRL => "CTRL-MSG",
            PPTP_MSG_TYPE_MGMT => "MGMT-MSG",
            _ => "UNKNOWN-MSG-TYPE",
        };
        nd_print!(ndo, " {msg_type}")?;
    }
    let mc = get_be_u32(bp, Hdr::MAGIC_COOKIE)?;
    if mc != PPTP_MAGIC_COOKIE {
        nd_print!(ndo, " UNEXPECTED Magic-Cookie!!({mc:08x})")?;
    }
    if ndo.vflag != 0 || mc != PPTP_MAGIC_COOKIE {
        nd_print!(ndo, " Magic-Cookie={mc:08x}")?;
    }
    let ctrl_msg_type = get_be_u16(bp, Hdr::CTRL_MSG_TYPE)?;
    match PPTP_MESSAGE_TYPE_STRING.get(usize::from(ctrl_msg_type)) {
        Some(name) => nd_print!(ndo, " CTRL_MSGTYPE={name}")?,
        None => nd_print!(ndo, " UNKNOWN_CTRL_MSGTYPE({ctrl_msg_type})")?,
    }
    reserved_2(ndo, bp, Hdr::RESERVED0)?;
    message_print(ndo, bp, ctrl_msg_type, Hdr::SIZE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{
        c_constants, c_strings, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], vflag: u32) -> (String, Result<(), Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = pptp_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// A header of the control message `ctrl_msg_type` with `body`.
    fn message(ctrl_msg_type: u16, body: &[u8]) -> Vec<u8> {
        let length = u16::try_from(Hdr::SIZE + body.len()).expect("length");
        let mut data = length.to_be_bytes().to_vec();
        data.extend_from_slice(&PPTP_MSG_TYPE_CTRL.to_be_bytes());
        data.extend_from_slice(&PPTP_MAGIC_COOKIE.to_be_bytes());
        data.extend_from_slice(&ctrl_msg_type.to_be_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(body);
        data
    }

    #[test]
    fn constants_tables_and_sizes_match_the_original() {
        let source = read("print-pptp.c");
        // The original spells two of the names in mixed case.
        let source = source.replace("_StopCC", "_STOPCC");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_pptp.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 22);
        assert_eq!(
            c_strings(&source, "pptp_message_type_string"),
            PPTP_MESSAGE_TYPE_STRING
        );
        let tables: [(&str, Vec<(u64, &str)>); 8] = [
            ("pptp_btype_str", values(PPTP_BTYPE_STR)),
            ("pptp_errcode_str", values(PPTP_ERRCODE_STR)),
            ("pptp_ftype_str", values(PPTP_FTYPE_STR)),
            ("pptp_scrrp_str", values(PPTP_SCRRP_STR)),
            ("pptp_echorp_str", values(PPTP_ECHORP_STR)),
            ("pptp_ocrp_str", values(PPTP_OCRP_STR)),
            ("pptp_icrp_str", values(PPTP_ICRP_STR)),
            ("pptp_cdn_str", values(PPTP_CDN_STR)),
        ];
        for (name, table) in tables {
            assert_eq!(c_table_values(&source, name, &defines), table, "{name}");
        }
        let sizes = [
            ("pptp_hdr", Hdr::SIZE),
            ("pptp_msg_sccrq", Sccr::SIZE),
            ("pptp_msg_sccrp", Sccr::SIZE),
            ("pptp_msg_ocrq", Ocrq::SIZE),
            ("pptp_msg_ocrp", Ocrp::SIZE),
            ("pptp_msg_icrq", Icrq::SIZE),
            ("pptp_msg_iccn", Iccn::SIZE),
            ("pptp_msg_cdn", Cdn::SIZE),
        ];
        for (name, size) in sizes {
            assert_eq!(c_struct_size(&source, name) as usize, size, "{name}");
        }
    }

    #[test]
    fn a_start_request_prints_its_fields_and_names() {
        let mut body = vec![1, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 5, 0x08, 0x70];
        let mut hostname = b"host".to_vec();
        hostname.resize(64, 0);
        body.extend_from_slice(&hostname);
        body.extend_from_slice(&[b'v'; 64]);
        let data = message(PPTP_CTRL_MSG_TYPE_SCCRQ, &body);
        assert_eq!(
            print(&data, 0).0,
            ": pptp CTRL_MSGTYPE=SCCRQ PROTO_VER(1.0) FRAME_CAP(AS) BEARER_CAP(D) MAX_CHAN(5) \
             FIRM_REV(2160) HOSTNAME(host) VENDOR("
                .to_string()
                + &"v".repeat(64)
                + ")"
        );
    }

    #[test]
    fn verbose_output_names_the_codes_and_a_bad_cookie_is_shown() {
        let mut data = message(PPTP_CTRL_MSG_TYPE_ECHORP, &[0, 0, 0, 9, 2, 7, 0, 1]);
        data.splice(4..8, [0xde, 0xad, 0xbe, 0xef]);
        data.splice(10..12, [0, 3]);
        assert_eq!(
            print(&data, 1).0,
            ": pptp Length=20 CTRL-MSG UNEXPECTED Magic-Cookie!!(deadbeef) \
             Magic-Cookie=deadbeef CTRL_MSGTYPE=ECHORP [ERROR: reserved=3 must be zero] \
             ID(9) RESULT_CODE(2:General Error) ERR_CODE(7:?) [ERROR: reserved=1 must be zero]"
        );
        let data = message(PPTP_CTRL_MSG_TYPE_STOPCCRQ, &[2, 1, 0, 0]);
        assert_eq!(
            print(&data, 1).0,
            ": pptp Length=16 CTRL-MSG Magic-Cookie=1a2b3c4d CTRL_MSGTYPE=StopCCRQ \
             REASON(2:Stop-Protocol) [ERROR: reserved=1 must be zero]"
        );
    }

    #[test]
    fn an_outgoing_call_request_limits_the_phone_number_to_its_length() {
        let mut body = vec![0, 1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0, 9];
        body.extend_from_slice(&[0, 8, 0, 0, 0, 3, 0, 0]);
        body.extend_from_slice(b"12345");
        body.resize(Ocrq::SIZE, 0);
        let data = message(PPTP_CTRL_MSG_TYPE_OCRQ, &body);
        assert_eq!(
            print(&data, 0).0,
            ": pptp CTRL_MSGTYPE=OCRQ CALL_ID(1) CALL_SER_NUM(2) MIN_BPS(3) MAX_BPS(4) \
             BEARER_TYPE(Any) FRAME_TYPE(?) RECV_WIN(8) PROC_DELAY(0) PHONE_NO_LEN(3) \
             PHONE_NO(123) SUB_ADDR()"
        );
    }

    #[test]
    fn a_cut_message_stops_and_an_unknown_one_prints_its_type() {
        let mut data = message(PPTP_CTRL_MSG_TYPE_SLI, &[0, 4, 0, 0, 0, 0, 0, 0xff]);
        let (out, result) = print(&data, 0);
        assert_eq!(
            out,
            ": pptp CTRL_MSGTYPE=SLI PEER_CALL_ID(4) SEND_ACCM(0x000000ff)"
        );
        assert!(matches!(result, Err(Stop::Truncated)));
        data.extend_from_slice(&[0, 0, 0, 1]);
        assert_eq!(
            print(&data, 0).0,
            ": pptp CTRL_MSGTYPE=SLI PEER_CALL_ID(4) SEND_ACCM(0x000000ff) RECV_ACCM(0x00000001)"
        );
        let data = message(16, &[]);
        assert_eq!(print(&data, 0).0, ": pptp UNKNOWN_CTRL_MSGTYPE(16)");
    }
}
