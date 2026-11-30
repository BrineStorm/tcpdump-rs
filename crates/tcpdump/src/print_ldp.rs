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
// Original code by Hannes Gredler (hannes@gredler.at)
//  and Steinar Haug (sthaug@nethelp.no)

//! Label Distribution Protocol, RFC 5036. print-ldp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::af::{AF_VALUES, AFNUM_INET, AFNUM_INET6};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::l2vpn::MPLS_PW_TYPES_VALUES;
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print_bgp::{Decoded, decode_prefix4, decode_prefix6};
use crate::util_print::{
    bittok2str_or, fn_print_char, nd_print_invalid, print_unknown_data, tok2str, tok2str_or_else,
};

/// The sizes of the structs of the original.
const COMMON_HEADER_LEN: u32 = 10;
const MSG_HEADER_LEN: u32 = 8;
const TLV_HEADER_LEN: u32 = 4;

const LDP_VERSION: u16 = 1;

const LDP_MSG_NOTIF: u16 = 0x0001;
const LDP_MSG_HELLO: u16 = 0x0100;
const LDP_MSG_INIT: u16 = 0x0200;
const LDP_MSG_KEEPALIVE: u16 = 0x0201;
const LDP_MSG_ADDRESS: u16 = 0x0300;
const LDP_MSG_ADDRESS_WITHDRAW: u16 = 0x0301;
const LDP_MSG_LABEL_MAPPING: u16 = 0x0400;
const LDP_MSG_LABEL_REQUEST: u16 = 0x0401;
const LDP_MSG_LABEL_WITHDRAW: u16 = 0x0402;
const LDP_MSG_LABEL_RELEASE: u16 = 0x0403;
const LDP_MSG_LABEL_ABORT_REQUEST: u16 = 0x0404;

const LDP_MSG_VALUES: &[(u16, &str)] = &[
    (LDP_MSG_NOTIF, "Notification"),
    (LDP_MSG_HELLO, "Hello"),
    (LDP_MSG_INIT, "Initialization"),
    (LDP_MSG_KEEPALIVE, "Keepalive"),
    (LDP_MSG_ADDRESS, "Address"),
    (LDP_MSG_ADDRESS_WITHDRAW, "Address Withdraw"),
    (LDP_MSG_LABEL_MAPPING, "Label Mapping"),
    (LDP_MSG_LABEL_REQUEST, "Label Request"),
    (LDP_MSG_LABEL_WITHDRAW, "Label Withdraw"),
    (LDP_MSG_LABEL_RELEASE, "Label Release"),
    (LDP_MSG_LABEL_ABORT_REQUEST, "Label Abort Request"),
];

const LDP_TLV_FEC: u16 = 0x0100;
const LDP_TLV_ADDRESS_LIST: u16 = 0x0101;
const LDP_TLV_ADDRESS_LIST_AFNUM_LEN: u16 = 2;
const LDP_TLV_HOP_COUNT: u16 = 0x0103;
const LDP_TLV_PATH_VECTOR: u16 = 0x0104;
const LDP_TLV_GENERIC_LABEL: u16 = 0x0200;
const LDP_TLV_ATM_LABEL: u16 = 0x0201;
const LDP_TLV_FR_LABEL: u16 = 0x0202;
const LDP_TLV_STATUS: u16 = 0x0300;
const LDP_TLV_EXTD_STATUS: u16 = 0x0301;
const LDP_TLV_RETURNED_PDU: u16 = 0x0302;
const LDP_TLV_RETURNED_MSG: u16 = 0x0303;
const LDP_TLV_COMMON_HELLO: u16 = 0x0400;
const LDP_TLV_IPV4_TRANSPORT_ADDR: u16 = 0x0401;
const LDP_TLV_CONFIG_SEQ_NUMBER: u16 = 0x0402;
const LDP_TLV_IPV6_TRANSPORT_ADDR: u16 = 0x0403;
const LDP_TLV_COMMON_SESSION: u16 = 0x0500;
const LDP_TLV_ATM_SESSION_PARM: u16 = 0x0501;
const LDP_TLV_FR_SESSION_PARM: u16 = 0x0502;
const LDP_TLV_FT_SESSION: u16 = 0x0503;
const LDP_TLV_LABEL_REQUEST_MSG_ID: u16 = 0x0600;
const LDP_TLV_MTU: u16 = 0x0601;

const LDP_TLV_VALUES: &[(u16, &str)] = &[
    (LDP_TLV_FEC, "FEC"),
    (LDP_TLV_ADDRESS_LIST, "Address List"),
    (LDP_TLV_HOP_COUNT, "Hop Count"),
    (LDP_TLV_PATH_VECTOR, "Path Vector"),
    (LDP_TLV_GENERIC_LABEL, "Generic Label"),
    (LDP_TLV_ATM_LABEL, "ATM Label"),
    (LDP_TLV_FR_LABEL, "Frame-Relay Label"),
    (LDP_TLV_STATUS, "Status"),
    (LDP_TLV_EXTD_STATUS, "Extended Status"),
    (LDP_TLV_RETURNED_PDU, "Returned PDU"),
    (LDP_TLV_RETURNED_MSG, "Returned Message"),
    (LDP_TLV_COMMON_HELLO, "Common Hello Parameters"),
    (LDP_TLV_IPV4_TRANSPORT_ADDR, "IPv4 Transport Address"),
    (LDP_TLV_CONFIG_SEQ_NUMBER, "Configuration Sequence Number"),
    (LDP_TLV_IPV6_TRANSPORT_ADDR, "IPv6 Transport Address"),
    (LDP_TLV_COMMON_SESSION, "Common Session Parameters"),
    (LDP_TLV_ATM_SESSION_PARM, "ATM Session Parameters"),
    (LDP_TLV_FR_SESSION_PARM, "Frame-Relay Session Parameters"),
    (LDP_TLV_FT_SESSION, "Fault-Tolerant Session Parameters"),
    (LDP_TLV_LABEL_REQUEST_MSG_ID, "Label Request Message ID"),
    (LDP_TLV_MTU, "MTU"),
];

const LDP_FEC_WILDCARD: u8 = 0x01;
const LDP_FEC_PREFIX: u8 = 0x02;
const LDP_FEC_HOSTADDRESS: u8 = 0x03;
const LDP_FEC_MARTINI_VC: u8 = 0x80;

const LDP_FEC_VALUES: &[(u8, &str)] = &[
    (LDP_FEC_WILDCARD, "Wildcard"),
    (LDP_FEC_PREFIX, "Prefix"),
    (LDP_FEC_HOSTADDRESS, "Host address"),
    (LDP_FEC_MARTINI_VC, "Martini VC"),
];

const LDP_FEC_MARTINI_IFPARM_MTU: u8 = 0x01;
const LDP_FEC_MARTINI_IFPARM_DESC: u8 = 0x03;
const LDP_FEC_MARTINI_IFPARM_VCCV: u8 = 0x0c;

const LDP_FEC_MARTINI_IFPARM_VALUES: &[(u8, &str)] = &[
    (LDP_FEC_MARTINI_IFPARM_MTU, "MTU"),
    (LDP_FEC_MARTINI_IFPARM_DESC, "Description"),
    (LDP_FEC_MARTINI_IFPARM_VCCV, "VCCV"),
];

/// draft-ietf-pwe3-vccv-04.txt
const LDP_FEC_MARTINI_IFPARM_VCCV_CC_VALUES: &[(u8, &str)] = &[
    (0x01, "PWE3 control word"),
    (0x02, "MPLS Router Alert Label"),
    (0x04, "MPLS inner label TTL = 1"),
];

/// draft-ietf-pwe3-vccv-04.txt
const LDP_FEC_MARTINI_IFPARM_VCCV_CV_VALUES: &[(u8, &str)] =
    &[(0x01, "ICMP Ping"), (0x02, "LSP Ping"), (0x04, "BFD")];

/// One or more LDP PDUs in `len` bytes. Without -v only the header of the
/// first PDU is printed. print-ldp.c, ldp_print.
pub fn ldp_print(ndo: &mut Netdissect, pptr: &[u8], mut len: u32) -> PrintResult {
    ndo.protocol = "ldp";
    let mut at = 0usize;
    while len > COMMON_HEADER_LEN + MSG_HEADER_LEN {
        let processed = ldp_pdu_print(ndo, after(pptr, at))?;
        if processed == 0 {
            return Ok(());
        }
        if len < processed {
            nd_print!(ndo, " [remaining length {len} < {processed}]")?;
            return nd_print_invalid(ndo);
        }
        len -= processed;
        at = at.saturating_add(processed as usize);
    }
    Ok(())
}

/// One PDU and its messages. Returns the length of the PDU, or 0 where the
/// original stops printing. print-ldp.c, ldp_pdu_print.
fn ldp_pdu_print(ndo: &mut Netdissect, pptr: &[u8]) -> Result<u32, Stop> {
    tcheck_len_longjmp(pptr, 0, COMMON_HEADER_LEN as usize)?;
    let prefix = if ndo.vflag < 1 { "" } else { "\n\t" };
    let version = get_be_u16(pptr, 0)?;
    if version != LDP_VERSION {
        nd_print!(ndo, "{prefix}LDP version {version} packet not supported")?;
        return Ok(0);
    }
    let pdu_len = get_be_u16(pptr, 2)?;
    // The PDU length leaves out the version and the length fields.
    let min_len = (COMMON_HEADER_LEN - 4) as u16;
    if pdu_len < min_len {
        nd_print!(
            ndo,
            "{prefix}LDP, pdu-length: {pdu_len} (too short, < {min_len})"
        )?;
        return Ok(0);
    }
    let lsr_id = get_ipaddr_string(ndo, pptr, 4)?;
    let label_space = get_be_u16(pptr, 8)?;
    nd_print!(
        ndo,
        "{prefix}LDP, Label-Space-ID: {lsr_id}:{label_space}, pdu-length: {pdu_len}"
    )?;
    if ndo.vflag < 1 {
        return Ok(0);
    }

    let mut tptr = COMMON_HEADER_LEN as usize;
    // An u_short in the original, which a long message wraps.
    let mut tlen: u16 = pdu_len - min_len;
    while tlen > 0 {
        tcheck_len_longjmp(pptr, tptr, MSG_HEADER_LEN as usize)?;
        let msg_len = get_be_u16(pptr, tptr + 2)?;
        let raw_type = get_be_u16(pptr, tptr)?;
        let msg_type = raw_type & 0x7fff;
        let msg_name = tok2str(LDP_MSG_VALUES, msg_type).unwrap_or("Unknown");
        let min_msg_len = (MSG_HEADER_LEN - 4) as u16;
        if msg_len < min_msg_len {
            nd_print!(
                ndo,
                "\n\t  {msg_name} Message (0x{msg_type:04x}), length: {msg_len} (too short, < {min_msg_len})"
            )?;
            return Ok(0);
        }
        let msg_id = get_be_u32(pptr, tptr + 4)?;
        let u_bit = if raw_type & 0x8000 != 0 {
            "continue processing"
        } else {
            "ignore"
        };
        nd_print!(
            ndo,
            "\n\t  {msg_name} Message (0x{msg_type:04x}), length: {msg_len}, Message ID: 0x{msg_id:08x}, Flags: [{u_bit} if unknown]"
        )?;
        let mut msg_tptr = tptr + MSG_HEADER_LEN as usize;
        let mut msg_tlen = u32::from(msg_len - min_msg_len);
        tcheck_len_longjmp(pptr, tptr, usize::from(msg_len))?;

        match msg_type {
            LDP_MSG_NOTIF
            | LDP_MSG_HELLO
            | LDP_MSG_INIT
            | LDP_MSG_KEEPALIVE
            | LDP_MSG_ADDRESS
            | LDP_MSG_LABEL_MAPPING
            | LDP_MSG_ADDRESS_WITHDRAW
            | LDP_MSG_LABEL_WITHDRAW => {
                while msg_tlen >= TLV_HEADER_LEN {
                    let processed = ldp_tlv_print(ndo, pptr, msg_tptr, msg_tlen)?;
                    if processed == 0 {
                        break;
                    }
                    msg_tlen -= processed;
                    msg_tptr += processed as usize;
                }
            }
            // The defined messages that the original does not decode, and
            // the others.
            _ => {
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, pptr, msg_tptr, "\n\t  ", msg_tlen)?;
                }
            }
        }
        if ndo.vflag > 1 {
            // The dump takes the whole message length from the end of the
            // header on, 4 bytes past the message.
            print_unknown_data(
                ndo,
                pptr,
                tptr + MSG_HEADER_LEN as usize,
                "\n\t  ",
                u32::from(msg_len),
            )?;
        }
        tptr += usize::from(msg_len) + 4;
        tlen = tlen.wrapping_sub(msg_len.wrapping_add(4));
    }
    Ok(u32::from(pdu_len) + 4)
}

/// How the body of a TLV ends early.
enum TlvStop {
    /// A length check failed, and the TLV is skipped. The jump to
    /// `invalid` in the original.
    Invalid,
    /// The packet stops.
    Stop(Stop),
}

impl From<Stop> for TlvStop {
    fn from(stop: Stop) -> Self {
        TlvStop::Stop(stop)
    }
}

impl From<Truncated> for TlvStop {
    fn from(_: Truncated) -> Self {
        TlvStop::Stop(Stop::Truncated)
    }
}

/// Checks that `tlv_tlen` is at least `minlen`, as TLV_TCHECK of the
/// original, and prints the marker otherwise.
fn tlv_tcheck(ndo: &mut Netdissect, tlv_tlen: u32, minlen: u32) -> Result<(), TlvStop> {
    if tlv_tlen < minlen {
        nd_print!(ndo, " [tlv length {tlv_tlen} < {minlen}]")?;
        nd_print_invalid(ndo)?;
        return Err(TlvStop::Invalid);
    }
    Ok(())
}

/// One TLV at `at` of a message with `msg_tlen` bytes left. Returns its
/// length with the header, or 0 when it goes past the message.
/// print-ldp.c, ldp_tlv_print.
fn ldp_tlv_print(ndo: &mut Netdissect, bp: &[u8], at: usize, msg_tlen: u32) -> Result<u32, Stop> {
    tcheck_len_longjmp(bp, at, TLV_HEADER_LEN as usize)?;
    let tlv_len = get_be_u16(bp, at + 2)?;
    if u32::from(tlv_len) + TLV_HEADER_LEN > msg_tlen {
        nd_print!(ndo, "\n\t\t TLV contents go past end of message")?;
        return Ok(0);
    }
    let raw_type = get_be_u16(bp, at)?;
    let tlv_type = raw_type & 0x3fff;
    let name = tok2str(LDP_TLV_VALUES, tlv_type).unwrap_or("Unknown");
    let u_bit = if raw_type & 0x8000 != 0 {
        "continue processing"
    } else {
        "ignore"
    };
    let f_bit = if raw_type & 0x4000 != 0 {
        "do"
    } else {
        "don't"
    };
    nd_print!(
        ndo,
        "\n\t    {name} TLV (0x{tlv_type:04x}), length: {tlv_len}, Flags: [{u_bit} and {f_bit} forward if unknown]"
    )?;
    match tlv_body(ndo, bp, at + TLV_HEADER_LEN as usize, tlv_type, tlv_len) {
        Ok(()) | Err(TlvStop::Invalid) => Ok(u32::from(tlv_len) + TLV_HEADER_LEN),
        Err(TlvStop::Stop(stop)) => Err(stop),
    }
}

/// The value of a TLV of `tlv_type` at `tptr`. The switch of
/// print-ldp.c, ldp_tlv_print.
fn tlv_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    tlv_type: u16,
    tlv_len: u16,
) -> Result<(), TlvStop> {
    let mut tlv_tlen = u32::from(tlv_len);
    match tlv_type {
        LDP_TLV_COMMON_HELLO => {
            tlv_tcheck(ndo, tlv_tlen, 4)?;
            let hold_time = get_be_u16(bp, tptr)?;
            let flags = get_be_u16(bp, tptr + 2)?;
            let kind = if flags & 0x8000 != 0 {
                "Targeted"
            } else {
                "Link"
            };
            let request = if flags & 0x4000 != 0 {
                ", Request for targeted Hellos"
            } else {
                ""
            };
            nd_print!(
                ndo,
                "\n\t      Hold Time: {hold_time}s, Flags: [{kind} Hello{request}]"
            )?;
        }
        LDP_TLV_IPV4_TRANSPORT_ADDR => {
            tlv_tcheck(ndo, tlv_tlen, 4)?;
            let addr = get_ipaddr_string(ndo, bp, tptr)?;
            nd_print!(ndo, "\n\t      IPv4 Transport Address: {addr}")?;
        }
        LDP_TLV_IPV6_TRANSPORT_ADDR => {
            tlv_tcheck(ndo, tlv_tlen, 16)?;
            let addr = get_ip6addr_string(ndo, bp, tptr)?;
            nd_print!(ndo, "\n\t      IPv6 Transport Address: {addr}")?;
        }
        LDP_TLV_CONFIG_SEQ_NUMBER => {
            tlv_tcheck(ndo, tlv_tlen, 4)?;
            let seq = get_be_u32(bp, tptr)?;
            nd_print!(ndo, "\n\t      Sequence Number: {seq}")?;
        }
        LDP_TLV_ADDRESS_LIST => {
            let afnum_len = u32::from(LDP_TLV_ADDRESS_LIST_AFNUM_LEN);
            tlv_tcheck(ndo, tlv_tlen, afnum_len)?;
            let af = get_be_u16(bp, tptr)?;
            tptr += afnum_len as usize;
            tlv_tlen -= afnum_len;
            let family = tok2str_or_else(AF_VALUES, af, |af| format!("Unknown ({af})"));
            nd_print!(ndo, "\n\t      Address Family: {family}, addresses")?;
            let size = match af {
                AFNUM_INET => 4,
                AFNUM_INET6 => 16,
                _ => return Ok(()),
            };
            while tlv_tlen >= size {
                let addr = if af == AFNUM_INET {
                    get_ipaddr_string(ndo, bp, tptr)?
                } else {
                    get_ip6addr_string(ndo, bp, tptr)?
                };
                nd_print!(ndo, " {addr}")?;
                tlv_tlen -= size;
                tptr += size as usize;
            }
        }
        LDP_TLV_COMMON_SESSION => {
            tlv_tcheck(ndo, tlv_tlen, 14)?;
            let version = get_be_u16(bp, tptr)?;
            let keepalive = get_be_u16(bp, tptr + 2)?;
            let flags = get_be_u16(bp, tptr + 4)?;
            let downstream = if flags & 0x8000 != 0 {
                "On Demand"
            } else {
                "Unsolicited"
            };
            let loop_detection = if flags & 0x4000 != 0 {
                "Enabled"
            } else {
                "Disabled"
            };
            nd_print!(
                ndo,
                "\n\t      Version: {version}, Keepalive: {keepalive}s, Flags: [Downstream {downstream}, Loop Detection {loop_detection}]"
            )?;
            // The limit is the low byte of the flags, as in the original.
            let limit = get_u8(bp, tptr + 5)?;
            let max_pdu = get_be_u16(bp, tptr + 6)?;
            let receiver = get_ipaddr_string(ndo, bp, tptr + 8)?;
            let space = get_be_u16(bp, tptr + 12)?;
            nd_print!(
                ndo,
                "\n\t      Path Vector Limit {limit}, Max-PDU length: {max_pdu}, Receiver Label-Space-ID {receiver}:{space}"
            )?;
        }
        LDP_TLV_FEC => fec_print(ndo, bp, tptr, tlv_tlen)?,
        LDP_TLV_GENERIC_LABEL => {
            tlv_tcheck(ndo, tlv_tlen, 4)?;
            let label = get_be_u32(bp, tptr)? & 0xfffff;
            nd_print!(ndo, "\n\t      Label: {label}")?;
        }
        LDP_TLV_STATUS => {
            tlv_tcheck(ndo, tlv_tlen, 8)?;
            let ui = get_be_u32(bp, tptr)?;
            let kind = if ui & 0x8000_0000 != 0 {
                "Fatal error"
            } else {
                "Advisory Notification"
            };
            let forward = if ui & 0x4000_0000 != 0 { "do" } else { "don't" };
            nd_print!(
                ndo,
                "\n\t      Status: 0x{:02x}, Flags: [{kind} and {forward} forward]",
                ui & 0x3fff_ffff
            )?;
            let id = get_be_u32(bp, tptr + 4)?;
            if id != 0 {
                nd_print!(ndo, ", causing Message ID: 0x{id:08x}")?;
            }
        }
        LDP_TLV_FT_SESSION => {
            tlv_tcheck(ndo, tlv_tlen, 12)?;
            let ft_flags = get_be_u16(bp, tptr)?;
            let pick = |bit: u16, yes: &'static str, no: &'static str| {
                if ft_flags & bit != 0 { yes } else { no }
            };
            nd_print!(
                ndo,
                "\n\t      Flags: [{}Reconnect, {}Save State, {}All-Label Protection, {} Checkpoint, {}Re-Learn State]",
                pick(0x8000, "", "No "),
                pick(0x8, "", "Don't "),
                pick(0x4, "", "No "),
                pick(0x2, "Sequence Numbered Label", "All Labels"),
                pick(0x1, "", "Don't ")
            )?;
            // The flags and 16 reserved bits.
            let timeout = get_be_u32(bp, tptr + 4)?;
            if timeout != 0 {
                nd_print!(ndo, ", Reconnect Timeout: {timeout}ms")?;
            }
            let recovery = get_be_u32(bp, tptr + 8)?;
            if recovery != 0 {
                nd_print!(ndo, ", Recovery Time: {recovery}ms")?;
            }
        }
        LDP_TLV_MTU => {
            tlv_tcheck(ndo, tlv_tlen, 2)?;
            let mtu = get_be_u16(bp, tptr)?;
            nd_print!(ndo, "\n\t      MTU: {mtu}")?;
        }
        // The defined TLVs that the original does not decode, and the
        // others.
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, bp, tptr, "\n\t      ", tlv_tlen)?;
            }
        }
    }
    Ok(())
}

/// The value of a FEC TLV with `tlv_tlen` bytes. The FEC case of
/// print-ldp.c, ldp_tlv_print.
fn fec_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    mut tlv_tlen: u32,
) -> Result<(), TlvStop> {
    tlv_tcheck(ndo, tlv_tlen, 1)?;
    let fec_type = get_u8(bp, tptr)?;
    let name = tok2str(LDP_FEC_VALUES, fec_type).unwrap_or("Unknown");
    nd_print!(ndo, "\n\t      {name} FEC (0x{fec_type:02x})")?;
    tptr += 1;
    tlv_tlen -= 1;
    match fec_type {
        LDP_FEC_PREFIX => {
            tlv_tcheck(ndo, tlv_tlen, 2)?;
            let af = get_be_u16(bp, tptr)?;
            tptr += 2;
            tlv_tlen -= 2;
            let (decoded, family) = match af {
                AFNUM_INET => (decode_prefix4(ndo, after(bp, tptr), tlv_tlen)?, "IPv4"),
                AFNUM_INET6 => (decode_prefix6(ndo, after(bp, tptr), tlv_tlen)?, "IPv6"),
                _ => {
                    nd_print!(ndo, ": Address family {af} prefix")?;
                    return Ok(());
                }
            };
            // A prefix past the end of the TLV goes to the end of the
            // packet in the original.
            match decoded {
                Decoded::Short => return Err(Stop::Truncated.into()),
                Decoded::Illegal => nd_print!(ndo, ": {family} prefix (invalid length)")?,
                Decoded::Prefix(text, _) => nd_print!(ndo, ": {family} prefix {text}")?,
            }
        }
        LDP_FEC_MARTINI_VC => martini_vc_print(ndo, bp, tptr, tlv_tlen)?,
        _ => {}
    }
    Ok(())
}

/// A Martini VC FEC, its type one of the MPLS pseudowire types. The
/// LDP_FEC_MARTINI_VC case of print-ldp.c, ldp_tlv_print.
fn martini_vc_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut tptr: usize,
    mut tlv_tlen: u32,
) -> Result<(), TlvStop> {
    tlv_tcheck(ndo, tlv_tlen, 7)?;
    let mut vc_info_len = u32::from(get_u8(bp, tptr + 2)?);
    let pw = get_be_u16(bp, tptr)?;
    let pw_name = tok2str(MPLS_PW_TYPES_VALUES, pw & 0x7fff).unwrap_or("Unknown");
    let control_word = if pw & 0x8000 != 0 { "" } else { "no " };
    // RFC 4908 allows a VC info length of zero without a VC ID.
    if vc_info_len == 0 {
        let group = get_be_u32(bp, tptr + 3)?;
        nd_print!(
            ndo,
            ": {pw_name}, {control_word}control word, group-ID {group}, VC-info-length: {vc_info_len}"
        )?;
        return Ok(());
    }
    tlv_tcheck(ndo, tlv_tlen, 11)?;
    let group = get_be_u32(bp, tptr + 3)?;
    let vc_id = get_be_u32(bp, tptr + 7)?;
    nd_print!(
        ndo,
        ": {pw_name}, {control_word}control word, group-ID {group}, VC-ID {vc_id}, VC-info-length: {vc_info_len}"
    )?;
    if vc_info_len < 4 {
        // The original leaves the parenthesis open.
        nd_print!(ndo, " (invalid, < 4")?;
        return Ok(());
    }
    // The rest are the interface parameters.
    vc_info_len -= 4;
    tptr += 11;
    tlv_tlen -= 11;
    tlv_tcheck(ndo, tlv_tlen, vc_info_len)?;

    while vc_info_len > 2 {
        let parm_type = get_u8(bp, tptr)?;
        let parm_len = get_u8(bp, tptr + 1)?;
        if parm_len < 2 || vc_info_len < u32::from(parm_len) {
            break;
        }
        let parm_name = tok2str(LDP_FEC_MARTINI_IFPARM_VALUES, parm_type).unwrap_or("Unknown");
        nd_print!(
            ndo,
            "\n\t\tInterface Parameter: {parm_name} (0x{parm_type:02x}), len {parm_len}"
        )?;
        match parm_type {
            LDP_FEC_MARTINI_IFPARM_MTU => {
                let mtu = get_be_u16(bp, tptr + 2)?;
                nd_print!(ndo, ": {mtu}")?;
            }
            LDP_FEC_MARTINI_IFPARM_DESC => {
                nd_print!(ndo, ": ")?;
                for idx in 2..usize::from(parm_len) {
                    fn_print_char(ndo, get_u8(bp, tptr + idx)?)?;
                }
            }
            LDP_FEC_MARTINI_IFPARM_VCCV => {
                let cc = get_u8(bp, tptr + 2)?;
                let cc_names =
                    bittok2str_or(LDP_FEC_MARTINI_IFPARM_VCCV_CC_VALUES, u32::from(cc), "none");
                nd_print!(ndo, "\n\t\t  Control Channels (0x{cc:02x}) = [{cc_names}]")?;
                let cv = get_u8(bp, tptr + 3)?;
                let cv_names =
                    bittok2str_or(LDP_FEC_MARTINI_IFPARM_VCCV_CV_VALUES, u32::from(cv), "none");
                nd_print!(ndo, "\n\t\t  CV Types (0x{cv:02x}) = [{cv_names}]")?;
            }
            _ => {
                print_unknown_data(ndo, bp, tptr + 2, "\n\t\t  ", u32::from(parm_len) - 2)?;
            }
        }
        vc_info_len -= u32::from(parm_len);
        tptr += usize::from(parm_len);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-ldp.c");
        let defines = c_constants(&[&source]);
        let sizes = ["COMMON_HEADER_LEN", "MSG_HEADER_LEN", "TLV_HEADER_LEN"];
        let constants = module_constants(include_str!("print_ldp.rs"));
        assert!(constants.len() > 40);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        for (table, name) in [
            (values(LDP_MSG_VALUES), "ldp_msg_values"),
            (values(LDP_TLV_VALUES), "ldp_tlv_values"),
            (values(LDP_FEC_VALUES), "ldp_fec_values"),
            (
                values(LDP_FEC_MARTINI_IFPARM_VALUES),
                "ldp_fec_martini_ifparm_values",
            ),
            (
                values(LDP_FEC_MARTINI_IFPARM_VCCV_CC_VALUES),
                "ldp_fec_martini_ifparm_vccv_cc_values",
            ),
            (
                values(LDP_FEC_MARTINI_IFPARM_VCCV_CV_VALUES),
                "ldp_fec_martini_ifparm_vccv_cv_values",
            ),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    fn print_len(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = ldp_print(&mut ndo, data, len) {
                let protocol = ndo.protocol;
                nd_print!(ndo, " [|{protocol}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A PDU of version 1 from 10.0.0.1, label space 0.
    fn pdu(msgs: &[u8]) -> Vec<u8> {
        let mut p = vec![0, 1];
        p.extend_from_slice(&u16::try_from(6 + msgs.len()).expect("small").to_be_bytes());
        p.extend_from_slice(&[10, 0, 0, 1, 0, 0]);
        p.extend_from_slice(msgs);
        p
    }

    /// A message with the ID 0x11223344.
    fn msg(msg_type: u16, body: &[u8]) -> Vec<u8> {
        let mut m = msg_type.to_be_bytes().to_vec();
        m.extend_from_slice(&u16::try_from(4 + body.len()).expect("small").to_be_bytes());
        m.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        m.extend_from_slice(body);
        m
    }

    fn tlv(tlv_type: u16, value: &[u8]) -> Vec<u8> {
        let mut t = tlv_type.to_be_bytes().to_vec();
        t.extend_from_slice(&u16::try_from(value.len()).expect("small").to_be_bytes());
        t.extend_from_slice(value);
        t
    }

    /// The text of the TLVs of a Hello message after the lines of the
    /// headers.
    fn hello_tlvs(tlvs: &[u8]) -> String {
        let text = print(&pdu(&msg(LDP_MSG_HELLO, tlvs)), 1);
        let header = "Flags: [ignore if unknown]";
        let header_end = text.find(header).expect("header");
        text[header_end + header.len()..].to_string()
    }

    #[test]
    fn a_hello_with_its_tlvs() {
        let mut tlvs = tlv(0xc400, &[0, 15, 0xc0, 0]);
        tlvs.extend(tlv(0x0101, &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9]));
        let data = pdu(&msg(0x8100, &tlvs));
        assert_eq!(
            print(&data, 1),
            "\n\tLDP, Label-Space-ID: 10.0.0.1:0, pdu-length: 38\
             \n\t  Hello Message (0x0100), length: 28, Message ID: 0x11223344, Flags: [continue processing if unknown]\
             \n\t    Common Hello Parameters TLV (0x0400), length: 4, Flags: [continue processing and do forward if unknown]\
             \n\t      Hold Time: 15s, Flags: [Targeted Hello, Request for targeted Hellos]\
             \n\t    Address List TLV (0x0101), length: 12, Flags: [ignore and don't forward if unknown]\
             \n\t      Address Family: IPv4, addresses 1.2.3.4 5.6.7.8"
        );
        // Without -v only the header of the first PDU.
        let mut two = data.clone();
        two.extend_from_slice(&data);
        assert_eq!(
            print(&two, 0),
            "LDP, Label-Space-ID: 10.0.0.1:0, pdu-length: 38"
        );
        assert_eq!(
            hello_tlvs(&tlv(0x0101, &[0x99, 0x99, 1, 2, 3, 4])),
            "\n\t    Address List TLV (0x0101), length: 6, Flags: [ignore and don't forward if unknown]\
             \n\t      Address Family: Unknown (39321), addresses"
        );
        assert!(
            hello_tlvs(&tlv(
                0x0101,
                &[
                    0, 2, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 7
                ]
            ))
            .ends_with("Address Family: IPv6, addresses fe80::1")
        );
    }

    #[test]
    fn bad_headers_stop_the_pdu() {
        let mut data = vec![0, 2, 0, 6, 10, 0, 0, 1, 0, 0];
        data.resize(20, 0);
        assert_eq!(print(&data, 0), "LDP version 2 packet not supported");
        assert_eq!(print(&data, 1), "\n\tLDP version 2 packet not supported");
        data[1] = 1;
        data[3] = 5;
        assert_eq!(print(&data, 1), "\n\tLDP, pdu-length: 5 (too short, < 6)");
        // A message length below 4.
        let mut short = pdu(&msg(LDP_MSG_HELLO, &[0; 12]));
        short[13] = 3;
        assert!(
            print(&short, 1).ends_with("\n\t  Hello Message (0x0100), length: 3 (too short, < 4)")
        );
        // Up to 18 bytes nothing is printed.
        assert_eq!(print(&data[..18], 1), "");
    }

    #[test]
    fn a_pdu_longer_than_the_length_is_invalid() {
        let mut data = pdu(&msg(LDP_MSG_HELLO, &tlv(LDP_TLV_MTU, &[5, 0xdc])));
        data.extend_from_slice(&[0; 4]);
        assert!(
            print_len(&data, 19, 1).ends_with("MTU: 1500 [remaining length 19 < 24] (invalid)")
        );
    }

    #[test]
    fn short_tlvs_are_skipped_and_long_ones_end_the_message() {
        let mut tlvs = tlv(LDP_TLV_COMMON_HELLO, &[0, 15]);
        tlvs.extend(tlv(LDP_TLV_GENERIC_LABEL, &[0xff, 0xf0, 0, 1]));
        tlvs.extend(tlv(LDP_TLV_CONFIG_SEQ_NUMBER, &[0, 0, 0, 7]));
        let at = tlvs.len() - 5;
        tlvs[at] = 5;
        assert_eq!(
            hello_tlvs(&tlvs),
            "\n\t    Common Hello Parameters TLV (0x0400), length: 2, Flags: [ignore and don't forward if unknown] [tlv length 2 < 4] (invalid)\
             \n\t    Generic Label TLV (0x0200), length: 4, Flags: [ignore and don't forward if unknown]\
             \n\t      Label: 1\
             \n\t\t TLV contents go past end of message"
        );
    }

    #[test]
    fn status_session_and_fault_tolerance() {
        let mut tlvs = tlv(LDP_TLV_STATUS, &[0x80, 0, 0, 0x0a, 0, 0, 0, 5]);
        tlvs.extend(tlv(LDP_TLV_STATUS, &[0x40, 0, 0x01, 0x00, 0, 0, 0, 0]));
        tlvs.extend(tlv(
            LDP_TLV_COMMON_SESSION,
            &[0, 1, 0, 30, 0xc0, 0xff, 0x10, 0, 10, 0, 0, 2, 0, 3],
        ));
        tlvs.extend(tlv(
            LDP_TLV_FT_SESSION,
            &[0x80, 0x0f, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0],
        ));
        tlvs.extend(tlv(
            LDP_TLV_FT_SESSION,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
        ));
        tlvs.extend(tlv(
            LDP_TLV_IPV6_TRANSPORT_ADDR,
            &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        tlvs.extend(tlv(LDP_TLV_CONFIG_SEQ_NUMBER, &[0, 0, 1, 0]));
        assert_eq!(
            hello_tlvs(&tlvs),
            "\n\t    Status TLV (0x0300), length: 8, Flags: [ignore and don't forward if unknown]\
             \n\t      Status: 0x0a, Flags: [Fatal error and don't forward], causing Message ID: 0x00000005\
             \n\t    Status TLV (0x0300), length: 8, Flags: [ignore and don't forward if unknown]\
             \n\t      Status: 0x100, Flags: [Advisory Notification and do forward]\
             \n\t    Common Session Parameters TLV (0x0500), length: 14, Flags: [ignore and don't forward if unknown]\
             \n\t      Version: 1, Keepalive: 30s, Flags: [Downstream On Demand, Loop Detection Enabled]\
             \n\t      Path Vector Limit 255, Max-PDU length: 4096, Receiver Label-Space-ID 10.0.0.2:3\
             \n\t    Fault-Tolerant Session Parameters TLV (0x0503), length: 12, Flags: [ignore and don't forward if unknown]\
             \n\t      Flags: [Reconnect, Save State, All-Label Protection, Sequence Numbered Label Checkpoint, Re-Learn State], Reconnect Timeout: 10ms\
             \n\t    Fault-Tolerant Session Parameters TLV (0x0503), length: 12, Flags: [ignore and don't forward if unknown]\
             \n\t      Flags: [No Reconnect, Don't Save State, No All-Label Protection, All Labels Checkpoint, Don't Re-Learn State], Recovery Time: 9ms\
             \n\t    IPv6 Transport Address TLV (0x0403), length: 16, Flags: [ignore and don't forward if unknown]\
             \n\t      IPv6 Transport Address: 2001:db8::1\
             \n\t    Configuration Sequence Number TLV (0x0402), length: 4, Flags: [ignore and don't forward if unknown]\
             \n\t      Sequence Number: 256"
        );
    }

    #[test]
    fn prefix_fecs() {
        let fec = |value: &[u8]| hello_tlvs(&tlv(LDP_TLV_FEC, value));
        assert_eq!(
            fec(&[LDP_FEC_PREFIX, 0, 1, 24, 10, 1, 2]),
            "\n\t    FEC TLV (0x0100), length: 7, Flags: [ignore and don't forward if unknown]\
             \n\t      Prefix FEC (0x02): IPv4 prefix 10.1.2.0/24"
        );
        assert!(fec(&[LDP_FEC_PREFIX, 0, 2, 16, 0x20, 1]).ends_with(": IPv6 prefix 2001::/16"));
        assert!(fec(&[LDP_FEC_PREFIX, 0, 1, 33]).ends_with(": IPv4 prefix (invalid length)"));
        assert!(fec(&[LDP_FEC_PREFIX, 0, 2, 129]).ends_with(": IPv6 prefix (invalid length)"));
        assert!(
            fec(&[LDP_FEC_PREFIX, 0, 7]).ends_with("Prefix FEC (0x02): Address family 7 prefix")
        );
        assert!(fec(&[LDP_FEC_PREFIX, 0]).ends_with(" [tlv length 1 < 2] (invalid)"));
        assert!(fec(&[LDP_FEC_WILDCARD]).ends_with("Wildcard FEC (0x01)"));
        assert!(fec(&[0x42, 1, 2]).ends_with("Unknown FEC (0x42)"));
        assert!(fec(&[]).ends_with(" [tlv length 0 < 1] (invalid)"));
        // A prefix past the end of the TLV ends the packet, even with the
        // bytes in the next TLV.
        let mut tlvs = tlv(LDP_TLV_FEC, &[LDP_FEC_PREFIX, 0, 1, 24, 10]);
        tlvs.extend(tlv(LDP_TLV_MTU, &[5, 0xdc]));
        assert!(hello_tlvs(&tlvs).ends_with("Prefix FEC (0x02) [|ldp]"));
    }

    #[test]
    fn martini_vc_fecs() {
        let fec = |value: &[u8]| hello_tlvs(&tlv(LDP_TLV_FEC, value));
        let mut value = vec![LDP_FEC_MARTINI_VC, 0x80, 0x05, 20, 0, 0, 0, 1, 0, 0, 0, 2];
        value.extend_from_slice(&[LDP_FEC_MARTINI_IFPARM_MTU, 4, 0x05, 0xdc]);
        value.extend_from_slice(&[LDP_FEC_MARTINI_IFPARM_DESC, 5, b'a', 0x01, b'c']);
        value.extend_from_slice(&[LDP_FEC_MARTINI_IFPARM_VCCV, 4, 0x03, 0x08]);
        value.extend_from_slice(&[0x99, 3, 0xab]);
        assert!(fec(&value).ends_with(
            "Martini VC FEC (0x80): Ethernet, control word, group-ID 1, VC-ID 2, VC-info-length: 20\
             \n\t\tInterface Parameter: MTU (0x01), len 4: 1500\
             \n\t\tInterface Parameter: Description (0x03), len 5: a^Ac\
             \n\t\tInterface Parameter: VCCV (0x0c), len 4\
             \n\t\t  Control Channels (0x03) = [PWE3 control word, MPLS Router Alert Label]\
             \n\t\t  CV Types (0x08) = [none]\
             \n\t\tInterface Parameter: Unknown (0x99), len 3\
             \n\t\t  0x0000:  ab"
        ));
        // A parameter shorter than its header or longer than the rest ends
        // the parameters.
        let mut short = vec![LDP_FEC_MARTINI_VC, 0, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        short.extend_from_slice(&[LDP_FEC_MARTINI_IFPARM_MTU, 7, 0x05, 0xdc, 0, 0]);
        assert!(fec(&short).ends_with("VC-info-length: 10"));
        assert!(
            fec(&[LDP_FEC_MARTINI_VC, 0x7f, 0xff, 0, 0, 0, 0, 9])
                .ends_with(": Unknown, no control word, group-ID 9, VC-info-length: 0")
        );
        assert!(
            fec(&[LDP_FEC_MARTINI_VC, 0, 5, 3, 0, 0, 0, 1, 0, 0, 0, 2]).ends_with(
                ": Ethernet, no control word, group-ID 1, VC-ID 2, VC-info-length: 3 (invalid, < 4"
            )
        );
        assert!(
            fec(&[LDP_FEC_MARTINI_VC, 0, 5, 3, 0, 0, 0, 1])
                .ends_with("Martini VC FEC (0x80) [tlv length 7 < 11] (invalid)")
        );
        assert!(
            fec(&[LDP_FEC_MARTINI_VC, 0, 5, 8, 0, 0, 0, 1, 0, 0, 0, 2])
                .ends_with("VC-info-length: 8 [tlv length 0 < 4] (invalid)")
        );
    }

    #[test]
    fn undecoded_messages_are_dumped() {
        let mut data = pdu(&msg(LDP_MSG_LABEL_REQUEST, &[0xaa, 0xbb]));
        let header = "\n\t  Label Request Message (0x0401), length: 6, Message ID: 0x11223344, Flags: [ignore if unknown]";
        assert!(print(&data, 1).ends_with(&format!("{header}\n\t  0x0000:  aabb")));
        // With -vv the dump takes 4 bytes past the message.
        data.extend_from_slice(&[1, 2, 3, 4]);
        assert!(print(&data, 2).ends_with(&format!("{header}\n\t  0x0000:  aabb 0102 0304")));
        // Unknown TLVs are dumped only up to -v.
        let unknown = tlv(0x0701, &[0x40, 0, 0, 0]);
        assert!(hello_tlvs(&unknown).ends_with("if unknown]\n\t      0x0000:  4000 0000"));
        let mut data = pdu(&msg(LDP_MSG_HELLO, &unknown));
        data.extend_from_slice(&[1, 2, 3, 4]);
        assert!(
            print(&data, 2).ends_with("if unknown]\n\t  0x0000:  0701 0004 4000 0000 0102 0304")
        );
    }

    #[test]
    fn damaged_pdus_end_with_the_marker() {
        let mut tlvs = tlv(LDP_TLV_COMMON_SESSION, &[0; 14]);
        tlvs.extend(tlv(LDP_TLV_IPV6_TRANSPORT_ADDR, &[0; 16]));
        let data = pdu(&msg(LDP_MSG_INIT, &tlvs));
        for end in 19..data.len() {
            let text = print_len(&data[..end], 0xffff, 1);
            assert!(text.ends_with(" [|ldp]"), "{end}: {text}");
        }
        for end in 0..data.len() {
            for vflag in 0..3 {
                print_len(&data[..end], 0xffff, vflag);
            }
        }
    }
}
