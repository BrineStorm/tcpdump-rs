// This module implements decoding of OpenFlow protocol version 1.0 (wire
// protocol 0x01). The decoder implements terse (default), detailed (-v) and
// full (-vv) output formats and, as much as each format implies, detects and
// tries to work around sizing anomalies inside the messages. The decoder marks
// up bogus values of selected message fields and decodes partially captured
// messages up to the snapshot end. It is based on the specification below:
//
// [OF10] https://www.opennetworking.org/wp-content/uploads/2013/04/openflow-spec-v1.0.0.pdf
//
// Most functions in this file take the following arguments:
// * cp -- the pointer to the first octet to decode
// * len -- the declared length of the structure to decode
// The convention is that a printer function returns iff the given structure is
// completely within the packet buffer; otherwise it processes the part that is
// within the buffer, sooner of later takes the "truncated packet" shortcut via
// longjmp() and never returns. With that in mind, the function may return
// without printing the structure completely if it is invalid or the ndo_vflag
// value is not high enough. This way the calling function can try to decode
// the next data item.
//
// Decoding of Ethernet frames nested in OFPT_PACKET_IN and OFPT_PACKET_OUT
// messages is done only when the verbosity level set by command-line argument
// is "-vvv" or higher. In that case the verbosity level is temporarily
// decremented by 3 during the nested frame decoding. For example, running
// tcpdump with "-vvvv" will do full decoding of OpenFlow and "-v" decoding of
// the nested frames.
//
// Partial decoding of Big Switch Networks vendor extensions is done after the
// oftest (OpenFlow Testing Framework) and Loxigen (library generator) source
// code.
//
//
// Copyright (c) 2013 The TCPDUMP project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! OpenFlow 1.0 printer, after print-openflow-1.0.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{after, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Cmp, Invalid, Netdissect, PrintResult, nd_icheckmsg_u, nd_print};
use crate::oui::OUI_BSN;
use crate::print::not_implemented;
use crate::print_openflow::{
    Decoder, MsgTypeInfo, Req, name_or, of_data_print, of_vendor_name, skip_invalid,
};
use crate::util_print::nd_printn_get;

/// print-openflow-1.0.c, the last message type.
const OFPT_MAX: u8 = 0x15;

const OF_SWITCH_CONFIG_FIXLEN: u32 = 4;
const OF_FEATURES_REPLY_MINLEN: u32 = 24;
const OF_PORT_STATUS_FIXLEN: u32 = 56;
const OF_PORT_MOD_FIXLEN: u32 = 24;
/// With the two octets of padding that the message lacks.
const OF_PACKET_IN_MINLEN: u32 = 12;
const OF_PACKET_OUT_MINLEN: u32 = 8;
const OF_FLOW_MOD_MINLEN: u32 = 64;
const OF_FLOW_REMOVED_FIXLEN: u32 = 80;
const OF_ERROR_MSG_MINLEN: u32 = 4;
const OF_STATS_REQUEST_MINLEN: u32 = 4;
const OF_STATS_REPLY_MINLEN: u32 = 4;
const OF_VENDOR_MINLEN: u32 = 4;
const OF_QUEUE_GET_CONFIG_REQUEST_FIXLEN: u32 = 4;
const OF_QUEUE_GET_CONFIG_REPLY_MINLEN: u32 = 8;
const BSN_SET_IP_MASK: u32 = 0;
const BSN_GET_IP_MASK_REQUEST: u32 = 1;
const BSN_GET_IP_MASK_REPLY: u32 = 2;
const BSN_SET_MIRRORING: u32 = 3;
const BSN_GET_MIRRORING_REQUEST: u32 = 4;
const BSN_GET_MIRRORING_REPLY: u32 = 5;
const BSN_SHELL_COMMAND: u32 = 6;
const BSN_SHELL_OUTPUT: u32 = 7;
const BSN_SHELL_STATUS: u32 = 8;
const BSN_GET_INTERFACES_REQUEST: u32 = 9;
const BSN_GET_INTERFACES_REPLY: u32 = 10;
const BSN_SET_PKTIN_SUPPRESSION_REQUEST: u32 = 11;
const BSN_SET_L2_TABLE_REQUEST: u32 = 12;
const BSN_GET_L2_TABLE_REQUEST: u32 = 13;
const BSN_GET_L2_TABLE_REPLY: u32 = 14;
const BSN_VIRTUAL_PORT_CREATE_REQUEST: u32 = 15;
const BSN_VIRTUAL_PORT_CREATE_REPLY: u32 = 16;
const BSN_VIRTUAL_PORT_REMOVE_REQUEST: u32 = 17;
const BSN_BW_ENABLE_SET_REQUEST: u32 = 18;
const BSN_BW_ENABLE_GET_REQUEST: u32 = 19;
const BSN_BW_ENABLE_GET_REPLY: u32 = 20;
const BSN_BW_CLEAR_DATA_REQUEST: u32 = 21;
const BSN_BW_CLEAR_DATA_REPLY: u32 = 22;
const BSN_BW_ENABLE_SET_REPLY: u32 = 23;
const BSN_SET_L2_TABLE_REPLY: u32 = 24;
const BSN_SET_PKTIN_SUPPRESSION_REPLY: u32 = 25;
const BSN_VIRTUAL_PORT_REMOVE_REPLY: u32 = 26;
const BSN_HYBRID_GET_REQUEST: u32 = 27;
const BSN_HYBRID_GET_REPLY: u32 = 28;
const BSN_PDU_TX_REQUEST: u32 = 31;
const BSN_PDU_TX_REPLY: u32 = 32;
const BSN_PDU_RX_REQUEST: u32 = 33;
const BSN_PDU_RX_REPLY: u32 = 34;
const BSN_PDU_RX_TIMEOUT: u32 = 35;

/// print-openflow-1.0.c, bsn_subtype_str.
const BSN_SUBTYPE_STR: &[(u32, &str)] = &[
    (BSN_SET_IP_MASK, "SET_IP_MASK"),
    (BSN_GET_IP_MASK_REQUEST, "GET_IP_MASK_REQUEST"),
    (BSN_GET_IP_MASK_REPLY, "GET_IP_MASK_REPLY"),
    (BSN_SET_MIRRORING, "SET_MIRRORING"),
    (BSN_GET_MIRRORING_REQUEST, "GET_MIRRORING_REQUEST"),
    (BSN_GET_MIRRORING_REPLY, "GET_MIRRORING_REPLY"),
    (BSN_SHELL_COMMAND, "SHELL_COMMAND"),
    (BSN_SHELL_OUTPUT, "SHELL_OUTPUT"),
    (BSN_SHELL_STATUS, "SHELL_STATUS"),
    (BSN_GET_INTERFACES_REQUEST, "GET_INTERFACES_REQUEST"),
    (BSN_GET_INTERFACES_REPLY, "GET_INTERFACES_REPLY"),
    (
        BSN_SET_PKTIN_SUPPRESSION_REQUEST,
        "SET_PKTIN_SUPPRESSION_REQUEST",
    ),
    (BSN_SET_L2_TABLE_REQUEST, "SET_L2_TABLE_REQUEST"),
    (BSN_GET_L2_TABLE_REQUEST, "GET_L2_TABLE_REQUEST"),
    (BSN_GET_L2_TABLE_REPLY, "GET_L2_TABLE_REPLY"),
    (
        BSN_VIRTUAL_PORT_CREATE_REQUEST,
        "VIRTUAL_PORT_CREATE_REQUEST",
    ),
    (BSN_VIRTUAL_PORT_CREATE_REPLY, "VIRTUAL_PORT_CREATE_REPLY"),
    (
        BSN_VIRTUAL_PORT_REMOVE_REQUEST,
        "VIRTUAL_PORT_REMOVE_REQUEST",
    ),
    (BSN_BW_ENABLE_SET_REQUEST, "BW_ENABLE_SET_REQUEST"),
    (BSN_BW_ENABLE_GET_REQUEST, "BW_ENABLE_GET_REQUEST"),
    (BSN_BW_ENABLE_GET_REPLY, "BW_ENABLE_GET_REPLY"),
    (BSN_BW_CLEAR_DATA_REQUEST, "BW_CLEAR_DATA_REQUEST"),
    (BSN_BW_CLEAR_DATA_REPLY, "BW_CLEAR_DATA_REPLY"),
    (BSN_BW_ENABLE_SET_REPLY, "BW_ENABLE_SET_REPLY"),
    (BSN_SET_L2_TABLE_REPLY, "SET_L2_TABLE_REPLY"),
    (
        BSN_SET_PKTIN_SUPPRESSION_REPLY,
        "SET_PKTIN_SUPPRESSION_REPLY",
    ),
    (BSN_VIRTUAL_PORT_REMOVE_REPLY, "VIRTUAL_PORT_REMOVE_REPLY"),
    (BSN_HYBRID_GET_REQUEST, "HYBRID_GET_REQUEST"),
    (BSN_HYBRID_GET_REPLY, "HYBRID_GET_REPLY"),
    (BSN_PDU_TX_REQUEST, "PDU_TX_REQUEST"),
    (BSN_PDU_TX_REPLY, "PDU_TX_REPLY"),
    (BSN_PDU_RX_REQUEST, "PDU_RX_REQUEST"),
    (BSN_PDU_RX_REPLY, "PDU_RX_REPLY"),
    (BSN_PDU_RX_TIMEOUT, "PDU_RX_TIMEOUT"),
];

/// print-openflow-1.0.c, bsn_onoff_str.
const BSN_ONOFF_STR: &[(u32, &str)] = &[(0, "OFF"), (1, "ON")];

/// Prints a message of the Big Switch Networks extension.
/// print-openflow-1.0.c, of10_bsn_message_print.
fn of10_bsn_message_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t")?;
    skip_invalid(ndo, cp, len, |ndo| bsn_message(ndo, cp, len))
}

/// of10_bsn_message_print up to its label `invalid`.
fn bsn_message(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<(), Invalid> {
    nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 4)?;
    let subtype = get_be_u32(cp, 0)?;
    let (cp, len) = (after(cp, 4), len - 4);
    let name = name_or(BSN_SUBTYPE_STR, subtype, |v| format!("unknown (0x{v:08x})"));
    nd_print!(ndo, " subtype {name}")?;
    match subtype {
        BSN_GET_IP_MASK_REQUEST => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 8)?;
            nd_print!(ndo, ", index {}", get_u8(cp, 0)?)?;
            // pad, the last field
            tcheck_len(cp, 1, 7)?;
        }
        BSN_SET_IP_MASK | BSN_GET_IP_MASK_REPLY => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 8)?;
            nd_print!(ndo, ", index {}", get_u8(cp, 0)?)?;
            // 3 octets of pad
            nd_print!(ndo, ", mask {}", get_ipaddr_string(ndo, cp, 4)?)?;
        }
        BSN_SET_MIRRORING | BSN_GET_MIRRORING_REQUEST | BSN_GET_MIRRORING_REPLY => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 4)?;
            let report = u32::from(get_u8(cp, 0)?);
            let report = name_or(BSN_ONOFF_STR, report, |v| format!("bogus ({v})"));
            nd_print!(ndo, ", report_mirror_ports {report}")?;
            // pad, the last field
            tcheck_len(cp, 1, 3)?;
        }
        BSN_GET_INTERFACES_REQUEST
        | BSN_GET_L2_TABLE_REQUEST
        | BSN_BW_ENABLE_GET_REQUEST
        | BSN_BW_CLEAR_DATA_REQUEST
        | BSN_HYBRID_GET_REQUEST => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 0)?;
        }
        BSN_VIRTUAL_PORT_REMOVE_REQUEST => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 4)?;
            nd_print!(ndo, ", vport_no {}", get_be_u32(cp, 0)?)?;
        }
        BSN_SHELL_COMMAND => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 4)?;
            nd_print!(ndo, ", service {}", get_be_u32(cp, 0)?)?;
            nd_print!(ndo, ", data '")?;
            nd_printn_get(ndo, cp, 4, len - 4)?;
            nd_print!(ndo, "'")?;
        }
        BSN_SHELL_OUTPUT => {
            nd_print!(ndo, ", data '")?;
            nd_printn_get(ndo, cp, 0, len)?;
            nd_print!(ndo, "'")?;
        }
        BSN_SHELL_STATUS => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 4)?;
            nd_print!(ndo, ", status 0x{:08x}", get_be_u32(cp, 0)?)?;
        }
        _ => tcheck_len(cp, 0, len as usize)?,
    }
    Ok(())
}

/// [OF10] Section 5.5.4. print-openflow-1.0.c, of10_vendor_message_print.
fn of10_vendor_message_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let vendor = get_be_u32(cp, 0)?;
    nd_print!(ndo, ", vendor 0x{vendor:08x} ({})", of_vendor_name(vendor))?;
    let decoder: Decoder = if vendor == OUI_BSN {
        of10_bsn_message_print
    } else {
        of_data_print
    };
    // The type of the message requires at least the vendor.
    decoder(ndo, after(cp, 4), len.saturating_sub(4))
}

/// Defines printers of message bodies that the port does not have yet.
macro_rules! not_yet {
    ($($name:ident),* $(,)?) => {
        $(
            fn $name(ndo: &mut Netdissect, _cp: &[u8], _len: u32) -> PrintResult {
                not_implemented(ndo, stringify!($name))
            }
        )*
    };
}

not_yet!(
    of10_error_print,
    of10_features_reply_print,
    of10_switch_config_msg_print,
    of10_packet_in_print,
    of10_flow_removed_print,
    of10_port_status_print,
    of10_packet_out_print,
    of10_flow_mod_print,
    of10_port_mod_print,
    of10_stats_request_print,
    of10_stats_reply_print,
    of10_queue_get_config_request_print,
    of10_queue_get_config_reply_print,
);

/// A row of the table of message types.
const fn msg(name: &'static str, decoder: Option<Decoder>, req: Req) -> MsgTypeInfo {
    MsgTypeInfo { name, decoder, req }
}

/// print-openflow-1.0.c, of10_msgtypeinfo, indexed by the message type.
/// The comments name the sections of [OF10].
const OF10_MSGTYPEINFO: [MsgTypeInfo; OFPT_MAX as usize + 1] = [
    // 5.5.1, variable-size data.
    msg("HELLO", Some(of_data_print), Req::MinLen(0)),
    // 5.4.4, a fixed-size body and variable-size data.
    msg(
        "ERROR",
        Some(of10_error_print),
        Req::MinLen(OF_ERROR_MSG_MINLEN),
    ),
    // 5.5.2 and 5.5.3, variable-size data.
    msg("ECHO_REQUEST", Some(of_data_print), Req::MinLen(0)),
    msg("ECHO_REPLY", Some(of_data_print), Req::MinLen(0)),
    // 5.5.4, a fixed-size body and variable-size data.
    msg(
        "VENDOR",
        Some(of10_vendor_message_print),
        Req::MinLen(OF_VENDOR_MINLEN),
    ),
    // 5.3.1, a fixed-size body and a list of ports.
    msg("FEATURES_REQUEST", None, Req::FixLen(0)),
    msg(
        "FEATURES_REPLY",
        Some(of10_features_reply_print),
        Req::MinLen(OF_FEATURES_REPLY_MINLEN),
    ),
    // 5.3.2
    msg("GET_CONFIG_REQUEST", None, Req::FixLen(0)),
    msg(
        "GET_CONFIG_REPLY",
        Some(of10_switch_config_msg_print),
        Req::FixLen(OF_SWITCH_CONFIG_FIXLEN),
    ),
    msg(
        "SET_CONFIG",
        Some(of10_switch_config_msg_print),
        Req::FixLen(OF_SWITCH_CONFIG_FIXLEN),
    ),
    // 5.4.1, a fixed-size body and variable-size data. The minimum of the
    // original leaves out two octets of padding.
    msg(
        "PACKET_IN",
        Some(of10_packet_in_print),
        Req::MinLen(OF_PACKET_IN_MINLEN - 2),
    ),
    // 5.4.2
    msg(
        "FLOW_REMOVED",
        Some(of10_flow_removed_print),
        Req::FixLen(OF_FLOW_REMOVED_FIXLEN),
    ),
    // 5.4.3
    msg(
        "PORT_STATUS",
        Some(of10_port_status_print),
        Req::FixLen(OF_PORT_STATUS_FIXLEN),
    ),
    // 5.3.6, a fixed-size body, actions and variable-size data.
    msg(
        "PACKET_OUT",
        Some(of10_packet_out_print),
        Req::MinLen(OF_PACKET_OUT_MINLEN),
    ),
    // 5.3.3, a fixed-size body and actions.
    msg(
        "FLOW_MOD",
        Some(of10_flow_mod_print),
        Req::MinLen(OF_FLOW_MOD_MINLEN),
    ),
    // 5.3.3
    msg(
        "PORT_MOD",
        Some(of10_port_mod_print),
        Req::FixLen(OF_PORT_MOD_FIXLEN),
    ),
    // 5.3.5, a fixed-size body and a body of the statistics type.
    msg(
        "STATS_REQUEST",
        Some(of10_stats_request_print),
        Req::MinLen(OF_STATS_REQUEST_MINLEN),
    ),
    msg(
        "STATS_REPLY",
        Some(of10_stats_reply_print),
        Req::MinLen(OF_STATS_REPLY_MINLEN),
    ),
    // 5.3.7
    msg("BARRIER_REQUEST", None, Req::FixLen(0)),
    msg("BARRIER_REPLY", None, Req::FixLen(0)),
    // 5.3.4, the reply has a fixed-size body and a list of queues.
    msg(
        "QUEUE_GET_CONFIG_REQUEST",
        Some(of10_queue_get_config_request_print),
        Req::FixLen(OF_QUEUE_GET_CONFIG_REQUEST_FIXLEN),
    ),
    msg(
        "QUEUE_GET_CONFIG_REPLY",
        Some(of10_queue_get_config_reply_print),
        Req::MinLen(OF_QUEUE_GET_CONFIG_REPLY_MINLEN),
    ),
];

/// The message type `msg_type` of version 1.0. print-openflow-1.0.c,
/// of10_identify_msgtype.
pub(crate) fn of10_identify_msgtype(msg_type: u8) -> Option<MsgTypeInfo> {
    OF10_MSGTYPEINFO.get(usize::from(msg_type)).copied()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::print_openflow::tests::{
        body_of, check_msgtypeinfo, message_of, print_damaged, print_with,
    };
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let header = read("openflow.h");
        let source = read("print-openflow-1.0.c");
        let defines = c_constants(&[&header, &source]);
        let constants = module_constants(include_str!("print_openflow_1_0.rs"));
        assert!(constants.len() > 40);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (name, table) in [
            ("bsn_subtype_str", BSN_SUBTYPE_STR),
            ("bsn_onoff_str", BSN_ONOFF_STR),
        ] {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
    }

    #[test]
    fn message_types_match_the_original() {
        check_msgtypeinfo(
            "print-openflow-1.0.c",
            "of10_msgtypeinfo",
            &OF10_MSGTYPEINFO,
        );
    }

    #[test]
    fn headers() {
        assert_eq!(
            print_with(&[1, 0, 0, 8, 0x95, 0xb6, 0xdc, 0x37], 8, 1),
            ": OpenFlow\n\tversion 1.0, type HELLO, length 8, xid 0x95b6dc37"
        );
        assert_eq!(
            print_with(&[1, 0x15, 0, 8, 0, 0, 0, 1], 8, 0),
            ": OpenFlow\n\tversion 1.0, type QUEUE_GET_CONFIG_REPLY, length 8, xid 0x00000001 (invalid)"
        );
        assert_eq!(
            print_with(&[1, 0x16, 0, 8, 0, 0, 0, 1], 8, 0),
            ": OpenFlow\n\tversion 1.0, type unknown (0x16), length 8, xid 0x00000001"
        );
    }

    /// The output of a message of version 1.0 after its header.
    fn body_with(name: &str, body: &[u8], vflag: u32) -> String {
        body_of(1, &OF10_MSGTYPEINFO, name, body, vflag)
    }

    /// The body of a VENDOR message of Big Switch Networks.
    fn bsn(subtype: u32, data: &[u8]) -> Vec<u8> {
        let mut body = OUI_BSN.to_be_bytes().to_vec();
        body.extend(subtype.to_be_bytes());
        body.extend(data);
        body
    }

    const BSN: &str = ", vendor 0x005c16c7 (Big Switch Networks)\n\t subtype ";

    #[test]
    fn bsn_messages() {
        for (subtype, data, fields) in [
            (
                BSN_SET_IP_MASK,
                &[5, 0, 0, 0, 10, 0, 0, 1][..],
                "SET_IP_MASK, index 5, mask 10.0.0.1",
            ),
            (
                BSN_GET_IP_MASK_REQUEST,
                &[5; 8],
                "GET_IP_MASK_REQUEST, index 5",
            ),
            (
                BSN_SET_MIRRORING,
                &[1, 0, 0, 0],
                "SET_MIRRORING, report_mirror_ports ON",
            ),
            (
                BSN_GET_MIRRORING_REPLY,
                &[2, 0, 0, 0],
                "GET_MIRRORING_REPLY, report_mirror_ports bogus (2)",
            ),
            (BSN_HYBRID_GET_REQUEST, &[], "HYBRID_GET_REQUEST"),
            (
                BSN_VIRTUAL_PORT_REMOVE_REQUEST,
                &[0, 0, 1, 0],
                "VIRTUAL_PORT_REMOVE_REQUEST, vport_no 256",
            ),
            (
                BSN_SHELL_COMMAND,
                &[0, 0, 0, 2, b'h', b'i'],
                "SHELL_COMMAND, service 2, data 'hi'",
            ),
            (
                BSN_SHELL_OUTPUT,
                &[b'o', b'k', 1],
                "SHELL_OUTPUT, data 'ok^A'",
            ),
            (
                BSN_SHELL_STATUS,
                &[0xff, 0xff, 0xff, 0xfe],
                "SHELL_STATUS, status 0xfffffffe",
            ),
            (BSN_PDU_RX_TIMEOUT, &[1, 2], "PDU_RX_TIMEOUT"),
            (0x63, &[], "unknown (0x00000063)"),
        ] {
            assert_eq!(
                body_with("VENDOR", &bsn(subtype, data), 1),
                format!("{BSN}{fields}")
            );
        }
    }

    #[test]
    fn invalid_bsn_messages() {
        let mut short = OUI_BSN.to_be_bytes().to_vec();
        short.extend([0, 0]);
        assert_eq!(
            body_with("VENDOR", &short, 1),
            ", vendor 0x005c16c7 (Big Switch Networks)\n\t [len 2 < 4] (invalid)"
        );
        for (subtype, data, fields) in [
            (
                BSN_GET_IP_MASK_REQUEST,
                &[5; 4][..],
                "GET_IP_MASK_REQUEST [len 4 != 8]",
            ),
            (
                BSN_GET_MIRRORING_REQUEST,
                &[0; 5],
                "GET_MIRRORING_REQUEST [len 5 != 4]",
            ),
            (
                BSN_GET_L2_TABLE_REQUEST,
                &[0],
                "GET_L2_TABLE_REQUEST [len 1 != 0]",
            ),
            (BSN_SHELL_COMMAND, &[0; 3], "SHELL_COMMAND [len 3 < 4]"),
        ] {
            assert_eq!(
                body_with("VENDOR", &bsn(subtype, data), 1),
                format!("{BSN}{fields} (invalid)")
            );
        }
    }

    #[test]
    fn cut_bsn_messages() {
        // A vendor message without its last octet.
        let cut = |body: Vec<u8>| {
            let data = message_of(1, &OF10_MSGTYPEINFO, "VENDOR", &body);
            let full = u32::try_from(data.len()).expect("short");
            print_with(&data[..data.len() - 1], full, 1)
        };
        // The data of a shell command stops at the cut like the original.
        let out = cut(bsn(BSN_SHELL_COMMAND, b"\0\0\0\0abc"));
        assert!(
            out.ends_with("SHELL_COMMAND, service 0, data 'ab [|openflow]"),
            "{out}"
        );
        // The original checks that invalid data is there.
        let out = cut(bsn(BSN_SHELL_STATUS, &[0; 6]));
        assert!(
            out.ends_with("SHELL_STATUS [len 6 != 4] (invalid) [|openflow]"),
            "{out}"
        );
    }

    #[test]
    fn other_vendors() {
        assert_eq!(
            body_with("VENDOR", &[0, 0xaa, 0xbb, 0xcc, 1, 2], 1),
            ", vendor 0x00aabbcc (unknown)\n\t data (2 octets)"
        );
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let bodies = [
            ("VENDOR", bsn(BSN_SET_IP_MASK, &[5, 0, 0, 0, 10, 0, 0, 1])),
            ("VENDOR", bsn(BSN_SHELL_COMMAND, &[0, 0, 0, 2, b'h', b'i'])),
            ("VENDOR", vec![0, 0xaa, 0xbb, 0xcc, 1, 2]),
        ];
        print_damaged(&bodies.map(|(name, body)| message_of(1, &OF10_MSGTYPEINFO, name, &body)));
    }
}
