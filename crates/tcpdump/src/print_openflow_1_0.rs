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

use crate::netdissect::{Netdissect, PrintResult};
use crate::print::not_implemented;
use crate::print_openflow::{Decoder, MsgTypeInfo, Req, of_data_print};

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
    of10_vendor_message_print,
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
    use crate::print_openflow::tests::{check_msgtypeinfo, print_with};
    use crate::upstream_test::{c_constants, module_constants, read};

    #[test]
    fn constants_match_the_original() {
        let header = read("openflow.h");
        let source = read("print-openflow-1.0.c");
        let defines = c_constants(&[&header, &source]);
        let constants = module_constants(include_str!("print_openflow_1_0.rs"));
        assert_eq!(constants.len(), 15);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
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
}
