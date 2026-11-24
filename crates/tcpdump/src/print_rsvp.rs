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
// Original code by Hannes Gredler (hannes@gredler.at)

//! Resource ReSerVation Protocol, RSVP, RFC 2205. print-rsvp.c.
//!
//! A failed ND_TCHECK goes to the label `trunc`, which marks the cut and
//! returns normally, so the dump of `-x` leaves out the link-layer header.
//! A failed read ends the packet with `Stop::Truncated`.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::af::{AF_VALUES, AFNUM_INET, AFNUM_INET6, AFNUM_NSAP};
use crate::extract::{get_be_u16, get_be_u24, get_be_u32, get_u8, tcheck_len};
use crate::gmpls::{GMPLS_ENCODING_VALUES, GMPLS_PAYLOAD_VALUES, GMPLS_SWITCH_CAP_VALUES};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_ether::ETHERTYPE_VALUES;
use crate::signature::{SIGNATURE_CHECK_VALUES, clear_field, signature_verify};
use crate::util_print::{
    bittok2str_or, fn_print_char, nd_print_invalid, nd_print_trunc, print_unknown_data,
    printf_alt_hex, printf_g, tok2str, tok2str_or_else,
};

/// `sizeof(struct rsvp_common_header)`.
const COMMON_HEADER_LEN: u16 = 8;
/// `sizeof(struct rsvp_object_header)`.
const OBJECT_HEADER_LEN: u32 = 4;

const RSVP_VERSION: u8 = 1;

const RSVP_MSGTYPE_PATH: u8 = 1;
const RSVP_MSGTYPE_RESV: u8 = 2;
const RSVP_MSGTYPE_PATHERR: u8 = 3;
const RSVP_MSGTYPE_RESVERR: u8 = 4;
const RSVP_MSGTYPE_PATHTEAR: u8 = 5;
const RSVP_MSGTYPE_RESVTEAR: u8 = 6;
const RSVP_MSGTYPE_RESVCONF: u8 = 7;
const RSVP_MSGTYPE_BUNDLE: u8 = 12;
const RSVP_MSGTYPE_ACK: u8 = 13;
const RSVP_MSGTYPE_HELLO_OLD: u8 = 14;
const RSVP_MSGTYPE_SREFRESH: u8 = 15;
const RSVP_MSGTYPE_HELLO: u8 = 20;

/// print-rsvp.c, rsvp_msg_type_values.
const RSVP_MSG_TYPE_VALUES: &[(u8, &str)] = &[
    (RSVP_MSGTYPE_PATH, "Path"),
    (RSVP_MSGTYPE_RESV, "Resv"),
    (RSVP_MSGTYPE_PATHERR, "PathErr"),
    (RSVP_MSGTYPE_RESVERR, "ResvErr"),
    (RSVP_MSGTYPE_PATHTEAR, "PathTear"),
    (RSVP_MSGTYPE_RESVTEAR, "ResvTear"),
    (RSVP_MSGTYPE_RESVCONF, "ResvConf"),
    (RSVP_MSGTYPE_BUNDLE, "Bundle"),
    (RSVP_MSGTYPE_ACK, "Acknowledgement"),
    (RSVP_MSGTYPE_HELLO_OLD, "Hello (Old)"),
    (RSVP_MSGTYPE_SREFRESH, "Refresh"),
    (RSVP_MSGTYPE_HELLO, "Hello"),
];

/// RFC 2961. print-rsvp.c, rsvp_header_flag_values.
const RSVP_HEADER_FLAG_VALUES: &[(u8, &str)] = &[(0x01, "Refresh reduction capable")];

/// print-rsvp.c, rsvp_obj_capability_flag_values.
const RSVP_OBJ_CAPABILITY_FLAG_VALUES: &[(u32, &str)] = &[
    (0x0004, "RecoveryPath Transmit Enabled"),
    (0x0002, "RecoveryPath Desired"),
    (0x0001, "RecoveryPath Srefresh Capable"),
];

const RSVP_OBJ_SESSION: u8 = 1;
const RSVP_OBJ_RSVP_HOP: u8 = 3;
const RSVP_OBJ_INTEGRITY: u8 = 4;
const RSVP_OBJ_TIME_VALUES: u8 = 5;
const RSVP_OBJ_ERROR_SPEC: u8 = 6;
const RSVP_OBJ_SCOPE: u8 = 7;
const RSVP_OBJ_STYLE: u8 = 8;
const RSVP_OBJ_FLOWSPEC: u8 = 9;
const RSVP_OBJ_FILTERSPEC: u8 = 10;
const RSVP_OBJ_SENDER_TEMPLATE: u8 = 11;
const RSVP_OBJ_SENDER_TSPEC: u8 = 12;
const RSVP_OBJ_ADSPEC: u8 = 13;
const RSVP_OBJ_POLICY_DATA: u8 = 14;
const RSVP_OBJ_CONFIRM: u8 = 15;
const RSVP_OBJ_LABEL: u8 = 16;
const RSVP_OBJ_LABEL_REQ: u8 = 19;
const RSVP_OBJ_ERO: u8 = 20;
const RSVP_OBJ_RRO: u8 = 21;
const RSVP_OBJ_HELLO: u8 = 22;
const RSVP_OBJ_MESSAGE_ID: u8 = 23;
const RSVP_OBJ_MESSAGE_ID_ACK: u8 = 24;
const RSVP_OBJ_MESSAGE_ID_LIST: u8 = 25;
const RSVP_OBJ_RECOVERY_LABEL: u8 = 34;
const RSVP_OBJ_UPSTREAM_LABEL: u8 = 35;
const RSVP_OBJ_LABEL_SET: u8 = 36;
const RSVP_OBJ_PROTECTION: u8 = 37;
const RSVP_OBJ_S2L: u8 = 50;
const RSVP_OBJ_DETOUR: u8 = 63;
const RSVP_OBJ_CLASSTYPE: u8 = 66;
const RSVP_OBJ_CLASSTYPE_OLD: u8 = 125;
const RSVP_OBJ_SUGGESTED_LABEL: u8 = 129;
const RSVP_OBJ_ACCEPT_LABEL_SET: u8 = 130;
const RSVP_OBJ_RESTART_CAPABILITY: u8 = 131;
const RSVP_OBJ_CAPABILITY: u8 = 134;
const RSVP_OBJ_NOTIFY_REQ: u8 = 195;
const RSVP_OBJ_ADMIN_STATUS: u8 = 196;
const RSVP_OBJ_PROPERTIES: u8 = 204;
const RSVP_OBJ_FASTREROUTE: u8 = 205;
const RSVP_OBJ_SESSION_ATTRIBUTE: u8 = 207;
const RSVP_OBJ_GENERALIZED_UNI: u8 = 229;
const RSVP_OBJ_CALL_ID: u8 = 230;
const RSVP_OBJ_CALL_OPS: u8 = 236;

/// print-rsvp.c, rsvp_obj_values.
const RSVP_OBJ_VALUES: &[(u8, &str)] = &[
    (RSVP_OBJ_SESSION, "Session"),
    (RSVP_OBJ_RSVP_HOP, "RSVP Hop"),
    (RSVP_OBJ_INTEGRITY, "Integrity"),
    (RSVP_OBJ_TIME_VALUES, "Time Values"),
    (RSVP_OBJ_ERROR_SPEC, "Error Spec"),
    (RSVP_OBJ_SCOPE, "Scope"),
    (RSVP_OBJ_STYLE, "Style"),
    (RSVP_OBJ_FLOWSPEC, "Flowspec"),
    (RSVP_OBJ_FILTERSPEC, "FilterSpec"),
    (RSVP_OBJ_SENDER_TEMPLATE, "Sender Template"),
    (RSVP_OBJ_SENDER_TSPEC, "Sender TSpec"),
    (RSVP_OBJ_ADSPEC, "Adspec"),
    (RSVP_OBJ_POLICY_DATA, "Policy Data"),
    (RSVP_OBJ_CONFIRM, "Confirm"),
    (RSVP_OBJ_LABEL, "Label"),
    (RSVP_OBJ_LABEL_REQ, "Label Request"),
    (RSVP_OBJ_ERO, "ERO"),
    (RSVP_OBJ_RRO, "RRO"),
    (RSVP_OBJ_HELLO, "Hello"),
    (RSVP_OBJ_MESSAGE_ID, "Message ID"),
    (RSVP_OBJ_MESSAGE_ID_ACK, "Message ID Ack"),
    (RSVP_OBJ_MESSAGE_ID_LIST, "Message ID List"),
    (RSVP_OBJ_RECOVERY_LABEL, "Recovery Label"),
    (RSVP_OBJ_UPSTREAM_LABEL, "Upstream Label"),
    (RSVP_OBJ_LABEL_SET, "Label Set"),
    (RSVP_OBJ_ACCEPT_LABEL_SET, "Acceptable Label Set"),
    (RSVP_OBJ_DETOUR, "Detour"),
    (RSVP_OBJ_CLASSTYPE, "Class Type"),
    (RSVP_OBJ_CLASSTYPE_OLD, "Class Type (old)"),
    (RSVP_OBJ_SUGGESTED_LABEL, "Suggested Label"),
    (RSVP_OBJ_PROPERTIES, "Properties"),
    (RSVP_OBJ_FASTREROUTE, "Fast Re-Route"),
    (RSVP_OBJ_SESSION_ATTRIBUTE, "Session Attribute"),
    (RSVP_OBJ_GENERALIZED_UNI, "Generalized UNI"),
    (RSVP_OBJ_CALL_ID, "Call-ID"),
    (RSVP_OBJ_CALL_OPS, "Call Capability"),
    (RSVP_OBJ_RESTART_CAPABILITY, "Restart Capability"),
    (RSVP_OBJ_CAPABILITY, "Capability"),
    (RSVP_OBJ_NOTIFY_REQ, "Notify Request"),
    (RSVP_OBJ_PROTECTION, "Protection"),
    (RSVP_OBJ_ADMIN_STATUS, "Administrative Status"),
    (RSVP_OBJ_S2L, "Sub-LSP to LSP"),
];

const RSVP_CTYPE_IPV4: u8 = 1;
const RSVP_CTYPE_IPV6: u8 = 2;
const RSVP_CTYPE_TUNNEL_IPV4: u8 = 7;
const RSVP_CTYPE_TUNNEL_IPV6: u8 = 8;
const RSVP_CTYPE_UNI_IPV4: u8 = 11;
const RSVP_CTYPE_1: u8 = 1;
const RSVP_CTYPE_2: u8 = 2;
const RSVP_CTYPE_3: u8 = 3;
const RSVP_CTYPE_4: u8 = 4;
const RSVP_CTYPE_12: u8 = 12;
const RSVP_CTYPE_13: u8 = 13;
const RSVP_CTYPE_14: u8 = 14;

/// The key of a class type in `RSVP_CTYPE_VALUES`, since the numbers of
/// the class types repeat between the objects.
const fn ctype_key(class_num: u8, ctype: u8) -> u16 {
    (class_num as u16) << 8 | ctype as u16
}

/// print-rsvp.c, rsvp_ctype_values.
const RSVP_CTYPE_VALUES: &[(u16, &str)] = &[
    (ctype_key(RSVP_OBJ_RSVP_HOP, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_RSVP_HOP, RSVP_CTYPE_IPV6), "IPv6"),
    (
        ctype_key(RSVP_OBJ_RSVP_HOP, RSVP_CTYPE_3),
        "IPv4 plus opt. TLVs",
    ),
    (
        ctype_key(RSVP_OBJ_RSVP_HOP, RSVP_CTYPE_4),
        "IPv6 plus opt. TLVs",
    ),
    (ctype_key(RSVP_OBJ_NOTIFY_REQ, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_NOTIFY_REQ, RSVP_CTYPE_IPV6), "IPv6"),
    (ctype_key(RSVP_OBJ_CONFIRM, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_CONFIRM, RSVP_CTYPE_IPV6), "IPv6"),
    (ctype_key(RSVP_OBJ_TIME_VALUES, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_FLOWSPEC, RSVP_CTYPE_1), "obsolete"),
    (ctype_key(RSVP_OBJ_FLOWSPEC, RSVP_CTYPE_2), "IntServ"),
    (ctype_key(RSVP_OBJ_SENDER_TSPEC, RSVP_CTYPE_2), "IntServ"),
    (ctype_key(RSVP_OBJ_ADSPEC, RSVP_CTYPE_2), "IntServ"),
    (ctype_key(RSVP_OBJ_FILTERSPEC, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_FILTERSPEC, RSVP_CTYPE_IPV6), "IPv6"),
    (
        ctype_key(RSVP_OBJ_FILTERSPEC, RSVP_CTYPE_3),
        "IPv6 Flow-label",
    ),
    (
        ctype_key(RSVP_OBJ_FILTERSPEC, RSVP_CTYPE_TUNNEL_IPV4),
        "Tunnel IPv4",
    ),
    (
        ctype_key(RSVP_OBJ_FILTERSPEC, RSVP_CTYPE_12),
        "IPv4 P2MP LSP Tunnel",
    ),
    (
        ctype_key(RSVP_OBJ_FILTERSPEC, RSVP_CTYPE_13),
        "IPv6 P2MP LSP Tunnel",
    ),
    (ctype_key(RSVP_OBJ_SESSION, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_SESSION, RSVP_CTYPE_IPV6), "IPv6"),
    (
        ctype_key(RSVP_OBJ_SESSION, RSVP_CTYPE_TUNNEL_IPV4),
        "Tunnel IPv4",
    ),
    (ctype_key(RSVP_OBJ_SESSION, RSVP_CTYPE_UNI_IPV4), "UNI IPv4"),
    (
        ctype_key(RSVP_OBJ_SESSION, RSVP_CTYPE_13),
        "IPv4 P2MP LSP Tunnel",
    ),
    (
        ctype_key(RSVP_OBJ_SESSION, RSVP_CTYPE_14),
        "IPv6 P2MP LSP Tunnel",
    ),
    (ctype_key(RSVP_OBJ_SENDER_TEMPLATE, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_SENDER_TEMPLATE, RSVP_CTYPE_IPV6), "IPv6"),
    (
        ctype_key(RSVP_OBJ_SENDER_TEMPLATE, RSVP_CTYPE_TUNNEL_IPV4),
        "Tunnel IPv4",
    ),
    (
        ctype_key(RSVP_OBJ_SENDER_TEMPLATE, RSVP_CTYPE_12),
        "IPv4 P2MP LSP Tunnel",
    ),
    (
        ctype_key(RSVP_OBJ_SENDER_TEMPLATE, RSVP_CTYPE_13),
        "IPv6 P2MP LSP Tunnel",
    ),
    (ctype_key(RSVP_OBJ_MESSAGE_ID, RSVP_CTYPE_1), "1"),
    (
        ctype_key(RSVP_OBJ_MESSAGE_ID_ACK, RSVP_CTYPE_1),
        "Message id ack",
    ),
    (
        ctype_key(RSVP_OBJ_MESSAGE_ID_ACK, RSVP_CTYPE_2),
        "Message id nack",
    ),
    (ctype_key(RSVP_OBJ_MESSAGE_ID_LIST, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_STYLE, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_HELLO, RSVP_CTYPE_1), "Hello Request"),
    (ctype_key(RSVP_OBJ_HELLO, RSVP_CTYPE_2), "Hello Ack"),
    (
        ctype_key(RSVP_OBJ_LABEL_REQ, RSVP_CTYPE_1),
        "without label range",
    ),
    (
        ctype_key(RSVP_OBJ_LABEL_REQ, RSVP_CTYPE_2),
        "with ATM label range",
    ),
    (
        ctype_key(RSVP_OBJ_LABEL_REQ, RSVP_CTYPE_3),
        "with FR label range",
    ),
    (
        ctype_key(RSVP_OBJ_LABEL_REQ, RSVP_CTYPE_4),
        "Generalized Label",
    ),
    (ctype_key(RSVP_OBJ_LABEL, RSVP_CTYPE_1), "Label"),
    (ctype_key(RSVP_OBJ_LABEL, RSVP_CTYPE_2), "Generalized Label"),
    (
        ctype_key(RSVP_OBJ_LABEL, RSVP_CTYPE_3),
        "Waveband Switching",
    ),
    (ctype_key(RSVP_OBJ_SUGGESTED_LABEL, RSVP_CTYPE_1), "Label"),
    (
        ctype_key(RSVP_OBJ_SUGGESTED_LABEL, RSVP_CTYPE_2),
        "Generalized Label",
    ),
    (
        ctype_key(RSVP_OBJ_SUGGESTED_LABEL, RSVP_CTYPE_3),
        "Waveband Switching",
    ),
    (ctype_key(RSVP_OBJ_UPSTREAM_LABEL, RSVP_CTYPE_1), "Label"),
    (
        ctype_key(RSVP_OBJ_UPSTREAM_LABEL, RSVP_CTYPE_2),
        "Generalized Label",
    ),
    (
        ctype_key(RSVP_OBJ_UPSTREAM_LABEL, RSVP_CTYPE_3),
        "Waveband Switching",
    ),
    (ctype_key(RSVP_OBJ_RECOVERY_LABEL, RSVP_CTYPE_1), "Label"),
    (
        ctype_key(RSVP_OBJ_RECOVERY_LABEL, RSVP_CTYPE_2),
        "Generalized Label",
    ),
    (
        ctype_key(RSVP_OBJ_RECOVERY_LABEL, RSVP_CTYPE_3),
        "Waveband Switching",
    ),
    (ctype_key(RSVP_OBJ_ERO, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_RRO, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_ERROR_SPEC, RSVP_CTYPE_IPV4), "IPv4"),
    (ctype_key(RSVP_OBJ_ERROR_SPEC, RSVP_CTYPE_IPV6), "IPv6"),
    (
        ctype_key(RSVP_OBJ_ERROR_SPEC, RSVP_CTYPE_3),
        "IPv4 plus opt. TLVs",
    ),
    (
        ctype_key(RSVP_OBJ_ERROR_SPEC, RSVP_CTYPE_4),
        "IPv6 plus opt. TLVs",
    ),
    (ctype_key(RSVP_OBJ_RESTART_CAPABILITY, RSVP_CTYPE_1), "IPv4"),
    (ctype_key(RSVP_OBJ_CAPABILITY, RSVP_CTYPE_1), "1"),
    (
        ctype_key(RSVP_OBJ_SESSION_ATTRIBUTE, RSVP_CTYPE_TUNNEL_IPV4),
        "Tunnel IPv4",
    ),
    (
        ctype_key(RSVP_OBJ_FASTREROUTE, RSVP_CTYPE_TUNNEL_IPV4),
        "Tunnel IPv4",
    ),
    (ctype_key(RSVP_OBJ_FASTREROUTE, RSVP_CTYPE_1), "1"),
    (
        ctype_key(RSVP_OBJ_DETOUR, RSVP_CTYPE_TUNNEL_IPV4),
        "Tunnel IPv4",
    ),
    (ctype_key(RSVP_OBJ_PROPERTIES, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_ADMIN_STATUS, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_CLASSTYPE, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_CLASSTYPE_OLD, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_LABEL_SET, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_GENERALIZED_UNI, RSVP_CTYPE_1), "1"),
    (ctype_key(RSVP_OBJ_S2L, RSVP_CTYPE_IPV4), "IPv4 sub-LSP"),
    (ctype_key(RSVP_OBJ_S2L, RSVP_CTYPE_IPV6), "IPv6 sub-LSP"),
];

/// `sizeof(struct rsvp_obj_integrity_t)`. A flags byte, a reserved byte,
/// a key ID of 6 bytes, a sequence of 8 bytes and an MD5 digest.
const INTEGRITY_LEN: u32 = 32;

/// print-rsvp.c, rsvp_obj_integrity_flag_values.
const RSVP_OBJ_INTEGRITY_FLAG_VALUES: &[(u8, &str)] = &[(0x80, "Handshake")];

/// `sizeof(struct rsvp_obj_frr_t)`. Two priorities, a hop limit, flags, a
/// bandwidth and three sets of colors.
const FRR_LEN: u32 = 20;

const RSVP_OBJ_CAPABILITY_FLAGS_MASK: u32 = 0x7;

const RSVP_OBJ_XRO_RES: u8 = 0;
const RSVP_OBJ_XRO_IPV4: u8 = 1;
const RSVP_OBJ_XRO_IPV6: u8 = 2;
const RSVP_OBJ_XRO_LABEL: u8 = 3;
const RSVP_OBJ_XRO_ASN: u8 = 32;
const RSVP_OBJ_XRO_MPLS: u8 = 64;

/// print-rsvp.c, rsvp_obj_xro_values.
const RSVP_OBJ_XRO_VALUES: &[(u8, &str)] = &[
    (RSVP_OBJ_XRO_RES, "Reserved"),
    (RSVP_OBJ_XRO_IPV4, "IPv4 prefix"),
    (RSVP_OBJ_XRO_IPV6, "IPv6 prefix"),
    (RSVP_OBJ_XRO_LABEL, "Label"),
    (RSVP_OBJ_XRO_ASN, "Autonomous system number"),
    (RSVP_OBJ_XRO_MPLS, "MPLS label switched path termination"),
];

/// RFC 4090. print-rsvp.c, rsvp_obj_rro_flag_values.
const RSVP_OBJ_RRO_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Local protection available"),
    (0x02, "Local protection in use"),
    (0x04, "Bandwidth protection"),
    (0x08, "Node protection"),
];

/// RFC 3209. print-rsvp.c, rsvp_obj_rro_label_flag_values.
const RSVP_OBJ_RRO_LABEL_FLAG_VALUES: &[(u8, &str)] = &[(0x01, "Global")];

/// print-rsvp.c, rsvp_resstyle_values.
const RSVP_RESSTYLE_VALUES: &[(u32, &str)] = &[
    (17, "Wildcard Filter"),
    (10, "Fixed Filter"),
    (18, "Shared Explicit"),
];

const RSVP_OBJ_INTSERV_GUARANTEED_SERV: u8 = 2;
const RSVP_OBJ_INTSERV_CONTROLLED_LOAD: u8 = 5;

/// print-rsvp.c, rsvp_intserv_service_type_values.
const RSVP_INTSERV_SERVICE_TYPE_VALUES: &[(u8, &str)] = &[
    (1, "Default/Global Information"),
    (RSVP_OBJ_INTSERV_GUARANTEED_SERV, "Guaranteed Service"),
    (RSVP_OBJ_INTSERV_CONTROLLED_LOAD, "Controlled Load"),
];

/// print-rsvp.c, rsvp_intserv_parameter_id_values.
const RSVP_INTSERV_PARAMETER_ID_VALUES: &[(u8, &str)] = &[
    (4, "IS hop cnt"),
    (6, "Path b/w estimate"),
    (8, "Minimum path latency"),
    (10, "Composed MTU"),
    (127, "Token Bucket TSpec"),
    (130, "Guaranteed Service RSpec"),
    (133, "End-to-end composed value for C"),
    (134, "End-to-end composed value for D"),
    (135, "Since-last-reshaping point composed C"),
    (136, "Since-last-reshaping point composed D"),
];

/// print-rsvp.c, rsvp_session_attribute_flag_values.
const RSVP_SESSION_ATTRIBUTE_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Local Protection"),
    (0x02, "Label Recording"),
    (0x04, "SE Style"),
    (0x08, "Bandwidth protection"),
    (0x10, "Node protection"),
];

/// print-rsvp.c, rsvp_obj_prop_tlv_values.
const RSVP_OBJ_PROP_TLV_VALUES: &[(u8, &str)] = &[
    (0x01, "Cos"),
    (0x02, "Metric 1"),
    (0x04, "Metric 2"),
    (0x08, "CCC Status"),
    (0x10, "Path Type"),
];

const RSVP_OBJ_ERROR_SPEC_CODE_ROUTING: u8 = 24;
const RSVP_OBJ_ERROR_SPEC_CODE_NOTIFY: u8 = 25;
const RSVP_OBJ_ERROR_SPEC_CODE_DIFFSERV_TE: u8 = 28;
const RSVP_OBJ_ERROR_SPEC_CODE_DIFFSERV_TE_OLD: u8 = 125;

/// print-rsvp.c, rsvp_obj_error_code_values.
const RSVP_OBJ_ERROR_CODE_VALUES: &[(u8, &str)] = &[
    (RSVP_OBJ_ERROR_SPEC_CODE_ROUTING, "Routing Problem"),
    (RSVP_OBJ_ERROR_SPEC_CODE_NOTIFY, "Notify Error"),
    (RSVP_OBJ_ERROR_SPEC_CODE_DIFFSERV_TE, "Diffserv TE Error"),
    (
        RSVP_OBJ_ERROR_SPEC_CODE_DIFFSERV_TE_OLD,
        "Diffserv TE Error (Old)",
    ),
];

/// print-rsvp.c, rsvp_obj_error_code_routing_values.
const RSVP_OBJ_ERROR_CODE_ROUTING_VALUES: &[(u16, &str)] = &[
    (1, "Bad EXPLICIT_ROUTE object"),
    (2, "Bad strict node"),
    (3, "Bad loose node"),
    (4, "Bad initial subobject"),
    (5, "No route available toward destination"),
    (6, "Unacceptable label value"),
    (7, "RRO indicated routing loops"),
    (8, "non-RSVP-capable router in the path"),
    (9, "MPLS label allocation failure"),
    (10, "Unsupported L3PID"),
];

/// print-rsvp.c, rsvp_obj_error_code_diffserv_te_values.
const RSVP_OBJ_ERROR_CODE_DIFFSERV_TE_VALUES: &[(u16, &str)] = &[
    (1, "Unexpected CT object"),
    (2, "Unsupported CT"),
    (3, "Invalid CT value"),
    (4, "CT/setup priority do not form a configured TE-Class"),
    (5, "CT/holding priority do not form a configured TE-Class"),
    (
        6,
        "CT/setup priority and CT/holding priority do not form a configured TE-Class",
    ),
    (7, "Inconsistency between signaled PSC and signaled CT"),
    (8, "Inconsistency between signaled PHBs and signaled CT"),
];

/// RFC 3473 and RFC 3471. print-rsvp.c, rsvp_obj_admin_status_flag_values.
const RSVP_OBJ_ADMIN_STATUS_FLAG_VALUES: &[(u32, &str)] = &[
    (0x8000_0000, "Reflect"),
    (0x0000_0004, "Testing"),
    (0x0000_0002, "Admin-down"),
    (0x0000_0001, "Delete-in-progress"),
];

// The label set actions of RFC 3471.
const LABEL_SET_INCLUSIVE_LIST: u16 = 0;
const LABEL_SET_EXCLUSIVE_LIST: u16 = 1;
const LABEL_SET_INCLUSIVE_RANGE: u16 = 2;
const LABEL_SET_EXCLUSIVE_RANGE: u16 = 3;

/// print-rsvp.c, rsvp_obj_label_set_action_values.
const RSVP_OBJ_LABEL_SET_ACTION_VALUES: &[(u16, &str)] = &[
    (LABEL_SET_INCLUSIVE_LIST, "Inclusive list"),
    (LABEL_SET_EXCLUSIVE_LIST, "Exclusive list"),
    (LABEL_SET_INCLUSIVE_RANGE, "Inclusive range"),
    (LABEL_SET_EXCLUSIVE_RANGE, "Exclusive range"),
];

// The subobjects of the OIF UNI 1.0 signaling, release 2.
const RSVP_GEN_UNI_SUBOBJ_SOURCE_TNA_ADDRESS: u16 = 1;
const RSVP_GEN_UNI_SUBOBJ_DESTINATION_TNA_ADDRESS: u16 = 2;
const RSVP_GEN_UNI_SUBOBJ_DIVERSITY: u16 = 3;
const RSVP_GEN_UNI_SUBOBJ_EGRESS_LABEL: u16 = 4;
const RSVP_GEN_UNI_SUBOBJ_SERVICE_LEVEL: u16 = 5;

/// print-rsvp.c, rsvp_obj_generalized_uni_values.
const RSVP_OBJ_GENERALIZED_UNI_VALUES: &[(u16, &str)] = &[
    (RSVP_GEN_UNI_SUBOBJ_SOURCE_TNA_ADDRESS, "Source TNA address"),
    (
        RSVP_GEN_UNI_SUBOBJ_DESTINATION_TNA_ADDRESS,
        "Destination TNA address",
    ),
    (RSVP_GEN_UNI_SUBOBJ_DIVERSITY, "Diversity"),
    (RSVP_GEN_UNI_SUBOBJ_EGRESS_LABEL, "Egress label"),
    (RSVP_GEN_UNI_SUBOBJ_SERVICE_LEVEL, "Service level"),
];

/// How the body of an object ended.
enum Body {
    /// Printed.
    Done,
    /// Printed in part, and the original dumps the object in hex.
    Hexdump,
    /// An error is printed, and the message ends here.
    Failed,
    /// ND_TCHECK failed. The message ends with the mark of a cut.
    Trunc,
}

/// Prints `text` after an error and ends the message.
fn failed(ndo: &mut Netdissect, indent: &str, text: &str) -> Result<Body, Stop> {
    nd_print!(ndo, "{indent}ERROR: {text}")?;
    Ok(Body::Failed)
}

/// print-rsvp.c, the label `obj_tooshort` of rsvp_obj_print.
fn too_short(ndo: &mut Netdissect, indent: &str) -> Result<Body, Stop> {
    failed(ndo, indent, "object is too short")
}

/// print-rsvp.c, the label `invalid` of rsvp_obj_print.
fn invalid(ndo: &mut Netdissect) -> Result<Body, Stop> {
    nd_print_invalid(ndo)?;
    Ok(Body::Failed)
}

/// A number of an IEEE single precision field like `%.10g` prints it.
fn float_text(value: f32) -> String {
    printf_g(f64::from(value), 10)
}

/// The IEEE single precision number at `offset`.
fn get_be_f32(data: &[u8], offset: usize) -> Result<f32, Stop> {
    Ok(f32::from_bits(get_be_u32(data, offset)?))
}

/// The name of an ethertype with its number for an unknown one.
fn ethertype_text(value: u16) -> String {
    tok2str_or_else(ETHERTYPE_VALUES, value, |v| {
        format!("Unknown Protocol (0x{v:04x})")
    })
}

/// Prints one parameter of an integrated services object, RFC 2215, and
/// returns its length with the header, or 0 when the object ends before
/// it. print-rsvp.c, rsvp_intserv_print.
fn rsvp_intserv_print(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    obj_tlen: u32,
) -> Result<u32, Stop> {
    if obj_tlen < 4 {
        return Ok(0);
    }
    let parameter_id = get_u8(data, o)?;
    let parameter_length = u32::from(get_be_u16(data, o + 2)?) << 2;
    nd_print!(
        ndo,
        "\n\t      Parameter ID: {} ({parameter_id}), length: {parameter_length}, Flags: [0x{:02x}]",
        tok2str(RSVP_INTSERV_PARAMETER_ID_VALUES, parameter_id).unwrap_or("unknown"),
        get_u8(data, o + 1)?
    )?;
    if obj_tlen < parameter_length + 4 {
        return Ok(0);
    }
    match parameter_id {
        4 if parameter_length == 4 => {
            nd_print!(ndo, "\n\t\tIS hop count: {}", get_be_u32(data, o + 4)?)?;
        }
        6 if parameter_length == 4 => {
            let bw = get_be_f32(data, o + 4)?;
            nd_print!(
                ndo,
                "\n\t\tPath b/w estimate: {} Mbps",
                float_text(bw / 125_000.0)
            )?;
        }
        8 if parameter_length == 4 => {
            nd_print!(ndo, "\n\t\tMinimum path latency: ")?;
            match get_be_u32(data, o + 4)? {
                0xffff_ffff => nd_print!(ndo, "don't care")?,
                latency => nd_print!(ndo, "{latency}")?,
            }
        }
        10 if parameter_length == 4 => {
            nd_print!(
                ndo,
                "\n\t\tComposed MTU: {} bytes",
                get_be_u32(data, o + 4)?
            )?;
        }
        127 if parameter_length == 20 => {
            if tcheck_len(data, o + 4, 20).is_err() {
                nd_print_trunc(ndo)?;
                return Ok(0);
            }
            let rate = get_be_f32(data, o + 4)?;
            nd_print!(
                ndo,
                "\n\t\tToken Bucket Rate: {} Mbps",
                float_text(rate / 125_000.0)
            )?;
            let size = get_be_f32(data, o + 8)?;
            nd_print!(ndo, "\n\t\tToken Bucket Size: {} bytes", float_text(size))?;
            let peak = get_be_f32(data, o + 12)?;
            nd_print!(
                ndo,
                "\n\t\tPeak Data Rate: {} Mbps",
                float_text(peak / 125_000.0)
            )?;
            nd_print!(
                ndo,
                "\n\t\tMinimum Policed Unit: {} bytes",
                get_be_u32(data, o + 16)?
            )?;
            nd_print!(
                ndo,
                "\n\t\tMaximum Packet Size: {} bytes",
                get_be_u32(data, o + 20)?
            )?;
        }
        130 if parameter_length == 8 => {
            if tcheck_len(data, o + 4, 8).is_err() {
                nd_print_trunc(ndo)?;
                return Ok(0);
            }
            let rate = get_be_f32(data, o + 4)?;
            nd_print!(ndo, "\n\t\tRate: {} Mbps", float_text(rate / 125_000.0))?;
            nd_print!(ndo, "\n\t\tSlack Term: {}", get_be_u32(data, o + 8)?)?;
        }
        133..=136 if parameter_length == 4 => {
            nd_print!(ndo, "\n\t\tValue: {}", get_be_u32(data, o + 4)?)?;
        }
        4 | 6 | 8 | 10 | 127 | 130 | 133..=136 => {}
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, data, o + 4, "\n\t\t", parameter_length)?;
            }
        }
    }
    Ok(parameter_length + 4)
}

/// Prints the objects of a message from `tptr` on, `tlen` bytes, and
/// returns false when an error ends the message. print-rsvp.c,
/// rsvp_obj_print.
/// The message that the objects belong to, which an integrity object
/// signs. The pptr and plen arguments of rsvp_obj_print.
#[derive(Clone, Copy)]
struct Message {
    start: usize,
    len: usize,
}

fn rsvp_obj_print(
    ndo: &mut Netdissect,
    data: &[u8],
    msg: Message,
    mut tptr: usize,
    indent: &str,
    mut tlen: u32,
) -> Result<bool, Stop> {
    while tlen >= OBJECT_HEADER_LEN {
        if tcheck_len(data, tptr, OBJECT_HEADER_LEN as usize).is_err() {
            nd_print_trunc(ndo)?;
            return Ok(false);
        }
        let obj_len = get_be_u16(data, tptr)?;
        let ctype = get_u8(data, tptr + 3)?;
        if obj_len % 4 != 0 {
            nd_print!(
                ndo,
                "{indent}ERROR: object header size {obj_len} not a multiple of 4"
            )?;
            return Ok(false);
        }
        if u32::from(obj_len) < OBJECT_HEADER_LEN {
            nd_print!(
                ndo,
                "{indent}ERROR: object header too short {obj_len} < {OBJECT_HEADER_LEN}"
            )?;
            return Ok(false);
        }
        let class_num = get_u8(data, tptr + 2)?;
        let flags = match (class_num & 0x80 != 0, class_num & 0x40 != 0) {
            (true, true) => "ignore and forward",
            (true, false) => "ignore silently",
            (false, _) => "reject",
        };
        nd_print!(
            ndo,
            "{indent}{} Object ({class_num}) Flags: [{flags}",
            tok2str(RSVP_OBJ_VALUES, class_num).unwrap_or("Unknown")
        )?;
        nd_print!(
            ndo,
            " if unknown], Class-Type: {} ({ctype}), length: {obj_len}",
            tok2str(RSVP_CTYPE_VALUES, ctype_key(class_num, ctype)).unwrap_or("Unknown")
        )?;
        if tlen < u32::from(obj_len) {
            nd_print!(ndo, "{indent}ERROR: object goes past end of objects TLV")?;
            return Ok(false);
        }
        if tcheck_len(data, tptr, usize::from(obj_len)).is_err() {
            nd_print_trunc(ndo)?;
            return Ok(false);
        }
        let obj_tptr = tptr + OBJECT_HEADER_LEN as usize;
        let obj_tlen = u32::from(obj_len) - OBJECT_HEADER_LEN;
        let body = object_body(ndo, data, msg, obj_tptr, obj_tlen, class_num, ctype, indent)?;
        match body {
            Body::Failed => return Ok(false),
            Body::Trunc => {
                nd_print_trunc(ndo)?;
                return Ok(false);
            }
            Body::Hexdump => {
                print_unknown_data(ndo, data, obj_tptr, "\n\t    ", obj_tlen)?;
            }
            Body::Done => {
                if ndo.vflag > 1 {
                    print_unknown_data(ndo, data, obj_tptr, "\n\t    ", obj_tlen)?;
                }
            }
        }
        tptr += usize::from(obj_len);
        tlen -= u32::from(obj_len);
    }
    Ok(true)
}

/// Prints the body of an object, `t` bytes from `o` on, after its class
/// and class type. print-rsvp.c, the switch of rsvp_obj_print.
#[allow(clippy::too_many_arguments)]
fn object_body(
    ndo: &mut Netdissect,
    data: &[u8],
    msg: Message,
    o: usize,
    t: u32,
    class_num: u8,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    match class_num {
        RSVP_OBJ_SESSION => session(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_CONFIRM => address(ndo, data, o, t, ctype, indent, "Receiver Address"),
        RSVP_OBJ_NOTIFY_REQ => address(ndo, data, o, t, ctype, indent, "Notify Node Address"),
        RSVP_OBJ_SUGGESTED_LABEL
        | RSVP_OBJ_UPSTREAM_LABEL
        | RSVP_OBJ_RECOVERY_LABEL
        | RSVP_OBJ_LABEL => label(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_STYLE => style(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_SENDER_TEMPLATE | RSVP_OBJ_FILTERSPEC => {
            sender(ndo, data, o, t, class_num, ctype, indent)
        }
        RSVP_OBJ_LABEL_REQ => label_request(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_RRO | RSVP_OBJ_ERO => route(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_HELLO => hello(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_RESTART_CAPABILITY => restart_capability(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_CAPABILITY => capability(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_SESSION_ATTRIBUTE => session_attribute(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_GENERALIZED_UNI => generalized_uni(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_RSVP_HOP => hop(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_TIME_VALUES => time_values(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_SENDER_TSPEC | RSVP_OBJ_ADSPEC | RSVP_OBJ_FLOWSPEC => {
            intserv(ndo, data, o, t, ctype, indent)
        }
        RSVP_OBJ_FASTREROUTE => fast_reroute(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_DETOUR => detour(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_CLASSTYPE | RSVP_OBJ_CLASSTYPE_OLD => class_type(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_ERROR_SPEC => error_spec(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_PROPERTIES => properties(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_MESSAGE_ID | RSVP_OBJ_MESSAGE_ID_ACK | RSVP_OBJ_MESSAGE_ID_LIST => {
            message_id(ndo, data, o, t, ctype, indent)
        }
        RSVP_OBJ_INTEGRITY => integrity(ndo, data, msg, o, t, ctype, indent),
        RSVP_OBJ_ADMIN_STATUS => admin_status(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_LABEL_SET => label_set(ndo, data, o, t, ctype, indent),
        RSVP_OBJ_S2L => sub_lsp(ndo, data, o, t, ctype, indent),
        // The original has no decoder for scope, policy data, acceptable
        // label sets and protection either.
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, data, o, "\n\t    ", t)?;
            }
            Ok(Body::Done)
        }
    }
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_SESSION.
fn session(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    match ctype {
        RSVP_CTYPE_IPV4 => {
            if t < 8 {
                return too_short(ndo, indent);
            }
            let address = get_ipaddr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  IPv4 DestAddress: {address}, Protocol ID: 0x{:02x}",
                get_u8(data, o + 4)?
            )?;
            nd_print!(
                ndo,
                "{indent}  Flags: [0x{:02x}], DestPort {}",
                get_u8(data, o + 5)?,
                get_be_u16(data, o + 6)?
            )?;
        }
        RSVP_CTYPE_IPV6 => {
            if t < 20 {
                return too_short(ndo, indent);
            }
            let address = get_ip6addr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  IPv6 DestAddress: {address}, Protocol ID: 0x{:02x}",
                get_u8(data, o + 16)?
            )?;
            nd_print!(
                ndo,
                "{indent}  Flags: [0x{:02x}], DestPort {}",
                get_u8(data, o + 17)?,
                get_be_u16(data, o + 18)?
            )?;
        }
        RSVP_CTYPE_TUNNEL_IPV6 => {
            if t < 36 {
                return too_short(ndo, indent);
            }
            let endpoint = get_ip6addr_string(ndo, data, o)?;
            let tunnel_id = get_be_u16(data, o + 18)?;
            let extended = get_ip6addr_string(ndo, data, o + 20)?;
            nd_print!(
                ndo,
                "{indent}  IPv6 Tunnel EndPoint: {endpoint}, Tunnel ID: 0x{tunnel_id:04x}, Extended Tunnel ID: {extended}"
            )?;
        }
        RSVP_CTYPE_14 => {
            if t < 26 {
                return too_short(ndo, indent);
            }
            let lsp_id = get_be_u32(data, o)?;
            let tunnel_id = get_be_u16(data, o + 6)?;
            let extended = get_ip6addr_string(ndo, data, o + 8)?;
            nd_print!(
                ndo,
                "{indent}  IPv6 P2MP LSP ID: 0x{lsp_id:08x}, Tunnel ID: 0x{tunnel_id:04x}, Extended Tunnel ID: {extended}"
            )?;
        }
        RSVP_CTYPE_13 | RSVP_CTYPE_TUNNEL_IPV4 | RSVP_CTYPE_UNI_IPV4 => {
            if t < 12 {
                return too_short(ndo, indent);
            }
            let what = if ctype == RSVP_CTYPE_13 {
                "P2MP LSP ID"
            } else {
                "Tunnel EndPoint"
            };
            let first = get_ipaddr_string(ndo, data, o)?;
            let tunnel_id = get_be_u16(data, o + 6)?;
            let extended = get_ipaddr_string(ndo, data, o + 8)?;
            nd_print!(
                ndo,
                "{indent}  IPv4 {what}: {first}, Tunnel ID: 0x{tunnel_id:04x}, Extended Tunnel ID: {extended}"
            )?;
        }
        _ => return Ok(Body::Hexdump),
    }
    Ok(Body::Done)
}

/// One IPv4 or IPv6 address named `what`. print-rsvp.c, rsvp_obj_print,
/// RSVP_OBJ_CONFIRM and RSVP_OBJ_NOTIFY_REQ.
fn address(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
    what: &str,
) -> Result<Body, Stop> {
    match ctype {
        RSVP_CTYPE_IPV4 => {
            if t < 4 {
                return too_short(ndo, indent);
            }
            let address = get_ipaddr_string(ndo, data, o)?;
            nd_print!(ndo, "{indent}  IPv4 {what}: {address}")?;
        }
        RSVP_CTYPE_IPV6 => {
            if t < 16 {
                return too_short(ndo, indent);
            }
            let address = get_ip6addr_string(ndo, data, o)?;
            nd_print!(ndo, "{indent}  IPv6 {what}: {address}")?;
        }
        _ => return Ok(Body::Hexdump),
    }
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_LABEL and the other labels.
fn label(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    match ctype {
        RSVP_CTYPE_1 => {
            while t >= 4 {
                nd_print!(ndo, "{indent}  Label: {}", get_be_u32(data, o)?)?;
                t -= 4;
                o += 4;
            }
        }
        RSVP_CTYPE_2 => {
            if t < 4 {
                return too_short(ndo, indent);
            }
            nd_print!(ndo, "{indent}  Generalized Label: {}", get_be_u32(data, o)?)?;
        }
        RSVP_CTYPE_3 => {
            if t < 12 {
                return too_short(ndo, indent);
            }
            nd_print!(
                ndo,
                "{indent}  Waveband ID: {}{indent}  Start Label: {}, Stop Label: {}",
                get_be_u32(data, o)?,
                get_be_u32(data, o + 4)?,
                get_be_u32(data, o + 8)?
            )?;
        }
        _ => return Ok(Body::Hexdump),
    }
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_STYLE.
fn style(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Reservation Style: {}, Flags: [0x{:02x}]",
        tok2str(RSVP_RESSTYLE_VALUES, get_be_u24(data, o + 1)?).unwrap_or("Unknown"),
        get_u8(data, o)?
    )?;
    Ok(Body::Done)
}

/// The sender of a point to multipoint tunnel with its sub-group.
/// print-rsvp.c, rsvp_obj_print, RSVP_CTYPE_12 and RSVP_CTYPE_13 of
/// RSVP_OBJ_SENDER_TEMPLATE and RSVP_OBJ_FILTERSPEC.
fn p2mp_sender(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    ipv6: bool,
    indent: &str,
) -> PrintResult {
    let (version, sender, lsp_id, originator, group_id) = if ipv6 {
        (
            6,
            get_ip6addr_string(ndo, data, o)?,
            get_be_u16(data, o + 18)?,
            get_ip6addr_string(ndo, data, o + 20)?,
            get_be_u16(data, o + 38)?,
        )
    } else {
        (
            4,
            get_ipaddr_string(ndo, data, o)?,
            get_be_u16(data, o + 6)?,
            get_ipaddr_string(ndo, data, o + 8)?,
            get_be_u16(data, o + 12)?,
        )
    };
    nd_print!(
        ndo,
        "{indent}  IPv{version} Tunnel Sender Address: {sender}, LSP ID: 0x{lsp_id:04x}{indent}  Sub-Group Originator ID: {originator}, Sub-Group ID: 0x{group_id:04x}"
    )
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_SENDER_TEMPLATE and
/// RSVP_OBJ_FILTERSPEC, which differ in a few class types.
fn sender(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    class_num: u8,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    let filter = class_num == RSVP_OBJ_FILTERSPEC;
    match ctype {
        RSVP_CTYPE_IPV4 => {
            if t < 8 {
                return too_short(ndo, indent);
            }
            let address = get_ipaddr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  Source Address: {address}, Source Port: {}",
                get_be_u16(data, o + 6)?
            )?;
        }
        RSVP_CTYPE_IPV6 => {
            if t < 20 {
                return too_short(ndo, indent);
            }
            let address = get_ip6addr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  Source Address: {address}, Source Port: {}",
                get_be_u16(data, o + 18)?
            )?;
        }
        RSVP_CTYPE_3 if filter => {
            if t < 20 {
                return too_short(ndo, indent);
            }
            let address = get_ip6addr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  Source Address: {address}, Flow Label: {}",
                get_be_u24(data, o + 17)?
            )?;
        }
        // The original reads an IPv4 address here.
        RSVP_CTYPE_TUNNEL_IPV6 if filter => {
            if t < 20 {
                return too_short(ndo, indent);
            }
            let address = get_ipaddr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  Source Address: {address}, LSP-ID: 0x{:04x}",
                get_be_u16(data, o + 18)?
            )?;
        }
        RSVP_CTYPE_13 => {
            if t < 40 {
                return too_short(ndo, indent);
            }
            p2mp_sender(ndo, data, o, true, indent)?;
        }
        RSVP_CTYPE_TUNNEL_IPV4 => {
            if t < 8 {
                return too_short(ndo, indent);
            }
            let address = get_ipaddr_string(ndo, data, o)?;
            let what = if filter {
                "Source Address"
            } else {
                "IPv4 Tunnel Sender Address"
            };
            nd_print!(
                ndo,
                "{indent}  {what}: {address}, LSP-ID: 0x{:04x}",
                get_be_u16(data, o + 6)?
            )?;
        }
        RSVP_CTYPE_12 => {
            if t < 16 {
                return too_short(ndo, indent);
            }
            p2mp_sender(ndo, data, o, false, indent)?;
        }
        _ => return Ok(Body::Hexdump),
    }
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_LABEL_REQ.
fn label_request(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    match ctype {
        RSVP_CTYPE_1 => {
            while t >= 4 {
                let protocol = ethertype_text(get_be_u16(data, o + 2)?);
                nd_print!(ndo, "{indent}  L3 Protocol ID: {protocol}")?;
                t -= 4;
                o += 4;
            }
        }
        RSVP_CTYPE_2 => {
            if t < 12 {
                return too_short(ndo, indent);
            }
            let protocol = ethertype_text(get_be_u16(data, o + 2)?);
            nd_print!(ndo, "{indent}  L3 Protocol ID: {protocol}")?;
            let no = if get_u8(data, o + 4)? & 0x80 != 0 {
                "no"
            } else {
                ""
            };
            nd_print!(ndo, ",{no} merge capability")?;
            nd_print!(
                ndo,
                "{indent}  Minimum VPI/VCI: {}/{}",
                get_be_u16(data, o + 4)? & 0xfff,
                get_be_u16(data, o + 6)? & 0xfff
            )?;
            nd_print!(
                ndo,
                "{indent}  Maximum VPI/VCI: {}/{}",
                get_be_u16(data, o + 8)? & 0xfff,
                get_be_u16(data, o + 10)? & 0xfff
            )?;
        }
        RSVP_CTYPE_3 => {
            if t < 12 {
                return too_short(ndo, indent);
            }
            let protocol = ethertype_text(get_be_u16(data, o + 2)?);
            nd_print!(ndo, "{indent}  L3 Protocol ID: {protocol}")?;
            let dlci_len = (get_be_u16(data, o + 4)? >> 7) & 3;
            nd_print!(
                ndo,
                "{indent}  Minimum/Maximum DLCI: {}/{}, {}{} bit DLCI",
                get_be_u32(data, o + 4)? & 0x7f_ffff,
                get_be_u32(data, o + 8)? & 0x7f_ffff,
                if dlci_len == 0 { "10" } else { "" },
                if dlci_len == 2 { "23" } else { "" }
            )?;
        }
        RSVP_CTYPE_4 => {
            if t < 4 {
                return too_short(ndo, indent);
            }
            let encoding = get_u8(data, o)?;
            nd_print!(
                ndo,
                "{indent}  LSP Encoding Type: {} ({encoding})",
                tok2str(GMPLS_ENCODING_VALUES, encoding).unwrap_or("Unknown")
            )?;
            let switching = get_u8(data, o + 1)?;
            let payload = get_be_u16(data, o + 2)?;
            nd_print!(
                ndo,
                "{indent}  Switching Type: {} ({switching}), Payload ID: {} (0x{payload:04x})",
                tok2str(GMPLS_SWITCH_CAP_VALUES, switching).unwrap_or("Unknown"),
                tok2str(GMPLS_PAYLOAD_VALUES, payload).unwrap_or("Unknown")
            )?;
        }
        _ => return Ok(Body::Hexdump),
    }
    Ok(Body::Done)
}

/// The subobjects of an explicit or recorded route. print-rsvp.c,
/// rsvp_obj_print, RSVP_OBJ_ERO and RSVP_OBJ_RRO.
fn route(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_IPV4 {
        return Ok(Body::Hexdump);
    }
    while t >= 4 {
        if tcheck_len(data, o, 4).is_err() {
            return Ok(Body::Trunc);
        }
        let length = get_u8(data, o + 1)?;
        let subobject = get_u8(data, o)? & 0x7f;
        nd_print!(
            ndo,
            "{indent}  Subobject Type: {}, length {length}",
            tok2str_or_else(RSVP_OBJ_XRO_VALUES, subobject, |v| format!("Unknown {v}"))
        )?;
        if t < u32::from(length) {
            nd_print!(ndo, "{indent}  ERROR: ERO subobject length > object length")?;
            break;
        }
        // This prevents an endless loop.
        if length == 0 {
            nd_print!(ndo, "{indent}  ERROR: zero length ERO subtype")?;
            break;
        }
        match subobject {
            RSVP_OBJ_XRO_IPV4 => {
                if length != 8 {
                    nd_print!(ndo, " ERROR: length != 8")?;
                    return invalid(ndo);
                }
                if tcheck_len(data, o, 8).is_err() {
                    return Ok(Body::Trunc);
                }
                let prefix_length = get_u8(data, o + 6)?;
                if prefix_length != 32 {
                    nd_print!(ndo, " ERROR: Prefix length {prefix_length} != 32")?;
                    return invalid(ndo);
                }
                let loose = if get_u8(data, o)? & 0x80 != 0 {
                    "Loose"
                } else {
                    "Strict"
                };
                let address = get_ipaddr_string(ndo, data, o + 2)?;
                // RFC 3209 reserves the byte of the flags.
                nd_print!(
                    ndo,
                    ", {loose}, {address}/{prefix_length}, Flags: [{}]",
                    bittok2str_or(
                        RSVP_OBJ_RRO_FLAG_VALUES,
                        u32::from(get_u8(data, o + 7)?),
                        "none"
                    )
                )?;
            }
            RSVP_OBJ_XRO_LABEL => {
                if length != 8 {
                    nd_print!(ndo, " ERROR: length != 8")?;
                    return invalid(ndo);
                }
                if tcheck_len(data, o, 8).is_err() {
                    return Ok(Body::Trunc);
                }
                let flags = get_u8(data, o + 2)?;
                let label_ctype = get_u8(data, o + 3)?;
                nd_print!(
                    ndo,
                    ", Flags: [{}] ({}), Class-Type: {} ({label_ctype}), {}",
                    bittok2str_or(RSVP_OBJ_RRO_LABEL_FLAG_VALUES, u32::from(flags), "none"),
                    printf_alt_hex(u32::from(flags)),
                    tok2str(RSVP_CTYPE_VALUES, ctype_key(RSVP_OBJ_RRO, label_ctype))
                        .unwrap_or("Unknown"),
                    get_be_u32(data, o + 4)?
                )?;
            }
            _ => {}
        }
        t -= u32::from(length);
        o += usize::from(length);
    }
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_HELLO.
fn hello(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if !matches!(ctype, RSVP_CTYPE_1 | RSVP_CTYPE_2) {
        return Ok(Body::Hexdump);
    }
    if t < 8 {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Source Instance: 0x{:08x}, Destination Instance: 0x{:08x}",
        get_be_u32(data, o)?,
        get_be_u32(data, o + 4)?
    )?;
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_RESTART_CAPABILITY.
fn restart_capability(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 8 {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Restart  Time: {}ms, Recovery Time: {}ms",
        get_be_u32(data, o)?,
        get_be_u32(data, o + 4)?
    )?;
    Ok(Body::Done)
}

/// RFC 5063. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_CAPABILITY.
fn capability(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    let unused_and_flags = get_be_u32(data, o)?;
    let reserved = unused_and_flags & !RSVP_OBJ_CAPABILITY_FLAGS_MASK;
    if reserved != 0 {
        nd_print!(ndo, "{indent}  [reserved=0x{reserved:08x} must be zero]")?;
    }
    nd_print!(
        ndo,
        "{indent}  Flags: [{}]",
        bittok2str_or(
            RSVP_OBJ_CAPABILITY_FLAG_VALUES,
            unused_and_flags & RSVP_OBJ_CAPABILITY_FLAGS_MASK,
            "none"
        )
    )?;
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_SESSION_ATTRIBUTE.
fn session_attribute(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_TUNNEL_IPV4 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    let namelen = get_u8(data, o + 3)?;
    if t < 4 + u32::from(namelen) {
        return too_short(ndo, indent);
    }
    nd_print!(ndo, "{indent}  Session Name: ")?;
    for i in 0..usize::from(namelen) {
        fn_print_char(ndo, get_u8(data, o + 4 + i)?)?;
    }
    let flags = get_u8(data, o + 2)?;
    nd_print!(
        ndo,
        "{indent}  Setup Priority: {}, Holding Priority: {}, Flags: [{}] ({})",
        get_u8(data, o)?,
        get_u8(data, o + 1)?,
        bittok2str_or(RSVP_SESSION_ATTRIBUTE_FLAG_VALUES, u32::from(flags), "none"),
        printf_alt_hex(u32::from(flags))
    )?;
    Ok(Body::Done)
}

/// The subobjects of the OIF UNI 1.0 signaling, release 2. print-rsvp.c,
/// rsvp_obj_print, RSVP_OBJ_GENERALIZED_UNI.
fn generalized_uni(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    let mut hexdump = false;
    let mut total_subobj_len = t;
    while total_subobj_len > 0 {
        if total_subobj_len < 4 {
            return invalid(ndo);
        }
        let subobj_len = get_be_u16(data, o)?;
        let type_and_af = get_be_u16(data, o + 2)?;
        let subobj_type = type_and_af >> 8;
        let af = type_and_af & 0xff;
        nd_print!(
            ndo,
            "{indent}  Subobject Type: {} ({subobj_type}), AF: {} ({af}), length: {subobj_len}",
            tok2str(RSVP_OBJ_GENERALIZED_UNI_VALUES, subobj_type).unwrap_or("Unknown"),
            tok2str(AF_VALUES, af).unwrap_or("Unknown")
        )?;
        let len = u32::from(subobj_len);
        if len < 4 || len > total_subobj_len || t < len {
            return invalid(ndo);
        }
        match subobj_type {
            RSVP_GEN_UNI_SUBOBJ_SOURCE_TNA_ADDRESS
            | RSVP_GEN_UNI_SUBOBJ_DESTINATION_TNA_ADDRESS => match af {
                AFNUM_INET => {
                    if len < 8 {
                        return subobject_too_short(ndo, indent);
                    }
                    let address = get_ipaddr_string(ndo, data, o + 4)?;
                    nd_print!(ndo, "{indent}    UNI IPv4 TNA address: {address}")?;
                }
                AFNUM_INET6 => {
                    if len < 20 {
                        return subobject_too_short(ndo, indent);
                    }
                    let address = get_ip6addr_string(ndo, data, o + 4)?;
                    nd_print!(ndo, "{indent}    UNI IPv6 TNA address: {address}")?;
                }
                // Without a parser of the TLVs the original dumps them.
                AFNUM_NSAP => hexdump = true,
                _ => {}
            },
            RSVP_GEN_UNI_SUBOBJ_DIVERSITY => {
                if len > 4 {
                    hexdump = true;
                }
            }
            RSVP_GEN_UNI_SUBOBJ_EGRESS_LABEL => {
                if len < 16 {
                    return subobject_too_short(ndo, indent);
                }
                let label_type = get_be_u32(data, o + 4)?;
                nd_print!(
                    ndo,
                    "{indent}    U-bit: {:x}, Label type: {}, Logical port id: {}, Label: {}",
                    label_type >> 31,
                    label_type & 0xff,
                    get_be_u32(data, o + 8)?,
                    get_be_u32(data, o + 12)?
                )?;
            }
            RSVP_GEN_UNI_SUBOBJ_SERVICE_LEVEL => {
                if len < 8 {
                    return subobject_too_short(ndo, indent);
                }
                nd_print!(
                    ndo,
                    "{indent}    Service level: {}",
                    get_be_u32(data, o + 4)? >> 24
                )?;
            }
            _ => hexdump = true,
        }
        total_subobj_len -= len;
        o += usize::from(subobj_len);
        // The original adds the length here where it means to subtract it,
        // so the check of the object length above passes from then on.
        t += len;
    }
    Ok(if hexdump { Body::Hexdump } else { Body::Done })
}

/// print-rsvp.c, the label `subobj_tooshort` of rsvp_obj_print.
fn subobject_too_short(ndo: &mut Netdissect, indent: &str) -> Result<Body, Stop> {
    failed(ndo, indent, "sub-object is too short")
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_RSVP_HOP.
fn hop(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    // The original has no parser of the TLVs and dumps them.
    match ctype {
        RSVP_CTYPE_3 | RSVP_CTYPE_IPV4 => {
            if t < 8 {
                return too_short(ndo, indent);
            }
            let address = get_ipaddr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  Previous/Next Interface: {address}, Logical Interface Handle: 0x{:08x}",
                get_be_u32(data, o + 4)?
            )?;
            Ok(if t > 8 { Body::Hexdump } else { Body::Done })
        }
        RSVP_CTYPE_4 | RSVP_CTYPE_IPV6 => {
            if t < 20 {
                return too_short(ndo, indent);
            }
            let address = get_ip6addr_string(ndo, data, o)?;
            nd_print!(
                ndo,
                "{indent}  Previous/Next Interface: {address}, Logical Interface Handle: 0x{:08x}",
                get_be_u32(data, o + 16)?
            )?;
            Ok(Body::Hexdump)
        }
        _ => Ok(Body::Hexdump),
    }
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_TIME_VALUES.
fn time_values(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    nd_print!(ndo, "{indent}  Refresh Period: {}ms", get_be_u32(data, o)?)?;
    Ok(Body::Done)
}

/// The integrated services of RFC 2215 in a sender TSpec, an Adspec or a
/// flowspec. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_SENDER_TSPEC.
fn intserv(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_2 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Msg-Version: {}, length: {}",
        (get_u8(data, o)? & 0xf0) >> 4,
        u32::from(get_be_u16(data, o + 2)?) << 2
    )?;
    o += 4;
    t -= 4;
    while t >= 4 {
        let mut serv_tlen = u32::from(get_be_u16(data, o + 2)?) << 2;
        let service = get_u8(data, o)?;
        let not = if get_u8(data, o + 1)? & 0x80 != 0 {
            ""
        } else {
            "not "
        };
        nd_print!(
            ndo,
            "{indent}  Service Type: {} ({service}), break bit {not}set, Service length: {serv_tlen}",
            tok2str(RSVP_INTSERV_SERVICE_TYPE_VALUES, service).unwrap_or("unknown")
        )?;
        o += 4;
        t -= 4;
        while serv_tlen >= 4 {
            let processed = rsvp_intserv_print(ndo, data, o, t)?;
            if processed == 0 {
                break;
            }
            t -= processed;
            // The unsigned length of the original wraps around when a
            // parameter is longer than the rest of its service.
            serv_tlen = serv_tlen.wrapping_sub(processed);
            o += processed as usize;
        }
    }
    Ok(Body::Done)
}

/// RFC 4090. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_FASTREROUTE.
fn fast_reroute(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    let needed = match ctype {
        RSVP_CTYPE_1 => FRR_LEN,
        RSVP_CTYPE_TUNNEL_IPV4 => 16,
        _ => return Ok(Body::Hexdump),
    };
    if t < needed {
        return too_short(ndo, indent);
    }
    let bandwidth = get_be_f32(data, o + 4)?;
    nd_print!(
        ndo,
        "{indent}  Setup Priority: {}, Holding Priority: {}, Hop-limit: {}, Bandwidth: {} Mbps",
        get_u8(data, o)?,
        get_u8(data, o + 1)?,
        get_u8(data, o + 2)?,
        float_text(bandwidth * 8.0 / 1_000_000.0)
    )?;
    if ctype == RSVP_CTYPE_1 {
        nd_print!(
            ndo,
            "{indent}  Include-any: 0x{:08x}, Exclude-any: 0x{:08x}, Include-all: 0x{:08x}",
            get_be_u32(data, o + 8)?,
            get_be_u32(data, o + 12)?,
            get_be_u32(data, o + 16)?
        )?;
    } else {
        nd_print!(
            ndo,
            "{indent}  Include Colors: 0x{:08x}, Exclude Colors: 0x{:08x}",
            get_be_u32(data, o + 8)?,
            get_be_u32(data, o + 12)?
        )?;
    }
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_DETOUR.
fn detour(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_TUNNEL_IPV4 {
        return Ok(Body::Hexdump);
    }
    while t >= 8 {
        let plr = get_ipaddr_string(ndo, data, o)?;
        let avoid = get_ipaddr_string(ndo, data, o + 4)?;
        nd_print!(ndo, "{indent}  PLR-ID: {plr}, Avoid-Node-ID: {avoid}")?;
        t -= 8;
        o += 8;
    }
    Ok(Body::Done)
}

/// RFC 4124. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_CLASSTYPE.
fn class_type(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    nd_print!(ndo, "{indent}  CT: {}", get_be_u32(data, o)? & 0x7)?;
    Ok(Body::Done)
}

/// print-rsvp.c, rsvp_obj_print, RSVP_OBJ_ERROR_SPEC.
fn error_spec(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    // The original has no parser of the TLVs of class types 3 and 4.
    let ipv6 = match ctype {
        RSVP_CTYPE_3 | RSVP_CTYPE_IPV4 => false,
        RSVP_CTYPE_4 | RSVP_CTYPE_IPV6 => true,
        _ => return Ok(Body::Hexdump),
    };
    let (needed, flags_at) = if ipv6 { (20, o + 16) } else { (8, o + 4) };
    if t < needed {
        return too_short(ndo, indent);
    }
    let error_code = get_u8(data, flags_at + 1)?;
    let error_value = get_be_u16(data, flags_at + 2)?;
    let node = if ipv6 {
        get_ip6addr_string(ndo, data, o)?
    } else {
        get_ipaddr_string(ndo, data, o)?
    };
    nd_print!(
        ndo,
        "{indent}  Error Node Address: {node}, Flags: [0x{:02x}]{indent}  Error Code: {} ({error_code})",
        get_u8(data, flags_at)?,
        tok2str(RSVP_OBJ_ERROR_CODE_VALUES, error_code).unwrap_or("unknown")
    )?;
    let table = match error_code {
        RSVP_OBJ_ERROR_SPEC_CODE_ROUTING => RSVP_OBJ_ERROR_CODE_ROUTING_VALUES,
        RSVP_OBJ_ERROR_SPEC_CODE_DIFFSERV_TE | RSVP_OBJ_ERROR_SPEC_CODE_DIFFSERV_TE_OLD
            if !ipv6 =>
        {
            RSVP_OBJ_ERROR_CODE_DIFFSERV_TE_VALUES
        }
        _ => {
            if !ipv6 {
                nd_print!(ndo, ", Unknown Error Value ({error_value})")?;
            }
            return Ok(Body::Done);
        }
    };
    nd_print!(
        ndo,
        ", Error Value: {} ({error_value})",
        tok2str(table, error_value).unwrap_or("unknown")
    )?;
    Ok(Body::Done)
}

/// The properties of Juniper. print-rsvp.c, rsvp_obj_print,
/// RSVP_OBJ_PROPERTIES.
fn properties(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    let padbytes = get_be_u16(data, o + 2)?;
    nd_print!(
        ndo,
        "{indent}  TLV count: {}, padding bytes: {padbytes}",
        get_be_u16(data, o)?
    )?;
    o += 4;
    t -= 4;
    // Each TLV has a header of 2 bytes, which its length includes.
    while t >= 2 + u32::from(padbytes) {
        let tlv_type = get_u8(data, o)?;
        let tlv_len = get_u8(data, o + 1)?;
        nd_print!(
            ndo,
            "{indent}    {} TLV (0x{tlv_type:02x}), length: {tlv_len}",
            tok2str(RSVP_OBJ_PROP_TLV_VALUES, tlv_type).unwrap_or("unknown")
        )?;
        if t < u32::from(tlv_len) {
            return too_short(ndo, indent);
        }
        if tlv_len < 2 {
            return failed(ndo, indent, "property TLV is too short");
        }
        print_unknown_data(ndo, data, o + 2, "\n\t\t", u32::from(tlv_len - 2))?;
        t -= u32::from(tlv_len);
        o += usize::from(tlv_len);
    }
    Ok(Body::Done)
}

/// RFC 2961. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_MESSAGE_ID.
fn message_id(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if !matches!(ctype, RSVP_CTYPE_1 | RSVP_CTYPE_2) {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Flags [0x{:02x}], epoch: {}",
        get_u8(data, o)?,
        get_be_u24(data, o + 1)?
    )?;
    o += 4;
    t -= 4;
    while t >= 4 {
        let id = get_be_u32(data, o)?;
        nd_print!(ndo, "{indent}    Message-ID 0x{id:08x} ({id})")?;
        t -= 4;
        o += 4;
    }
    Ok(Body::Done)
}

/// RFC 2747. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_INTEGRITY.
fn integrity(
    ndo: &mut Netdissect,
    data: &[u8],
    msg: Message,
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < INTEGRITY_LEN {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Key-ID 0x{:04x}{:08x}, Sequence 0x{:08x}{:08x}, Flags [{}]",
        get_be_u16(data, o + 2)?,
        get_be_u32(data, o + 4)?,
        get_be_u32(data, o + 8)?,
        get_be_u32(data, o + 12)?,
        bittok2str_or(
            RSVP_OBJ_INTEGRITY_FLAG_VALUES,
            u32::from(get_u8(data, o)?),
            "none"
        )
    )?;
    nd_print!(
        ndo,
        "{indent}  MD5-sum 0x{:08x}{:08x}{:08x}{:08x} ",
        get_be_u32(data, o + 16)?,
        get_be_u32(data, o + 20)?,
        get_be_u32(data, o + 24)?,
        get_be_u32(data, o + 28)?
    )?;
    // The digest covers the message with its checksum cleared.
    // print-rsvp.c, rsvp_clear_checksum.
    let sigcheck = signature_verify(ndo, data, msg.start, msg.len, o + 16, |copy| {
        clear_field(copy, 2, 2);
    })?;
    nd_print!(
        ndo,
        " ({})",
        tok2str(SIGNATURE_CHECK_VALUES, sigcheck).unwrap_or("Unknown")
    )?;
    Ok(Body::Done)
}

/// RFC 3473. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_ADMIN_STATUS.
fn admin_status(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    nd_print!(
        ndo,
        "{indent}  Flags [{}]",
        bittok2str_or(
            RSVP_OBJ_ADMIN_STATUS_FLAG_VALUES,
            get_be_u32(data, o)?,
            "none"
        )
    )?;
    Ok(Body::Done)
}

/// RFC 3471. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_LABEL_SET.
fn label_set(
    ndo: &mut Netdissect,
    data: &[u8],
    mut o: usize,
    mut t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    if ctype != RSVP_CTYPE_1 {
        return Ok(Body::Hexdump);
    }
    if t < 4 {
        return too_short(ndo, indent);
    }
    let action = get_be_u16(data, o)? >> 8;
    nd_print!(
        ndo,
        "{indent}  Action: {} ({action}), Label type: {}",
        tok2str(RSVP_OBJ_LABEL_SET_ACTION_VALUES, action).unwrap_or("Unknown"),
        get_be_u32(data, o)? & 0x7f
    )?;
    match action {
        LABEL_SET_INCLUSIVE_RANGE | LABEL_SET_EXCLUSIVE_RANGE => {
            // Only a couple of subchannels are expected.
            if t < 12 {
                return too_short(ndo, indent);
            }
            nd_print!(
                ndo,
                "{indent}  Start range: {}, End range: {}",
                get_be_u32(data, o + 4)?,
                get_be_u32(data, o + 8)?
            )?;
        }
        _ => {
            o += 4;
            t -= 4;
            let mut subchannel = 1u32;
            while t >= 4 {
                nd_print!(
                    ndo,
                    "{indent}  Subchannel #{subchannel}: {}",
                    get_be_u32(data, o)?
                )?;
                o += 4;
                t -= 4;
                subchannel += 1;
            }
        }
    }
    Ok(Body::Done)
}

/// RFC 4875. print-rsvp.c, rsvp_obj_print, RSVP_OBJ_S2L.
fn sub_lsp(
    ndo: &mut Netdissect,
    data: &[u8],
    o: usize,
    t: u32,
    ctype: u8,
    indent: &str,
) -> Result<Body, Stop> {
    let address = match ctype {
        RSVP_CTYPE_IPV4 => {
            if t < 4 {
                return too_short(ndo, indent);
            }
            get_ipaddr_string(ndo, data, o)?
        }
        RSVP_CTYPE_IPV6 => {
            if t < 16 {
                return too_short(ndo, indent);
            }
            get_ip6addr_string(ndo, data, o)?
        }
        _ => return Ok(Body::Hexdump),
    };
    nd_print!(ndo, "{indent}  Sub-LSP destination address: {address}")?;
    Ok(Body::Done)
}

/// Prints the common header at `offset` after `prefix` and returns its
/// message type and length. print-rsvp.c, rsvp_print.
fn common_header(
    ndo: &mut Netdissect,
    data: &[u8],
    offset: usize,
    prefix: &str,
) -> Result<(u8, u16), Stop> {
    let version_flags = get_u8(data, offset)?;
    let length = get_be_u16(data, offset + 6)?;
    let msg_type = get_u8(data, offset + 1)?;
    nd_print!(
        ndo,
        "{prefix}RSVPv{} {} Message ({msg_type}), Flags: [{}], length: {length}, ttl: {}, checksum: 0x{:04x}",
        version_flags >> 4,
        tok2str_or_else(RSVP_MSG_TYPE_VALUES, msg_type, |v| format!(
            "unknown, type: {v}"
        )),
        bittok2str_or(
            RSVP_HEADER_FLAG_VALUES,
            u32::from(version_flags & 0x0f),
            "none"
        ),
        get_u8(data, offset + 4)?,
        get_be_u16(data, offset + 2)?
    )?;
    Ok((msg_type, length))
}

/// Checks the common header at `offset` and prints the error of an
/// unknown version or the mark of a cut. print-rsvp.c, rsvp_print.
fn version_ok(ndo: &mut Netdissect, data: &[u8], offset: usize) -> Result<bool, Stop> {
    if tcheck_len(data, offset, usize::from(COMMON_HEADER_LEN)).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(false);
    }
    let version = get_u8(data, offset)? >> 4;
    if version != RSVP_VERSION {
        nd_print!(ndo, "ERROR: RSVP version {version} packet not supported")?;
        return Ok(false);
    }
    Ok(true)
}

/// Prints an RSVP message of `len` bytes. print-rsvp.c, rsvp_print.
pub fn rsvp_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "rsvp";
    if !version_ok(ndo, bp, 0)? {
        return Ok(());
    }
    let msg_type = get_u8(bp, 1)?;
    // Without -v only the message type.
    if ndo.vflag < 1 {
        return nd_print!(
            ndo,
            "RSVPv{RSVP_VERSION} {} Message, length: {len}",
            tok2str_or_else(RSVP_MSG_TYPE_VALUES, msg_type, |v| format!("unknown ({v})"))
        );
    }
    let (msg_type, mut tlen) = common_header(ndo, bp, 0, "\n\t")?;
    let plen = tlen;
    if tlen < COMMON_HEADER_LEN {
        return nd_print!(
            ndo,
            "ERROR: common header too short {tlen} < {COMMON_HEADER_LEN}"
        );
    }
    let mut tptr = usize::from(COMMON_HEADER_LEN);
    tlen -= COMMON_HEADER_LEN;
    match msg_type {
        // A bundle has no bundles inside.
        RSVP_MSGTYPE_BUNDLE => {
            while tlen > 0 {
                if !version_ok(ndo, bp, tptr)? {
                    return Ok(());
                }
                let (_, subtlen) = common_header(ndo, bp, tptr, "\n\t  ")?;
                if subtlen < COMMON_HEADER_LEN {
                    return nd_print!(
                        ndo,
                        "ERROR: common header too short {subtlen} < {COMMON_HEADER_LEN}"
                    );
                }
                if tlen < subtlen {
                    return nd_print!(ndo, "ERROR: common header too large {subtlen} > {tlen}");
                }
                let objects = tptr + usize::from(COMMON_HEADER_LEN);
                let objects_len = u32::from(subtlen - COMMON_HEADER_LEN);
                let msg = Message {
                    start: tptr,
                    len: subtlen.into(),
                };
                if !rsvp_obj_print(ndo, bp, msg, objects, "\n\t    ", objects_len)? {
                    return Ok(());
                }
                tptr += usize::from(subtlen);
                tlen -= subtlen;
            }
        }
        RSVP_MSGTYPE_PATH
        | RSVP_MSGTYPE_RESV
        | RSVP_MSGTYPE_PATHERR
        | RSVP_MSGTYPE_RESVERR
        | RSVP_MSGTYPE_PATHTEAR
        | RSVP_MSGTYPE_RESVTEAR
        | RSVP_MSGTYPE_RESVCONF
        | RSVP_MSGTYPE_HELLO_OLD
        | RSVP_MSGTYPE_HELLO
        | RSVP_MSGTYPE_ACK
        | RSVP_MSGTYPE_SREFRESH => {
            let msg = Message {
                start: 0,
                len: plen.into(),
            };
            rsvp_obj_print(ndo, bp, msg, tptr, "\n\t  ", u32::from(tlen))?;
        }
        _ => {
            print_unknown_data(ndo, bp, tptr, "\n\t    ", u32::from(tlen))?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    /// Prints `data` as an RSVP message of `len` bytes at verbosity `vflag`,
    /// with the mark of a cut that the caller of the original adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = rsvp_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// A common header of version 1 with `msg_type`, `len` bytes and a TTL
    /// of 64, followed by `objects`.
    fn message(msg_type: u8, objects: &[u8]) -> Vec<u8> {
        let [hi, lo] = u16::try_from(8 + objects.len())
            .expect("length")
            .to_be_bytes();
        let mut data = vec![0x10, msg_type, 0, 0, 64, 0, hi, lo];
        data.extend_from_slice(objects);
        data
    }

    /// An object of `class_num` and `ctype` with `body`.
    fn object(class_num: u8, ctype: u8, body: &[u8]) -> Vec<u8> {
        let [hi, lo] = u16::try_from(4 + body.len()).expect("length").to_be_bytes();
        let mut data = vec![hi, lo, class_num, ctype];
        data.extend_from_slice(body);
        data
    }

    /// The header line of a message of `name`, `msg_type` and `len` bytes.
    fn header(name: &str, msg_type: u8, len: usize) -> String {
        format!(
            "\n\tRSVPv1 {name} Message ({msg_type}), Flags: [none], length: {len}, ttl: 64, checksum: 0x0000"
        )
    }

    #[test]
    fn tables_and_constants_match_the_original() {
        let source = read("print-rsvp.c");
        let defines = c_constants(&[&source]);
        for (ours, name) in [
            (values(RSVP_MSG_TYPE_VALUES), "rsvp_msg_type_values"),
            (values(RSVP_HEADER_FLAG_VALUES), "rsvp_header_flag_values"),
            (
                values(RSVP_OBJ_CAPABILITY_FLAG_VALUES),
                "rsvp_obj_capability_flag_values",
            ),
            (values(RSVP_OBJ_VALUES), "rsvp_obj_values"),
            (values(RSVP_CTYPE_VALUES), "rsvp_ctype_values"),
            (
                values(RSVP_OBJ_INTEGRITY_FLAG_VALUES),
                "rsvp_obj_integrity_flag_values",
            ),
            (values(RSVP_OBJ_XRO_VALUES), "rsvp_obj_xro_values"),
            (values(RSVP_OBJ_RRO_FLAG_VALUES), "rsvp_obj_rro_flag_values"),
            (
                values(RSVP_OBJ_RRO_LABEL_FLAG_VALUES),
                "rsvp_obj_rro_label_flag_values",
            ),
            (values(RSVP_RESSTYLE_VALUES), "rsvp_resstyle_values"),
            (
                values(RSVP_INTSERV_SERVICE_TYPE_VALUES),
                "rsvp_intserv_service_type_values",
            ),
            (
                values(RSVP_INTSERV_PARAMETER_ID_VALUES),
                "rsvp_intserv_parameter_id_values",
            ),
            (
                values(RSVP_SESSION_ATTRIBUTE_FLAG_VALUES),
                "rsvp_session_attribute_flag_values",
            ),
            (values(RSVP_OBJ_PROP_TLV_VALUES), "rsvp_obj_prop_tlv_values"),
            (
                values(RSVP_OBJ_ERROR_CODE_VALUES),
                "rsvp_obj_error_code_values",
            ),
            (
                values(RSVP_OBJ_ERROR_CODE_ROUTING_VALUES),
                "rsvp_obj_error_code_routing_values",
            ),
            (
                values(RSVP_OBJ_ERROR_CODE_DIFFSERV_TE_VALUES),
                "rsvp_obj_error_code_diffserv_te_values",
            ),
            (
                values(RSVP_OBJ_ADMIN_STATUS_FLAG_VALUES),
                "rsvp_obj_admin_status_flag_values",
            ),
            (
                values(RSVP_OBJ_LABEL_SET_ACTION_VALUES),
                "rsvp_obj_label_set_action_values",
            ),
            (
                values(RSVP_OBJ_GENERALIZED_UNI_VALUES),
                "rsvp_obj_generalized_uni_values",
            ),
        ] {
            assert_eq!(ours, c_table_values(&source, name, &defines), "{name}");
        }
        // The sizes of the structures of the original have no define.
        let sizes = [
            "COMMON_HEADER_LEN",
            "OBJECT_HEADER_LEN",
            "INTEGRITY_LEN",
            "FRR_LEN",
        ];
        let constants = module_constants(include_str!("print_rsvp.rs"));
        assert!(constants.len() > 80);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
    }

    #[test]
    fn without_v_only_the_message_type_is_printed() {
        let data = message(RSVP_MSGTYPE_PATH, &[]);
        assert_eq!(run(&data, 8, 0), "RSVPv1 Path Message, length: 8");
        let data = message(99, &[]);
        assert_eq!(run(&data, 8, 0), "RSVPv1 unknown (99) Message, length: 8");
    }

    #[test]
    fn bad_common_headers_end_the_message() {
        let data = [0x20, 1, 0, 0, 64, 0, 0, 8];
        assert_eq!(
            run(&data, 8, 1),
            "ERROR: RSVP version 2 packet not supported"
        );
        let data = [0x11, 2, 0x12, 0x34, 64, 0, 0, 4];
        assert_eq!(
            run(&data, 8, 1),
            "\n\tRSVPv1 Resv Message (2), Flags: [Refresh reduction capable], length: 4, ttl: 64, checksum: 0x1234ERROR: common header too short 4 < 8"
        );
        let data = message(99, &[1, 2, 3, 4]);
        assert_eq!(
            run(&data, 12, 1),
            "\n\tRSVPv1 unknown, type: 99 Message (99), Flags: [none], length: 12, ttl: 64, checksum: 0x0000\n\t    0x0000:  0102 0304"
        );
        // A message of a bundle longer than the rest of the bundle.
        let mut data = message(RSVP_MSGTYPE_BUNDLE, &message(RSVP_MSGTYPE_PATH, &[]));
        data[7] = 16;
        data[15] = 16;
        assert_eq!(
            run(&data, 16, 1),
            header("Bundle", 12, 16)
                + &header("Path", 1, 16).replace("\n\t", "\n\t  ")
                + "ERROR: common header too large 16 > 8"
        );
    }

    #[test]
    fn objects_are_printed_after_their_header() {
        let data = message(
            RSVP_MSGTYPE_PATH,
            &object(RSVP_OBJ_TIME_VALUES, 1, &[0, 0, 0x75, 0x30]),
        );
        assert_eq!(
            run(&data, 16, 1),
            header("Path", 1, 16)
                + "\n\t  Time Values Object (5) Flags: [reject if unknown], Class-Type: 1 (1), length: 8"
                + "\n\t    Refresh Period: 30000ms"
        );
        // The two upper bits of the class tell what to do with an unknown one.
        let data = message(RSVP_MSGTYPE_PATH, &object(0xc0, 9, &[]));
        assert_eq!(
            run(&data, 12, 1),
            header("Path", 1, 12)
                + "\n\t  Unknown Object (192) Flags: [ignore and forward if unknown], Class-Type: Unknown (9), length: 4"
        );
    }

    #[test]
    fn bad_object_headers_end_the_message() {
        let data = message(RSVP_MSGTYPE_PATH, &[0, 6, 5, 1]);
        assert_eq!(
            run(&data, 12, 1),
            header("Path", 1, 12) + "\n\t  ERROR: object header size 6 not a multiple of 4"
        );
        let data = message(RSVP_MSGTYPE_PATH, &[0, 0, 5, 1]);
        assert_eq!(
            run(&data, 12, 1),
            header("Path", 1, 12) + "\n\t  ERROR: object header too short 0 < 4"
        );
        let mut data = message(RSVP_MSGTYPE_PATH, &object(5, 1, &[0, 0, 0, 1]));
        data[9] = 12;
        assert_eq!(
            run(&data, 16, 1),
            header("Path", 1, 16)
                + "\n\t  Time Values Object (5) Flags: [reject if unknown], Class-Type: 1 (1), length: 12"
                + "\n\t  ERROR: object goes past end of objects TLV"
        );
        // A body shorter than its class type needs.
        let data = message(RSVP_MSGTYPE_PATH, &object(RSVP_OBJ_HELLO, 1, &[0; 4]));
        assert_eq!(
            run(&data, 16, 1),
            header("Path", 1, 16)
                + "\n\t  Hello Object (22) Flags: [reject if unknown], Class-Type: Hello Request (1), length: 8"
                + "\n\t  ERROR: object is too short"
        );
    }

    #[test]
    fn a_cut_object_ends_with_the_mark() {
        let data = message(
            RSVP_MSGTYPE_PATH,
            &object(RSVP_OBJ_TIME_VALUES, 1, &[0, 0, 0x75, 0x30]),
        );
        assert_eq!(
            run(&data[..14], 16, 1),
            header("Path", 1, 16)
                + "\n\t  Time Values Object (5) Flags: [reject if unknown], Class-Type: 1 (1), length: 8 [|rsvp]"
        );
        assert_eq!(run(&data[..7], 16, 1), " [|rsvp]");
    }

    #[test]
    fn route_subobjects_stop_at_a_zero_length() {
        let body = [
            0x81, 8, 10, 0, 0, 1, 32, 0x01, // a loose IPv4 hop
            0x03, 8, 0x01, 1, 0, 0, 0, 7, // a global label
            0x01, 0, 0, 0, // a subobject of length 0
        ];
        let data = message(RSVP_MSGTYPE_PATH, &object(RSVP_OBJ_ERO, 1, &body));
        assert_eq!(
            run(&data, 32, 1),
            header("Path", 1, 32)
                + "\n\t  ERO Object (20) Flags: [reject if unknown], Class-Type: IPv4 (1), length: 24"
                + "\n\t    Subobject Type: IPv4 prefix, length 8, Loose, 10.0.0.1/32, Flags: [Local protection available]"
                + "\n\t    Subobject Type: Label, length 8, Flags: [Global] (0x1), Class-Type: IPv4 (1), 7"
                + "\n\t    Subobject Type: IPv4 prefix, length 0"
                + "\n\t    ERROR: zero length ERO subtype"
        );
        // A prefix other than 32 is invalid.
        let body = [0x01, 8, 10, 0, 0, 1, 24, 0];
        let data = message(RSVP_MSGTYPE_PATH, &object(RSVP_OBJ_RRO, 1, &body));
        assert_eq!(
            run(&data, 20, 1),
            header("Path", 1, 20)
                + "\n\t  RRO Object (21) Flags: [reject if unknown], Class-Type: IPv4 (1), length: 12"
                + "\n\t    Subobject Type: IPv4 prefix, length 8 ERROR: Prefix length 24 != 32 (invalid)"
        );
    }

    #[test]
    fn integrated_services_print_their_parameters() {
        let mut body = vec![0, 0, 0, 7, 1, 0, 0, 6, 127, 0, 0, 5];
        for word in [0x47f4_2400u32, 0x44bb_8000, 0x4874_2400, 64, 1500] {
            body.extend_from_slice(&word.to_be_bytes());
        }
        let data = message(RSVP_MSGTYPE_PATH, &object(RSVP_OBJ_SENDER_TSPEC, 2, &body));
        assert_eq!(
            run(&data, 44, 1),
            header("Path", 1, 44)
                + "\n\t  Sender TSpec Object (12) Flags: [reject if unknown], Class-Type: IntServ (2), length: 36"
                + "\n\t    Msg-Version: 0, length: 28"
                + "\n\t    Service Type: Default/Global Information (1), break bit not set, Service length: 24"
                + "\n\t      Parameter ID: Token Bucket TSpec (127), length: 20, Flags: [0x00]"
                + "\n\t\tToken Bucket Rate: 1 Mbps"
                + "\n\t\tToken Bucket Size: 1500 bytes"
                + "\n\t\tPeak Data Rate: 2 Mbps"
                + "\n\t\tMinimum Policed Unit: 64 bytes"
                + "\n\t\tMaximum Packet Size: 1500 bytes"
        );
    }

    #[test]
    fn a_short_uni_subobject_is_invalid() {
        let data = message(
            RSVP_MSGTYPE_PATH,
            &object(RSVP_OBJ_GENERALIZED_UNI, 1, &[0, 2, 1, 1]),
        );
        assert_eq!(
            run(&data, 16, 1),
            header("Path", 1, 16)
                + "\n\t  Generalized UNI Object (229) Flags: [ignore and forward if unknown], Class-Type: 1 (1), length: 8"
                + "\n\t    Subobject Type: Source TNA address (1), AF: IPv4 (1), length: 2 (invalid)"
        );
    }

    #[test]
    fn error_specs_name_the_error_value() {
        let body = [10, 0, 0, 1, 0, RSVP_OBJ_ERROR_SPEC_CODE_ROUTING, 0, 5];
        let data = message(RSVP_MSGTYPE_PATHERR, &object(RSVP_OBJ_ERROR_SPEC, 1, &body));
        assert_eq!(
            run(&data, 20, 1),
            header("PathErr", 3, 20)
                + "\n\t  Error Spec Object (6) Flags: [reject if unknown], Class-Type: IPv4 (1), length: 12"
                + "\n\t    Error Node Address: 10.0.0.1, Flags: [0x00]"
                + "\n\t    Error Code: Routing Problem (24), Error Value: No route available toward destination (5)"
        );
        let body = [10, 0, 0, 1, 0, 1, 0, 5];
        let data = message(RSVP_MSGTYPE_PATHERR, &object(RSVP_OBJ_ERROR_SPEC, 1, &body));
        assert_eq!(
            run(&data, 20, 1),
            header("PathErr", 3, 20)
                + "\n\t  Error Spec Object (6) Flags: [reject if unknown], Class-Type: IPv4 (1), length: 12"
                + "\n\t    Error Node Address: 10.0.0.1, Flags: [0x00]"
                + "\n\t    Error Code: unknown (1), Unknown Error Value (5)"
        );
    }
}
