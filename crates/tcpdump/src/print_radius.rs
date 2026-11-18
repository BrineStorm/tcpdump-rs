// Copyright (C) 2000 Alfredo Andres Omella.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
//   1. Redistributions of source code must retain the above copyright
//      notice, this list of conditions and the following disclaimer.
//   2. Redistributions in binary form must reproduce the above copyright
//      notice, this list of conditions and the following disclaimer in
//      the documentation and/or other materials provided with the
//      distribution.
//   3. The names of the authors may not be used to endorse or promote
//      products derived from this software without specific prior
//      written permission.
//
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// Radius printer routines as specified on:
//
// RFC 2865:
//      "Remote Authentication Dial In User Service (RADIUS)"
//
// RFC 2866:
//      "RADIUS Accounting"
//
// RFC 2867:
//      "RADIUS Accounting Modifications for Tunnel Protocol Support"
//
// RFC 2868:
//      "RADIUS Attributes for Tunnel Protocol Support"
//
// RFC 2869:
//      "RADIUS Extensions"
//
// RFC 3162:
//      "RADIUS and IPv6"
//
// RFC 3580:
//      "IEEE 802.1X Remote Authentication Dial In User Service (RADIUS)"
//      "Usage Guidelines"
//
// RFC 4072:
//      "Diameter Extensible Authentication Protocol (EAP) Application"
//
// RFC 4675:
//      "RADIUS Attributes for Virtual LAN and Priority Support"
//
// RFC 4818:
//      "RADIUS Delegated-IPv6-Prefix Attribute"
//
// RFC 4849:
//      "RADIUS Filter Rule Attribute"
//
// RFC 5090:
//      "RADIUS Extension for Digest Authentication"
//
// RFC 5176:
//      "Dynamic Authorization Extensions to RADIUS"
//
// RFC 5447:
//      "Diameter Mobile IPv6"
//
// RFC 5580:
//      "Carrying Location Objects in RADIUS and Diameter"
//
// RFC 6572:
//      "RADIUS Support for Proxy Mobile IPv6"
//
// RFC 7155:
//      "Diameter Network Access Server Application"
//
// Alfredo Andres Omella (aandres@s21sec.com) v0.1 2000/09/15
//
// TODO: Among other things to print ok MacIntosh and Vendor values

//! Remote Authentication Dial In User Service (RADIUS) printer, after
//! print-radius.c.
//!
//! The printers of the attributes print a cut attribute with the marker
//! and go on with the next attribute, like the `goto trunc` of the
//! original. A read past the end of the capture stops the packet.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_be_u64, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::ntp::p_ntp_time;
use crate::oui::SMI_VALUES;
use crate::print_ascii::hex_and_ascii_print;
use crate::print_eap::eap_print;
use crate::util_print::{
    bittok2str, ctime, nd_print_trunc, nd_printn, print_unknown_data, tok2str,
};

const RADCMD_ACCESS_REQ: u8 = 1;
const RADCMD_ACCESS_ACC: u8 = 2;
const RADCMD_ACCESS_REJ: u8 = 3;
const RADCMD_ACCOUNT_REQ: u8 = 4;
const RADCMD_ACCOUNT_RES: u8 = 5;
const RADCMD_ACCESS_CHA: u8 = 11;
const RADCMD_STATUS_SER: u8 = 12;
const RADCMD_STATUS_CLI: u8 = 13;
const RADCMD_DISCON_REQ: u8 = 40;
const RADCMD_DISCON_ACK: u8 = 41;
const RADCMD_DISCON_NAK: u8 = 42;
const RADCMD_COA_REQ: u8 = 43;
const RADCMD_COA_ACK: u8 = 44;
const RADCMD_COA_NAK: u8 = 45;
const RADCMD_RESERVED: u8 = 255;

/// print-radius.c, radius_command_values.
const RADIUS_COMMAND_VALUES: &[(u8, &str)] = &[
    (RADCMD_ACCESS_REQ, "Access-Request"),
    (RADCMD_ACCESS_ACC, "Access-Accept"),
    (RADCMD_ACCESS_REJ, "Access-Reject"),
    (RADCMD_ACCOUNT_REQ, "Accounting-Request"),
    (RADCMD_ACCOUNT_RES, "Accounting-Response"),
    (RADCMD_ACCESS_CHA, "Access-Challenge"),
    (RADCMD_STATUS_SER, "Status-Server"),
    (RADCMD_STATUS_CLI, "Status-Client"),
    (RADCMD_DISCON_REQ, "Disconnect-Request"),
    (RADCMD_DISCON_ACK, "Disconnect-ACK"),
    (RADCMD_DISCON_NAK, "Disconnect-NAK"),
    (RADCMD_COA_REQ, "CoA-Request"),
    (RADCMD_COA_ACK, "CoA-ACK"),
    (RADCMD_COA_NAK, "CoA-NAK"),
    (RADCMD_RESERVED, "Reserved"),
];

// The attribute types with a case of their own in the printers.
const FRM_IPADDR: u8 = 8;
const LOG_IPHOST: u8 = 14;
const FRM_IPX: u8 = 23;
const SESSION_TIMEOUT: u8 = 27;
const IDLE_TIMEOUT: u8 = 28;
const FRM_ATALK_LINK: u8 = 37;
const FRM_ATALK_NETWORK: u8 = 38;
const ACCT_DELAY: u8 = 41;
const ACCT_SESSION_TIME: u8 = 46;
const EGRESS_VLAN_ID: u8 = 56;
const EGRESS_VLAN_NAME: u8 = 58;
const TUNNEL_TYPE: u8 = 64;
const TUNNEL_MEDIUM: u8 = 65;
const TUNNEL_CLIENT_END: u8 = 66;
const TUNNEL_SERVER_END: u8 = 67;
const TUNNEL_PASS: u8 = 69;
const ARAP_PASS: u8 = 70;
const ARAP_FEATURES: u8 = 71;
const EAP_MESSAGE: u8 = 79;
const TUNNEL_PRIV_GROUP: u8 = 81;
const TUNNEL_ASSIGN_ID: u8 = 82;
const TUNNEL_PREFERENCE: u8 = 83;
const ARAP_CHALLENGE_RESP: u8 = 84;
const ACCT_INT_INTERVAL: u8 = 85;
const TUNNEL_CLIENT_AUTH: u8 = 90;
const TUNNEL_SERVER_AUTH: u8 = 91;
const ERROR_CAUSE: u8 = 101;

const RFC4675_TAGGED: u8 = 0x31;
const RFC4675_UNTAGGED: u8 = 0x32;

/// print-radius.c, rfc4675_tagged.
const RFC4675_TAGGED_VALUES: &[(u8, &str)] =
    &[(RFC4675_TAGGED, "Tagged"), (RFC4675_UNTAGGED, "Untagged")];

/// The code, identifier, length and authenticator of struct radius_hdr.
const MIN_RADIUS_LEN: u16 = 20;
/// The size of the authenticator.
const AUTH_LEN: usize = 16;

const ERROR_CAUSE_RESIDUAL_CONTEXT_REMOVED: u32 = 201;
const ERROR_CAUSE_INVALID_EAP_PACKET: u32 = 202;
const ERROR_CAUSE_UNSUPPORTED_ATTRIBUTE: u32 = 401;
const ERROR_CAUSE_MISSING_ATTRIBUTE: u32 = 402;
const ERROR_CAUSE_NAS_IDENTIFICATION_MISMATCH: u32 = 403;
const ERROR_CAUSE_INVALID_REQUEST: u32 = 404;
const ERROR_CAUSE_UNSUPPORTED_SERVICE: u32 = 405;
const ERROR_CAUSE_UNSUPPORTED_EXTENSION: u32 = 406;
const ERROR_CAUSE_INVALID_ATTRIBUTE_VALUE: u32 = 407;
const ERROR_CAUSE_ADMINISTRATIVELY_PROHIBITED: u32 = 501;
const ERROR_CAUSE_PROXY_REQUEST_NOT_ROUTABLE: u32 = 502;
const ERROR_CAUSE_SESSION_CONTEXT_NOT_FOUND: u32 = 503;
const ERROR_CAUSE_SESSION_CONTEXT_NOT_REMOVABLE: u32 = 504;
const ERROR_CAUSE_PROXY_PROCESSING_ERROR: u32 = 505;
const ERROR_CAUSE_RESOURCES_UNAVAILABLE: u32 = 506;
const ERROR_CAUSE_REQUEST_INITIATED: u32 = 507;
const ERROR_CAUSE_MULTIPLE_SESSION_SELECTION_UNSUPPORTED: u32 = 508;
const ERROR_CAUSE_LOCATION_INFO_REQUIRED: u32 = 509;

/// print-radius.c, errorcausetype.
const ERRORCAUSETYPE: &[(u32, &str)] = &[
    (
        ERROR_CAUSE_RESIDUAL_CONTEXT_REMOVED,
        "Residual Session Context Removed",
    ),
    (
        ERROR_CAUSE_INVALID_EAP_PACKET,
        "Invalid EAP Packet (Ignored)",
    ),
    (ERROR_CAUSE_UNSUPPORTED_ATTRIBUTE, "Unsupported Attribute"),
    (ERROR_CAUSE_MISSING_ATTRIBUTE, "Missing Attribute"),
    (
        ERROR_CAUSE_NAS_IDENTIFICATION_MISMATCH,
        "NAS Identification Mismatch",
    ),
    (ERROR_CAUSE_INVALID_REQUEST, "Invalid Request"),
    (ERROR_CAUSE_UNSUPPORTED_SERVICE, "Unsupported Service"),
    (ERROR_CAUSE_UNSUPPORTED_EXTENSION, "Unsupported Extension"),
    (
        ERROR_CAUSE_INVALID_ATTRIBUTE_VALUE,
        "Invalid Attribute Value",
    ),
    (
        ERROR_CAUSE_ADMINISTRATIVELY_PROHIBITED,
        "Administratively Prohibited",
    ),
    (
        ERROR_CAUSE_PROXY_REQUEST_NOT_ROUTABLE,
        "Request Not Routable (Proxy)",
    ),
    (
        ERROR_CAUSE_SESSION_CONTEXT_NOT_FOUND,
        "Session Context Not Found",
    ),
    (
        ERROR_CAUSE_SESSION_CONTEXT_NOT_REMOVABLE,
        "Session Context Not Removable",
    ),
    (
        ERROR_CAUSE_PROXY_PROCESSING_ERROR,
        "Other Proxy Processing Error",
    ),
    (ERROR_CAUSE_RESOURCES_UNAVAILABLE, "Resources Unavailable"),
    (ERROR_CAUSE_REQUEST_INITIATED, "Request Initiated"),
    (
        ERROR_CAUSE_MULTIPLE_SESSION_SELECTION_UNSUPPORTED,
        "Multiple Session Selection Unsupported",
    ),
    (ERROR_CAUSE_LOCATION_INFO_REQUIRED, "Location Info Required"),
];

const MIP6_INTEGRATED: u64 = 0x0000000000000001;
const LOCAL_HOME_AGENT_ASSIGNMENT: u64 = 0x0000000000000002;
const PMIP6_SUPPORTED: u64 = 0x0000010000000000;
const IP4_HOA_SUPPORTED: u64 = 0x0000020000000000;
const LOCAL_MAG_ROUTING_SUPPORTED: u64 = 0x0000040000000000;
const ASSIGN_LOCAL_IP: u64 = 0x0000080000000000;
const MIP4_SUPPORTED: u64 = 0x0000100000000000;
const OPTIMIZED_IDLE_MODE_MOBILITY: u64 = 0x0000200000000000;
const GTPV2_SUPPORTED: u64 = 0x0000400000000000;
const IP4_TRANSPORT_SUPPORTED: u64 = 0x0000800000000000;
const IP4_HOA_ONLY_SUPPORTED: u64 = 0x0001000000000000;
const INTER_MAG_ROUTING_SUPPORTED: u64 = 0x0002000000000000;

/// print-radius.c, mip6_feature_vector.
const MIP6_FEATURE_VECTOR: &[(u64, &str)] = &[
    (MIP6_INTEGRATED, "MIP6_INTEGRATED"),
    (LOCAL_HOME_AGENT_ASSIGNMENT, "LOCAL_HOME_AGENT_ASSIGNMENT"),
    (PMIP6_SUPPORTED, "PMIP6_SUPPORTED"),
    (IP4_HOA_SUPPORTED, "IP4_HOA_SUPPORTED"),
    (LOCAL_MAG_ROUTING_SUPPORTED, "LOCAL_MAG_ROUTING_SUPPORTED"),
    (ASSIGN_LOCAL_IP, "ASSIGN_LOCAL_IP"),
    (MIP4_SUPPORTED, "MIP4_SUPPORTED"),
    (OPTIMIZED_IDLE_MODE_MOBILITY, "OPTIMIZED_IDLE_MODE_MOBILITY"),
    (GTPV2_SUPPORTED, "GTPv2_SUPPORTED"),
    (IP4_TRANSPORT_SUPPORTED, "IP4_TRANSPORT_SUPPORTED"),
    (IP4_HOA_ONLY_SUPPORTED, "IP4_HOA_ONLY_SUPPORTED"),
    (INTER_MAG_ROUTING_SUPPORTED, "INTER_MAG_ROUTING_SUPPORTED"),
];

const OPERATOR_NAME_TADIG: u8 = 0x30;
const OPERATOR_NAME_REALM: u8 = 0x31;
const OPERATOR_NAME_E212: u8 = 0x32;
const OPERATOR_NAME_ICC: u8 = 0x33;

/// print-radius.c, operator_name_vector.
const OPERATOR_NAME_VECTOR: &[(u8, &str)] = &[
    (OPERATOR_NAME_TADIG, "TADIG"),
    (OPERATOR_NAME_REALM, "REALM"),
    (OPERATOR_NAME_E212, "E212"),
    (OPERATOR_NAME_ICC, "ICC"),
];

const LOCATION_INFORMATION_CODE_CIVIC: u8 = 0;
const LOCATION_INFORMATION_CODE_GEOSPATIAL: u8 = 1;

/// print-radius.c, location_information_code_vector.
const LOCATION_INFORMATION_CODE_VECTOR: &[(u8, &str)] = &[
    (LOCATION_INFORMATION_CODE_CIVIC, "Civic"),
    (LOCATION_INFORMATION_CODE_GEOSPATIAL, "Geospatial"),
];

const LOCATION_INFORMATION_ENTITY_USER: u8 = 0;
const LOCATION_INFORMATION_ENTITY_RADIUS: u8 = 1;

/// print-radius.c, location_information_entity_vector.
const LOCATION_INFORMATION_ENTITY_VECTOR: &[(u8, &str)] = &[
    (LOCATION_INFORMATION_ENTITY_USER, "User"),
    (LOCATION_INFORMATION_ENTITY_RADIUS, "RADIUS"),
];

/// print-radius.c, blpr_bm.
const BLPR_BM: &[(u16, &str)] = &[
    (0x0001, "MBZ-15"),
    (0x0002, "MBZ-14"),
    (0x0004, "MBZ-13"),
    (0x0008, "MBZ-12"),
    (0x0010, "MBZ-11"),
    (0x0020, "MBZ-10"),
    (0x0040, "MBZ-9"),
    (0x0080, "MBZ-8"),
    (0x0100, "MBZ-7"),
    (0x0200, "MBZ-6"),
    (0x0400, "MBZ-5"),
    (0x0800, "MBZ-4"),
    (0x1000, "MBZ-3"),
    (0x2000, "MBZ-2"),
    (0x4000, "MBZ-1"),
    (0x8000, "Retransmission Allowed"),
];

/// The printers of the attribute values, after the `print_func` members
/// of attr_type and named after the C functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Printer {
    String,
    Num,
    VendorAttr,
    Address,
    Address6,
    Netmask6,
    Mip6HomeLinkPrefix,
    OperatorName,
    LocationInformation,
    LocationData,
    BasicLocationPolicyRules,
    Time,
    Vector64,
    Strange,
}

/// A row of attr_type.
struct AttrType {
    name: &'static str,
    /// The names of the standard values, without the NULL that some
    /// arrays of the original start with.
    subtypes: &'static [&'static str],
    /// The value of the first name, 0 or 1.
    first_subtype: u32,
    print: Option<Printer>,
}

/// A row without standard values.
const fn attr(name: &'static str, print: Option<Printer>) -> AttrType {
    AttrType {
        name,
        subtypes: &[],
        first_subtype: 0,
        print,
    }
}

/// A row of a number with standard values from `first_subtype` on.
const fn attr_values(
    name: &'static str,
    subtypes: &'static [&'static str],
    first_subtype: u32,
) -> AttrType {
    AttrType {
        name,
        subtypes,
        first_subtype,
        print: Some(Printer::Num),
    }
}

// The tables below come from maint/radius_attrs.py.

/// print-radius.c, serv_type.
const SERV_TYPE_VALUES: &[&str] = &[
    "Login",
    "Framed",
    "Callback Login",
    "Callback Framed",
    "Outbound",
    "Administrative",
    "NAS Prompt",
    "Authenticate Only",
    "Callback NAS Prompt",
    "Call Check",
    "Callback Administrative",
    "Voice",
    "Fax",
    "Modem Relay",
    "IAPP-Register",
    "IAPP-AP-Check",
    "Authorize Only",
    "Framed-Management",
    "Additional-Authorization",
];

/// print-radius.c, frm_proto.
const FRM_PROTO_VALUES: &[&str] = &[
    "PPP",
    "SLIP",
    "ARAP",
    "Gandalf proprietary",
    "Xylogics IPX/SLIP",
    "X.75 Synchronous",
    "GPRS PDP Context",
];

/// print-radius.c, frm_routing.
const FRM_ROUTING_VALUES: &[&str] = &["None", "Send", "Listen", "Send&Listen"];

/// print-radius.c, frm_comp.
const FRM_COMP_VALUES: &[&str] = &["None", "VJ TCP/IP", "IPX", "Stac-LZS"];

/// print-radius.c, login_serv.
const LOGIN_SERV_VALUES: &[&str] = &[
    "Telnet",
    "Rlogin",
    "TCP Clear",
    "PortMaster(proprietary)",
    "LAT",
    "X.25-PAD",
    "X.25-T3POS",
    "Unassigned",
    "TCP Clear Quiet",
];

/// print-radius.c, term_action.
const TERM_ACTION_VALUES: &[&str] = &["Default", "RADIUS-Request"];

/// print-radius.c, acct_status.
const ACCT_STATUS_VALUES: &[&str] = &[
    "Start",
    "Stop",
    "Interim-Update",
    "Unassigned",
    "Unassigned",
    "Unassigned",
    "Accounting-On",
    "Accounting-Off",
    "Tunnel-Start",
    "Tunnel-Stop",
    "Tunnel-Reject",
    "Tunnel-Link-Start",
    "Tunnel-Link-Stop",
    "Tunnel-Link-Reject",
    "Failed",
];

/// print-radius.c, acct_auth.
const ACCT_AUTH_VALUES: &[&str] = &["RADIUS", "Local", "Remote", "Diameter"];

/// print-radius.c, acct_term.
const ACCT_TERM_VALUES: &[&str] = &[
    "User Request",
    "Lost Carrier",
    "Lost Service",
    "Idle Timeout",
    "Session Timeout",
    "Admin Reset",
    "Admin Reboot",
    "Port Error",
    "NAS Error",
    "NAS Request",
    "NAS Reboot",
    "Port Unneeded",
    "Port Preempted",
    "Port Suspended",
    "Service Unavailable",
    "Callback",
    "User Error",
    "Host Request",
    "Supplicant Restart",
    "Reauthentication Failure",
    "Port Reinitialized",
    "Port Administratively Disabled",
    "Lost Power",
];

/// print-radius.c, ingress_filters.
const INGRESS_FILTERS_VALUES: &[&str] = &["Enabled", "Disabled"];

/// print-radius.c, nas_port_type.
const NAS_PORT_TYPE_VALUES: &[&str] = &[
    "Async",
    "Sync",
    "ISDN Sync",
    "ISDN Async V.120",
    "ISDN Async V.110",
    "Virtual",
    "PIAFS",
    "HDLC Clear Channel",
    "X.25",
    "X.75",
    "G.3 Fax",
    "SDSL",
    "ADSL-CAP",
    "ADSL-DMT",
    "ISDN-DSL",
    "Ethernet",
    "xDSL",
    "Cable",
    "Wireless - Other",
    "Wireless - IEEE 802.11",
    "Token-Ring",
    "FDDI",
    "Wireless - CDMA200",
    "Wireless - UMTS",
    "Wireless - 1X-EV",
    "IAPP",
    "FTTP",
    "Wireless - IEEE 802.16",
    "Wireless - IEEE 802.20",
    "Wireless - IEEE 802.22",
    "PPPoA",
    "PPPoEoA",
    "PPPoEoE",
    "PPPoEoVLAN",
    "PPPoEoQinQ",
    "xPON",
    "Wireless - XGP",
    "WiMAX Pre-Release 8 IWK Function",
    "WIMAX-WIFI-IWK",
    "WIMAX-SFF",
    "WIMAX-HA-LMA",
    "WIMAX-DHCP",
    "WIMAX-LBS",
    "WIMAX-WVS",
];

/// print-radius.c, tunnel_type.
const TUNNEL_TYPE_VALUES: &[&str] = &[
    "PPTP",
    "L2F",
    "L2TP",
    "ATMP",
    "VTP",
    "AH",
    "IP-IP",
    "MIN-IP-IP",
    "ESP",
    "GRE",
    "DVS",
    "IP-in-IP Tunneling",
    "VLAN",
];

/// print-radius.c, tunnel_medium.
const TUNNEL_MEDIUM_VALUES: &[&str] = &[
    "IPv4",
    "IPv6",
    "NSAP",
    "HDLC",
    "BBN 1822",
    "802",
    "E.163",
    "E.164",
    "F.69",
    "X.121",
    "IPX",
    "Appletalk",
    "Decnet IV",
    "Banyan Vines",
    "E.164 with NSAP subaddress",
];

/// print-radius.c, arap_zone.
const ARAP_ZONE_VALUES: &[&str] = &[
    "Only access to dfl zone",
    "Use zone filter inc.",
    "Not used",
    "Use zone filter exc.",
];

/// print-radius.c, prompt.
const PROMPT_VALUES: &[&str] = &["No Echo", "Echo"];

/// print-radius.c, attr_type, indexed by the attribute type.
const ATTR_TYPES: &[AttrType] = &[
    attr("", None),
    attr("User-Name", Some(Printer::String)),
    attr("User-Password", None),
    attr("CHAP-Password", None),
    attr("NAS-IP-Address", Some(Printer::Address)),
    attr("NAS-Port", Some(Printer::Num)),
    attr_values("Service-Type", SERV_TYPE_VALUES, 1),
    attr_values("Framed-Protocol", FRM_PROTO_VALUES, 1),
    attr("Framed-IP-Address", Some(Printer::Address)),
    attr("Framed-IP-Netmask", Some(Printer::Address)),
    // ^ [0, 9] ^
    attr_values("Framed-Routing", FRM_ROUTING_VALUES, 0),
    attr("Filter-Id", Some(Printer::String)),
    attr("Framed-MTU", Some(Printer::Num)),
    attr_values("Framed-Compression", FRM_COMP_VALUES, 0),
    attr("Login-IP-Host", Some(Printer::Address)),
    attr_values("Login-Service", LOGIN_SERV_VALUES, 0),
    attr("Login-TCP-Port", Some(Printer::Num)),
    attr("Unassigned", None),
    attr("Reply-Message", Some(Printer::String)),
    attr("Callback-Number", Some(Printer::String)),
    // ^ [10, 19] ^
    attr("Callback-Id", Some(Printer::String)),
    attr("Unassigned", None),
    attr("Framed-Route", Some(Printer::String)),
    attr("Framed-IPX-Network", Some(Printer::Num)),
    attr("State", Some(Printer::String)),
    attr("Class", Some(Printer::String)),
    attr("Vendor-Specific", Some(Printer::VendorAttr)),
    attr("Session-Timeout", Some(Printer::Num)),
    attr("Idle-Timeout", Some(Printer::Num)),
    attr_values("Termination-Action", TERM_ACTION_VALUES, 0),
    // ^ [20, 29] ^
    attr("Called-Station-Id", Some(Printer::String)),
    attr("Calling-Station-Id", Some(Printer::String)),
    attr("NAS-Identifier", Some(Printer::String)),
    attr("Proxy-State", Some(Printer::String)),
    attr("Login-LAT-Service", Some(Printer::String)),
    attr("Login-LAT-Node", Some(Printer::String)),
    attr("Login-LAT-Group", Some(Printer::String)),
    attr("Framed-AppleTalk-Link", Some(Printer::Num)),
    attr("Framed-AppleTalk-Network", Some(Printer::Num)),
    attr("Framed-AppleTalk-Zone", Some(Printer::String)),
    // ^ [30, 39] ^
    attr_values("Acct-Status-Type", ACCT_STATUS_VALUES, 1),
    attr("Acct-Delay-Time", Some(Printer::Num)),
    attr("Acct-Input-Octets", Some(Printer::Num)),
    attr("Acct-Output-Octets", Some(Printer::Num)),
    attr("Acct-Session-Id", Some(Printer::String)),
    attr_values("Acct-Authentic", ACCT_AUTH_VALUES, 1),
    attr("Acct-Session-Time", Some(Printer::Num)),
    attr("Acct-Input-Packets", Some(Printer::Num)),
    attr("Acct-Output-Packets", Some(Printer::Num)),
    attr_values("Acct-Terminate-Cause", ACCT_TERM_VALUES, 1),
    // ^ [40, 49] ^
    attr("Acct-Multi-Session-Id", Some(Printer::String)),
    attr("Acct-Link-Count", Some(Printer::Num)),
    attr("Acct-Input-Gigawords", Some(Printer::Num)),
    attr("Acct-Output-Gigawords", Some(Printer::Num)),
    attr("Unassigned", None),
    attr("Event-Timestamp", Some(Printer::Time)),
    attr("Egress-VLANID", Some(Printer::Num)),
    attr_values("Ingress-Filters", INGRESS_FILTERS_VALUES, 1),
    attr("Egress-VLAN-Name", Some(Printer::String)),
    attr("User-Priority-Table", None),
    // ^ [50, 59] ^
    attr("CHAP-Challenge", Some(Printer::String)),
    attr_values("NAS-Port-Type", NAS_PORT_TYPE_VALUES, 0),
    attr("Port-Limit", Some(Printer::Num)),
    attr("Login-LAT-Port", Some(Printer::String)),
    attr_values("Tunnel-Type", TUNNEL_TYPE_VALUES, 1),
    attr_values("Tunnel-Medium-Type", TUNNEL_MEDIUM_VALUES, 1),
    attr("Tunnel-Client-Endpoint", Some(Printer::String)),
    attr("Tunnel-Server-Endpoint", Some(Printer::String)),
    attr("Acct-Tunnel-Connection", Some(Printer::String)),
    attr("Tunnel-Password", Some(Printer::String)),
    // ^ [60, 69] ^
    attr("ARAP-Password", Some(Printer::Strange)),
    attr("ARAP-Features", Some(Printer::Strange)),
    attr_values("ARAP-Zone-Access", ARAP_ZONE_VALUES, 1),
    attr("ARAP-Security", Some(Printer::String)),
    attr("ARAP-Security-Data", Some(Printer::String)),
    attr("Password-Retry", Some(Printer::Num)),
    attr_values("Prompt", PROMPT_VALUES, 0),
    attr("Connect-Info", Some(Printer::String)),
    attr("Configuration-Token", Some(Printer::String)),
    attr("EAP-Message", Some(Printer::String)),
    // ^ [70, 79] ^
    attr("Message-Authenticator", Some(Printer::String)),
    attr("Tunnel-Private-Group-ID", Some(Printer::String)),
    attr("Tunnel-Assignment-ID", Some(Printer::String)),
    attr("Tunnel-Preference", Some(Printer::Num)),
    attr("ARAP-Challenge-Response", Some(Printer::Strange)),
    attr("Acct-Interim-Interval", Some(Printer::Num)),
    attr("Acct-Tunnel-Packets-Lost", Some(Printer::Num)),
    attr("NAS-Port-Id", Some(Printer::String)),
    attr("Framed-Pool", Some(Printer::String)),
    attr("CUI", Some(Printer::String)),
    // ^ [80, 89] ^
    attr("Tunnel-Client-Auth-ID", Some(Printer::String)),
    attr("Tunnel-Server-Auth-ID", Some(Printer::String)),
    attr("NAS-Filter-Rule", Some(Printer::String)),
    attr("Unassigned", None),
    attr("Originating-Line-Info", None),
    attr("NAS-IPv6-Address", Some(Printer::Address6)),
    attr("Framed-Interface-ID", None),
    attr("Framed-IPv6-Prefix", Some(Printer::Netmask6)),
    attr("Login-IPv6-Host", Some(Printer::Address6)),
    attr("Framed-IPv6-Route", Some(Printer::String)),
    // ^ [90, 99] ^
    attr("Framed-IPv6-Pool", Some(Printer::String)),
    attr("Error-Cause", Some(Printer::Strange)),
    attr("EAP-Key-Name", None),
    attr("Digest-Response", Some(Printer::String)),
    attr("Digest-Realm", Some(Printer::String)),
    attr("Digest-Nonce", Some(Printer::String)),
    attr("Digest-Response-Auth", Some(Printer::String)),
    attr("Digest-Nextnonce", Some(Printer::String)),
    attr("Digest-Method", Some(Printer::String)),
    attr("Digest-URI", Some(Printer::String)),
    // ^ [100, 109] ^
    attr("Digest-Qop", Some(Printer::String)),
    attr("Digest-Algorithm", Some(Printer::String)),
    attr("Digest-Entity-Body-Hash", Some(Printer::String)),
    attr("Digest-CNonce", Some(Printer::String)),
    attr("Digest-Nonce-Count", Some(Printer::String)),
    attr("Digest-Username", Some(Printer::String)),
    attr("Digest-Opaque", Some(Printer::String)),
    attr("Digest-Auth-Param", Some(Printer::String)),
    attr("Digest-AKA-Auts", Some(Printer::String)),
    attr("Digest-Domain", Some(Printer::String)),
    // ^ [110, 119] ^
    attr("Digest-Stale", Some(Printer::String)),
    attr("Digest-HA1", Some(Printer::String)),
    attr("SIP-AOR", Some(Printer::String)),
    attr("Delegated-IPv6-Prefix", Some(Printer::Netmask6)),
    attr("MIP6-Feature-Vector", Some(Printer::Vector64)),
    attr("MIP6-Home-Link-Prefix", Some(Printer::Mip6HomeLinkPrefix)),
    attr("Operator-Name", Some(Printer::OperatorName)),
    attr("Location-Information", Some(Printer::LocationInformation)),
    attr("Location-Data", Some(Printer::LocationData)),
    attr(
        "Basic-Location-Policy-Rules",
        Some(Printer::BasicLocationPolicyRules),
    ),
    // ^ [120, 129] ^
];

/// The C form of PRINT_HEX in print-radius.c. Prints `len` bytes from
/// `offset` on in uppercase hexadecimal.
fn print_hex(ndo: &mut Netdissect, data: &[u8], offset: usize, len: usize) -> PrintResult {
    for i in offset..offset.saturating_add(len) {
        nd_print!(ndo, "{:02X}", get_u8(data, i)?)?;
    }
    Ok(())
}

/// Whether the `length` bytes of the value are in the capture, like
/// ND_TCHECK_LEN.
fn captured(data: &[u8], length: u32) -> bool {
    usize::try_from(length).is_ok_and(|length| tcheck_len(data, 0, length).is_ok())
}

/// Prints the tag of a tunnel attribute. A tag of 0 is unused.
fn print_tag(ndo: &mut Netdissect, tag: u8) -> PrintResult {
    if tag == 0 {
        nd_print!(ndo, "Tag[Unused] ")
    } else {
        nd_print!(ndo, "Tag[{tag}] ")
    }
}

/// Prints the tag byte of the egress VLAN attributes of RFC 4675.
fn print_vlan_tag(ndo: &mut Netdissect, tag: u8) -> PrintResult {
    nd_print!(
        ndo,
        "{} (0x{tag:02x}) ",
        tok2str(RFC4675_TAGGED_VALUES, tag).unwrap_or("Unknown tag")
    )
}

/// Prints the printable characters of up to `length` bytes from `offset`
/// on, with a dot for the others, up to a NUL.
fn print_chars(ndo: &mut Netdissect, data: &[u8], offset: usize, length: u32) -> PrintResult {
    for i in 0..usize::try_from(length).unwrap_or(usize::MAX) {
        let c = get_u8(data, offset.saturating_add(i))?;
        if c == 0 {
            break;
        }
        nd_print!(ndo, "{}", printable(c))?;
    }
    Ok(())
}

/// The character `c`, or a dot when it is not printable. print-radius.c
/// after ND_ASCII_ISPRINT.
fn printable(c: u8) -> char {
    if (0x20..=0x7e).contains(&c) {
        char::from(c)
    } else {
        '.'
    }
}

/// Prints a text attribute, after the tag, salt or EAP message that some
/// attributes start with. print-radius.c, print_attr_string.
fn print_attr_string(ndo: &mut Netdissect, data: &[u8], length: u32, code: u8) -> PrintResult {
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    let mut offset = 0;
    let mut length = length;
    match code {
        TUNNEL_PASS => {
            if length < 3 {
                return nd_print_trunc(ndo);
            }
            let tag = get_u8(data, 0)?;
            if tag != 0 && tag <= 0x1f {
                nd_print!(ndo, "Tag[{tag}] ")?;
            } else {
                nd_print!(ndo, "Tag[Unused] ")?;
            }
            nd_print!(ndo, "Salt {} ", get_be_u16(data, 1)?)?;
            offset = 3;
            length -= 3;
        }
        TUNNEL_CLIENT_END | TUNNEL_SERVER_END | TUNNEL_PRIV_GROUP | TUNNEL_ASSIGN_ID
        | TUNNEL_CLIENT_AUTH | TUNNEL_SERVER_AUTH => {
            // The original reads the tag before it checks the length, and
            // the length is never 0 here.
            let tag = get_u8(data, 0)?;
            if tag <= 0x1f {
                if length < 1 {
                    return nd_print_trunc(ndo);
                }
                print_tag(ndo, tag)?;
                offset = 1;
                length -= 1;
            }
        }
        EGRESS_VLAN_NAME => {
            if length < 1 {
                return nd_print_trunc(ndo);
            }
            print_vlan_tag(ndo, get_u8(data, 0)?)?;
            offset = 1;
            length -= 1;
        }
        EAP_MESSAGE => {
            if length < 1 {
                return nd_print_trunc(ndo);
            }
            return eap_print(ndo, data, length);
        }
        _ => {}
    }
    print_chars(ndo, data, offset, length)
}

/// Prints the vendor and the attributes of a Vendor-Specific attribute.
/// print-radius.c, print_vendor_attr.
fn print_vendor_attr(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if length < 4 {
        return nd_print_trunc(ndo);
    }
    let vendor_id = get_be_u32(data, 0)?;
    nd_print!(
        ndo,
        "Vendor: {} ({vendor_id})",
        tok2str(SMI_VALUES, vendor_id).unwrap_or("Unknown")
    )?;
    let mut offset = 4;
    let mut length = length - 4;
    while length >= 2 {
        let vendor_type = get_u8(data, offset)?;
        let vendor_length = get_u8(data, offset + 1)?;
        if vendor_length < 2 {
            return nd_print!(
                ndo,
                "\n\t    Vendor Attribute: {vendor_type}, Length: {vendor_length} \
                 (bogus, must be >= 2)"
            );
        }
        if u32::from(vendor_length) > length {
            return nd_print!(
                ndo,
                "\n\t    Vendor Attribute: {vendor_type}, Length: {vendor_length} \
                 (bogus, goes past end of vendor-specific attribute)"
            );
        }
        offset += 2;
        length -= 2;
        let value_length = vendor_length - 2;
        if tcheck_len(data, offset, usize::from(value_length)).is_err() {
            return nd_print_trunc(ndo);
        }
        nd_print!(
            ndo,
            "\n\t    Vendor Attribute: {vendor_type}, Length: {value_length}, Value: "
        )?;
        for _ in 0..value_length {
            nd_print!(ndo, "{}", printable(get_u8(data, offset)?))?;
            offset += 1;
        }
        length -= u32::from(value_length);
    }
    Ok(())
}

/// Prints a number of 32 bits, by its name when the attribute has standard
/// values. print-radius.c, print_attr_num.
fn print_attr_num(ndo: &mut Netdissect, data: &[u8], length: u32, code: u8) -> PrintResult {
    if length != 4 {
        return nd_print!(ndo, "ERROR: length {length} != 4");
    }
    let attr = ATTR_TYPES.get(usize::from(code));
    if let Some(attr) = attr.filter(|attr| !attr.subtypes.is_empty()) {
        let value = if code == TUNNEL_TYPE || code == TUNNEL_MEDIUM {
            print_tag(ndo, get_u8(data, 0)?)?;
            get_be_u24(data, 1)?
        } else {
            get_be_u32(data, 0)?
        };
        let name = value
            .checked_sub(attr.first_subtype)
            .and_then(|index| attr.subtypes.get(usize::try_from(index).ok()?));
        return match name {
            Some(name) => nd_print!(ndo, "{name}"),
            None => nd_print!(ndo, "#{value}"),
        };
    }
    match code {
        FRM_IPX => {
            let value = get_be_u32(data, 0)?;
            if value == 0xffff_fffe {
                nd_print!(ndo, "NAS Select")
            } else {
                nd_print!(ndo, "{value}")
            }
        }
        SESSION_TIMEOUT | IDLE_TIMEOUT | ACCT_DELAY | ACCT_SESSION_TIME | ACCT_INT_INTERVAL => {
            let timeout = get_be_u32(data, 0)?;
            if timeout < 60 {
                nd_print!(ndo, "{timeout:02} secs")
            } else if timeout < 3600 {
                nd_print!(ndo, "{:02}:{:02} min", timeout / 60, timeout % 60)
            } else {
                nd_print!(
                    ndo,
                    "{:02}:{:02}:{:02} hours",
                    timeout / 3600,
                    (timeout % 3600) / 60,
                    timeout % 60
                )
            }
        }
        FRM_ATALK_LINK | FRM_ATALK_NETWORK => match get_be_u32(data, 0)? {
            0 if code == FRM_ATALK_LINK => nd_print!(ndo, "Unnumbered"),
            0 => nd_print!(ndo, "NAS assigned"),
            value => nd_print!(ndo, "{value}"),
        },
        TUNNEL_PREFERENCE => {
            print_tag(ndo, get_u8(data, 0)?)?;
            nd_print!(ndo, "{}", get_be_u24(data, 1)?)
        }
        EGRESS_VLAN_ID => {
            print_vlan_tag(ndo, get_u8(data, 0)?)?;
            nd_print!(ndo, "{}", get_be_u24(data, 1)?)
        }
        _ => nd_print!(ndo, "{}", get_be_u32(data, 0)?),
    }
}

/// Prints an IPv4 address. print-radius.c, print_attr_address.
fn print_attr_address(ndo: &mut Netdissect, data: &[u8], length: u32, code: u8) -> PrintResult {
    if length != 4 {
        return nd_print!(ndo, "ERROR: length {length} != 4");
    }
    if code == FRM_IPADDR || code == LOG_IPHOST {
        match get_be_u32(data, 0)? {
            0xffff_ffff => return nd_print!(ndo, "User Selected"),
            0xffff_fffe => return nd_print!(ndo, "NAS Select"),
            _ => {}
        }
    }
    let text = get_ipaddr_string(ndo, data, 0)?;
    nd_print!(ndo, "{text}")
}

/// Prints an IPv6 address. print-radius.c, print_attr_address6.
fn print_attr_address6(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if length != 16 {
        return nd_print!(ndo, "ERROR: length {length} != 16");
    }
    let text = get_ip6addr_string(ndo, data, 0)?;
    nd_print!(ndo, "{text}")
}

/// Prints an IPv6 prefix of RFC 3162 whose address may be shorter than 16
/// bytes. print-radius.c, print_attr_netmask6.
fn print_attr_netmask6(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if !(2..=18).contains(&length) {
        return nd_print!(ndo, "ERROR: length {length} not in range (2..18)");
    }
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    let prefix_len = get_u8(data, 1)?;
    if prefix_len > 128 {
        return nd_print!(ndo, "ERROR: netmask {prefix_len} not in range (0..128)");
    }
    // The bytes past the address are zero.
    let mut addr = [0; 16];
    for (i, byte) in addr
        .iter_mut()
        .enumerate()
        .take(usize::try_from(length - 2).unwrap_or(0))
    {
        *byte = get_u8(data, 2 + i)?;
    }
    let text = get_ip6addr_string(ndo, &addr, 0)?;
    nd_print!(ndo, "{text}/{prefix_len}")?;
    if u32::from(prefix_len) > 8 * (length - 2) {
        nd_print!(ndo, " (inconsistent prefix length)")?;
    }
    Ok(())
}

/// Prints the home link prefix of Mobile IPv6. print-radius.c,
/// print_attr_mip6_home_link_prefix.
fn print_attr_mip6_home_link_prefix(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if length != 17 {
        return nd_print!(ndo, "ERROR: length {length} != 17");
    }
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    let prefix_len = get_u8(data, 0)?;
    if prefix_len > 128 {
        return nd_print!(ndo, "ERROR: netmask {prefix_len} not in range (0..128)");
    }
    let text = get_ip6addr_string(ndo, data, 1)?;
    nd_print!(ndo, "{text}/{prefix_len}")
}

/// Prints the namespace and the name of an operator. print-radius.c,
/// print_attr_operator_name.
fn print_attr_operator_name(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    if length < 2 {
        return nd_print!(ndo, "ERROR: length {length} < 2");
    }
    let namespace = get_u8(data, 0)?;
    match tok2str(OPERATOR_NAME_VECTOR, namespace) {
        Some(name) => nd_print!(ndo, "[{name}] ")?,
        None => nd_print!(ndo, "[unknown namespace {namespace}] ")?,
    }
    nd_printn(ndo, data, 1, length - 1)?;
    Ok(())
}

/// The name of `value` in `table`, or "Unknown (value)".
fn name_or_unknown(table: &[(u8, &'static str)], value: u8) -> String {
    tok2str(table, value).map_or_else(|| format!("Unknown ({value})"), str::to_owned)
}

/// Prints the location information of RFC 5580. print-radius.c,
/// print_attr_location_information.
fn print_attr_location_information(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    if length < 21 {
        return nd_print!(ndo, "ERROR: length {length} < 21");
    }
    nd_print!(
        ndo,
        "index {}, code {}, entity {}, ",
        get_be_u16(data, 0)?,
        name_or_unknown(LOCATION_INFORMATION_CODE_VECTOR, get_u8(data, 2)?),
        name_or_unknown(LOCATION_INFORMATION_ENTITY_VECTOR, get_u8(data, 3)?)
    )?;
    nd_print!(ndo, "sighting time ")?;
    p_ntp_time(ndo, data, 4)?;
    nd_print!(ndo, ", time to live ")?;
    p_ntp_time(ndo, data, 12)?;
    nd_print!(ndo, ", method \"")?;
    nd_printn(ndo, data, 20, length - 20)?;
    nd_print!(ndo, "\"")
}

/// Prints the location data of RFC 5580 as a dump. print-radius.c,
/// print_attr_location_data.
fn print_attr_location_data(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    if length < 3 {
        return nd_print!(ndo, "ERROR: length {length} < 3");
    }
    nd_print!(ndo, "index {}, location", get_be_u16(data, 0)?)?;
    // The layout of the location depends on the code of an earlier
    // Location-Information attribute, so the original dumps it.
    hex_and_ascii_print(ndo, "\n\t    ", after(data, 2), length - 2)
}

/// Prints the basic location policy rules of RFC 5580. print-radius.c,
/// print_basic_location_policy_rules.
fn print_basic_location_policy_rules(
    ndo: &mut Netdissect,
    data: &[u8],
    length: u32,
) -> PrintResult {
    if !captured(data, length) {
        return nd_print_trunc(ndo);
    }
    if length < 10 {
        return nd_print!(ndo, "ERROR: length {length} < 10");
    }
    let flags = bittok2str(BLPR_BM, u32::from(get_be_u16(data, 0)?));
    nd_print!(ndo, "flags [{}], ", flags.as_deref().unwrap_or("none"))?;
    nd_print!(ndo, "retention expires ")?;
    p_ntp_time(ndo, data, 2)?;
    if length > 10 {
        nd_print!(ndo, ", note well \"")?;
        nd_printn(ndo, data, 10, length - 10)?;
        nd_print!(ndo, "\"")?;
    }
    Ok(())
}

/// Prints seconds since 1970 like ctime. print-radius.c, print_attr_time.
fn print_attr_time(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if length != 4 {
        return nd_print!(ndo, "ERROR: length {length} != 4");
    }
    let text = ctime(i64::from(get_be_u32(data, 0)?));
    nd_print!(ndo, "{text}")
}

/// Prints the names of the bits set in the feature vector of Mobile IPv6.
/// Unknown bits are left out. print-radius.c, print_attr_vector64.
fn print_attr_vector64(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    if length != 8 {
        return nd_print!(ndo, "ERROR: length {length} != 8");
    }
    // The bracket comes before the value is read, so a cut value leaves it
    // open.
    nd_print!(ndo, "[")?;
    let value = get_be_u64(data, 0)?;
    let names: Vec<&str> = MIP6_FEATURE_VECTOR
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    nd_print!(ndo, "{}]", names.join(", "))
}

/// Prints the ARAP attributes in hexadecimal and the error causes.
/// print-radius.c, print_attr_strange.
fn print_attr_strange(ndo: &mut Netdissect, data: &[u8], length: u32, code: u8) -> PrintResult {
    match code {
        ARAP_PASS => {
            if length != 16 {
                return nd_print!(ndo, "ERROR: length {length} != 16");
            }
            nd_print!(ndo, "User_challenge (")?;
            print_hex(ndo, data, 0, 8)?;
            nd_print!(ndo, ") User_resp(")?;
            print_hex(ndo, data, 8, 8)?;
            nd_print!(ndo, ")")
        }
        ARAP_FEATURES => {
            if length != 14 {
                return nd_print!(ndo, "ERROR: length {length} != 14");
            }
            if get_u8(data, 0)? != 0 {
                nd_print!(ndo, "User can change password")?;
            } else {
                nd_print!(ndo, "User cannot change password")?;
            }
            nd_print!(ndo, ", Min password length: {}", get_u8(data, 1)?)?;
            nd_print!(ndo, ", created at: ")?;
            print_hex(ndo, data, 2, 4)?;
            nd_print!(ndo, ", expires in: ")?;
            print_hex(ndo, data, 6, 4)?;
            nd_print!(ndo, ", Current Time: ")?;
            print_hex(ndo, data, 10, 4)
        }
        ARAP_CHALLENGE_RESP => {
            // The message of the original names the wrong comparison.
            if length < 8 {
                return nd_print!(ndo, "ERROR: length {length} != 8");
            }
            print_hex(ndo, data, 0, 8)
        }
        ERROR_CAUSE => {
            if length != 4 {
                return nd_print!(ndo, "Error: length {length} != 4");
            }
            let cause = get_be_u32(data, 0)?;
            match tok2str(ERRORCAUSETYPE, cause) {
                Some(name) => nd_print!(ndo, "Error cause {cause}: {name}"),
                None => nd_print!(ndo, "Error cause {cause}: Error-Cause {cause} not known"),
            }
        }
        _ => Ok(()),
    }
}

/// Prints the value of an attribute of type `code` with the printer of its
/// row. The data run to the end of the capture, past the `length` bytes
/// of the value, like the pointer of the original.
fn print_value(
    ndo: &mut Netdissect,
    printer: Printer,
    data: &[u8],
    length: u32,
    code: u8,
) -> PrintResult {
    match printer {
        Printer::String => print_attr_string(ndo, data, length, code),
        Printer::Num => print_attr_num(ndo, data, length, code),
        Printer::VendorAttr => print_vendor_attr(ndo, data, length),
        Printer::Address => print_attr_address(ndo, data, length, code),
        Printer::Address6 => print_attr_address6(ndo, data, length),
        Printer::Netmask6 => print_attr_netmask6(ndo, data, length),
        Printer::Mip6HomeLinkPrefix => print_attr_mip6_home_link_prefix(ndo, data, length),
        Printer::OperatorName => print_attr_operator_name(ndo, data, length),
        Printer::LocationInformation => print_attr_location_information(ndo, data, length),
        Printer::LocationData => print_attr_location_data(ndo, data, length),
        Printer::BasicLocationPolicyRules => print_basic_location_policy_rules(ndo, data, length),
        Printer::Time => print_attr_time(ndo, data, length),
        Printer::Vector64 => print_attr_vector64(ndo, data, length),
        Printer::Strange => print_attr_strange(ndo, data, length, code),
    }
}

/// Prints the attributes in the `length` bytes of `attrs`. print-radius.c,
/// radius_attrs_print.
fn radius_attrs_print(ndo: &mut Netdissect, attrs: &[u8], length: u32) -> PrintResult {
    let mut offset = 0;
    let mut length = length;
    while length > 0 {
        if length < 2 || tcheck_len(attrs, offset, 2).is_err() {
            return nd_print_trunc(ndo);
        }
        let code = get_u8(attrs, offset)?;
        let len = get_u8(attrs, offset + 1)?;
        let attr = ATTR_TYPES.get(usize::from(code));
        let name = match attr {
            Some(attr) if code != 0 => attr.name,
            _ => "Unknown",
        };
        nd_print!(ndo, "\n\t  {name} Attribute ({code}), length: {len}")?;
        if len < 2 {
            return nd_print!(ndo, " (bogus, must be >= 2)");
        }
        if u32::from(len) > length {
            return nd_print!(ndo, " (bogus, goes past end of packet)");
        }
        nd_print!(ndo, ", Value: ")?;
        let value_len = u32::from(len - 2);
        if let Some(printer) = attr.and_then(|attr| attr.print)
            && len > 2
        {
            print_value(ndo, printer, after(attrs, offset + 2), value_len, code)?;
        }
        if ndo.vflag > 1 {
            print_unknown_data(ndo, attrs, offset + 2, "\n\t    ", value_len)?;
        }
        length -= u32::from(len);
        offset += usize::from(len);
    }
    Ok(())
}

/// Prints the RADIUS message in `dat`, which UDP says has `length` bytes.
/// print-radius.c, radius_print.
pub fn radius_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "radius";
    if tcheck_len(dat, 0, usize::from(MIN_RADIUS_LEN)).is_err() {
        return nd_print_trunc(ndo);
    }
    let len = get_be_u16(dat, 2)?;
    if len < MIN_RADIUS_LEN {
        return nd_print_trunc(ndo);
    }
    let len = u32::from(len).min(length);
    let code = get_u8(dat, 0)?;
    let command = tok2str(RADIUS_COMMAND_VALUES, code).unwrap_or("Unknown Command");
    let id = get_u8(dat, 1)?;
    if ndo.vflag < 1 {
        return nd_print!(
            ndo,
            "RADIUS, {command} ({code}), id: 0x{id:02x} length: {len}"
        );
    }
    nd_print!(
        ndo,
        "RADIUS, length: {len}\n\t{command} ({code}), id: 0x{id:02x}, Authenticator: "
    )?;
    for i in 4..4 + AUTH_LEN {
        nd_print!(ndo, "{:02x}", get_u8(dat, i)?)?;
    }
    let header_len = u32::from(MIN_RADIUS_LEN);
    if len > header_len {
        radius_attrs_print(
            ndo,
            after(dat, usize::from(MIN_RADIUS_LEN)),
            len - header_len,
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    /// The strings of the array `name` in print-radius.c, without the NULL
    /// that some arrays start with. The arrays there have their first
    /// entry on the line of the name, so upstream_test::c_strings does not
    /// read them.
    fn c_array<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        let start = format!("*{name}[]={{");
        let body = source.split_once(&start).expect(name).1;
        let body = body.split_once("};").expect(name).0;
        body.lines()
            .map(|line| line.split_once("/*").map_or(line, |(code, _)| code))
            .flat_map(|line| line.split(','))
            .map(str::trim)
            .filter_map(|item| item.strip_prefix('"')?.strip_suffix('"'))
            .collect()
    }

    /// The variant of Printer for a C function such as print_attr_num, like
    /// maint/radius_attrs.py.
    fn printer_name(function: &str) -> String {
        let name = function
            .strip_prefix("print_attr_")
            .or_else(|| function.strip_prefix("print_"))
            .expect(function);
        name.split('_')
            .map(|part| {
                let mut chars = part.chars();
                let first = chars.next().expect(function).to_ascii_uppercase();
                std::iter::once(first).chain(chars).collect::<String>()
            })
            .collect()
    }

    #[test]
    fn tables_match_the_original() {
        let source = read("print-radius.c");
        let defines = c_defines(&source);
        assert_eq!(
            c_table_values(&source, "radius_command_values", &defines),
            values(RADIUS_COMMAND_VALUES)
        );
        assert_eq!(
            c_table_values(&source, "rfc4675_tagged", &defines),
            values(RFC4675_TAGGED_VALUES)
        );
        assert_eq!(
            c_table_values(&source, "errorcausetype", &defines),
            values(ERRORCAUSETYPE)
        );
        assert_eq!(
            c_table_values(&source, "mip6_feature_vector", &defines),
            values(MIP6_FEATURE_VECTOR)
        );
        for (name, table) in [
            ("operator_name_vector", OPERATOR_NAME_VECTOR),
            (
                "location_information_code_vector",
                LOCATION_INFORMATION_CODE_VECTOR,
            ),
            (
                "location_information_entity_vector",
                LOCATION_INFORMATION_ENTITY_VECTOR,
            ),
        ] {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
        assert_eq!(
            c_table_values(&source, "blpr_bm", &defines),
            values(BLPR_BM)
        );
        for (name, value) in [
            ("FRM_IPADDR", FRM_IPADDR),
            ("LOG_IPHOST", LOG_IPHOST),
            ("FRM_IPX", FRM_IPX),
            ("SESSION_TIMEOUT", SESSION_TIMEOUT),
            ("IDLE_TIMEOUT", IDLE_TIMEOUT),
            ("FRM_ATALK_LINK", FRM_ATALK_LINK),
            ("FRM_ATALK_NETWORK", FRM_ATALK_NETWORK),
            ("ACCT_DELAY", ACCT_DELAY),
            ("ACCT_SESSION_TIME", ACCT_SESSION_TIME),
            ("EGRESS_VLAN_ID", EGRESS_VLAN_ID),
            ("EGRESS_VLAN_NAME", EGRESS_VLAN_NAME),
            ("TUNNEL_TYPE", TUNNEL_TYPE),
            ("TUNNEL_MEDIUM", TUNNEL_MEDIUM),
            ("TUNNEL_CLIENT_END", TUNNEL_CLIENT_END),
            ("TUNNEL_SERVER_END", TUNNEL_SERVER_END),
            ("TUNNEL_PASS", TUNNEL_PASS),
            ("ARAP_PASS", ARAP_PASS),
            ("ARAP_FEATURES", ARAP_FEATURES),
            ("EAP_MESSAGE", EAP_MESSAGE),
            ("TUNNEL_PRIV_GROUP", TUNNEL_PRIV_GROUP),
            ("TUNNEL_ASSIGN_ID", TUNNEL_ASSIGN_ID),
            ("TUNNEL_PREFERENCE", TUNNEL_PREFERENCE),
            ("ARAP_CHALLENGE_RESP", ARAP_CHALLENGE_RESP),
            ("ACCT_INT_INTERVAL", ACCT_INT_INTERVAL),
            ("TUNNEL_CLIENT_AUTH", TUNNEL_CLIENT_AUTH),
            ("TUNNEL_SERVER_AUTH", TUNNEL_SERVER_AUTH),
            ("ERROR_CAUSE", ERROR_CAUSE),
            ("MIN_RADIUS_LEN", 20),
        ] {
            assert_eq!(defines.get(name), Some(&u64::from(value)), "{name}");
        }
    }

    #[test]
    fn attribute_table_matches_the_original() {
        let source = read("print-radius.c");
        let body = source.split_once("} attr_type[]=").expect("attr_type").1;
        let body = body.split_once("};").expect("attr_type").0;
        let rows: Vec<Vec<&str>> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix('{')?.split_once('}'))
            .map(|(row, _)| row.split(',').map(str::trim).collect())
            .collect();
        assert_eq!(rows.len(), ATTR_TYPES.len());
        for (code, (row, attr)) in rows.iter().zip(ATTR_TYPES).enumerate() {
            let [name, subtypes, size, first, function] = row[..] else {
                panic!("row {code}: {row:?}");
            };
            let name = name.trim_matches('"');
            assert_eq!(attr.name, if name == "NULL" { "" } else { name }, "{code}");
            let printer = attr.print.map(|printer| format!("{printer:?}"));
            let expected = (function != "NULL").then(|| printer_name(function));
            assert_eq!(printer, expected, "{code}");
            if subtypes == "NULL" {
                assert!(attr.subtypes.is_empty(), "{code}");
                continue;
            }
            assert_eq!(attr.subtypes, c_array(&source, subtypes), "{code}");
            // A table with NULL first leaves it out of its size, which makes
            // the valid values first..first+len of the port.
            let first: u32 = first.parse().expect("first");
            assert_eq!(attr.first_subtype, first, "{code}");
            let tam = format!("TAM_SIZE({subtypes})");
            let expected_size = if first == 1 { format!("{tam}-1") } else { tam };
            assert_eq!(size.replace(' ', ""), expected_size, "{code}");
            assert_eq!(
                source.contains(&format!("*{subtypes}[]={{ NULL,")),
                first == 1,
                "{code}"
            );
        }
    }

    /// The output of radius_print for `data` with `vflag`, with the marker
    /// of the original for a cut packet.
    fn radius(data: &[u8], vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let length = u32::try_from(data.len()).expect("small");
            if let Err(Stop::Truncated) = radius_print(&mut ndo, data, length) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// A message with code 1, id 5, a zero authenticator and `attrs`.
    fn message(attrs: &[u8]) -> Vec<u8> {
        let len = u16::try_from(20 + attrs.len()).expect("small");
        let mut data = vec![1, 5];
        data.extend(len.to_be_bytes());
        data.extend([0; 16]);
        data.extend(attrs);
        data
    }

    /// The verbose output for the attribute of `code` with `value`, after
    /// ", Value: ".
    fn value(code: u8, value: &[u8]) -> String {
        let len = u8::try_from(value.len() + 2).expect("small");
        let text = radius(&message(&[&[code, len][..], value].concat()), 1);
        let (_, value) = text.split_once(", Value: ").expect("value");
        value.to_owned()
    }

    #[test]
    fn headers() {
        let data = message(&[]);
        assert_eq!(
            radius(&data, 0),
            "RADIUS, Access-Request (1), id: 0x05 length: 20"
        );
        assert_eq!(
            radius(&data, 1),
            format!(
                "RADIUS, length: 20\n\tAccess-Request (1), id: 0x05, Authenticator: {}",
                "00".repeat(16)
            )
        );
        let mut data = message(&[]);
        data[0] = 99;
        assert!(radius(&data, 0).starts_with("RADIUS, Unknown Command (99)"));
        // A length below the header, and a header cut short.
        data[3] = 19;
        assert_eq!(radius(&data, 0), " [|radius]");
        assert_eq!(radius(&message(&[])[..19], 0), " [|radius]");
        // The UDP length limits the length of the message.
        let mut data = message(&[1, 3, b'a']);
        data[3] = 200;
        assert_eq!(
            radius(&data, 0),
            "RADIUS, Access-Request (1), id: 0x05 length: 23"
        );
    }

    #[test]
    fn attribute_headers() {
        let text = radius(&message(&[0, 2, 200, 2, 1, 1]), 1);
        let attrs = text.split_once("Authenticator: ").expect("attrs").1;
        assert_eq!(
            attrs,
            format!(
                "{}\n\t  Unknown Attribute (0), length: 2, Value: \
                 \n\t  Unknown Attribute (200), length: 2, Value: \
                 \n\t  User-Name Attribute (1), length: 1 (bogus, must be >= 2)",
                "00".repeat(16)
            )
        );
        let text = radius(&message(&[1, 9, b'a']), 1);
        assert!(text.ends_with("length: 9 (bogus, goes past end of packet)"));
        // One byte left over, as in radius_attr_asan.out.
        let text = radius(&message(&[1, 3, b'a', 7]), 1);
        assert!(text.ends_with("User-Name Attribute (1), length: 3, Value: a [|radius]"));
        // The hex dump of -vv.
        let text = radius(&message(&[1, 4, b'a', b'b']), 2);
        assert!(text.ends_with("Value: ab\n\t    0x0000:  6162"));
    }

    #[test]
    fn strings() {
        assert_eq!(value(1, b"user\x01\0x"), "user.");
        assert_eq!(value(69, &[5, 1, 2, b'p']), "Tag[5] Salt 258 p");
        assert_eq!(value(69, &[0x20, 1, 2]), "Tag[Unused] Salt 258 ");
        assert_eq!(value(69, &[1, 2]), " [|radius]");
        assert_eq!(value(81, &[0, b'g']), "Tag[Unused] g");
        assert_eq!(value(81, &[3, b'g']), "Tag[3] g");
        assert_eq!(value(81, b"group"), "group");
        assert_eq!(value(58, b"1vlan"), "Tagged (0x31) vlan");
        assert_eq!(value(58, b"3v"), "Unknown tag (0x33) v");
        assert_eq!(value(79, &[3, 1, 0, 4]), "Success (3), id 1, len 4");
        assert_eq!(value(79, &[1, 1, 0, 9]), "EAP fragment?");
        assert_eq!(
            value(26, &[0, 0, 0, 9, 1, 4, b'a', 0]),
            "Vendor: Cisco (9)\n\t    Vendor Attribute: 1, Length: 2, Value: a."
        );
        assert_eq!(
            value(26, &[0, 0, 0, 9, 1, 1]),
            "Vendor: Cisco (9)\n\t    Vendor Attribute: 1, Length: 1 (bogus, must be >= 2)"
        );
        assert_eq!(
            value(26, &[0, 0, 0, 9, 1, 3]),
            "Vendor: Cisco (9)\n\t    Vendor Attribute: 1, Length: 3 \
             (bogus, goes past end of vendor-specific attribute)"
        );
        assert_eq!(value(26, &[0, 0, 0]), " [|radius]");
    }

    #[test]
    fn numbers() {
        assert_eq!(value(5, &[0, 0, 1, 0]), "256");
        assert_eq!(value(5, &[0, 1]), "ERROR: length 2 != 4");
        assert_eq!(value(6, &[0, 0, 0, 1]), "Login");
        assert_eq!(value(6, &[0, 0, 0, 0]), "#0");
        assert_eq!(value(6, &[0, 0, 0, 20]), "#20");
        assert_eq!(value(6, &[0, 0, 0, 19]), "Additional-Authorization");
        assert_eq!(value(10, &[0, 0, 0, 0]), "None");
        assert_eq!(value(10, &[0, 0, 0, 4]), "#4");
        assert_eq!(value(64, &[0, 0, 0, 3]), "Tag[Unused] L2TP");
        assert_eq!(value(65, &[2, 0, 0, 1]), "Tag[2] IPv4");
        assert_eq!(value(23, &[0xff, 0xff, 0xff, 0xfe]), "NAS Select");
        assert_eq!(value(27, &[0, 0, 0, 5]), "05 secs");
        assert_eq!(value(27, &[0, 0, 0, 61]), "01:01 min");
        assert_eq!(value(27, &[0, 0, 0x0e, 0x11]), "01:00:01 hours");
        assert_eq!(value(37, &[0, 0, 0, 0]), "Unnumbered");
        assert_eq!(value(38, &[0, 0, 0, 0]), "NAS assigned");
        assert_eq!(value(38, &[0, 0, 0, 7]), "7");
        assert_eq!(value(83, &[1, 0, 0, 7]), "Tag[1] 7");
        assert_eq!(value(56, &[0x32, 0, 0, 7]), "Untagged (0x32) 7");
        assert_eq!(
            value(55, &[0x3b, 0x9a, 0xca, 0]),
            "Sun Sep  9 01:46:40 2001"
        );
        assert_eq!(value(55, &[0; 3]), "ERROR: length 3 != 4");
        assert_eq!(
            value(124, &[0, 0x01, 0, 0, 0, 0, 0, 0x03]),
            "[MIP6_INTEGRATED, LOCAL_HOME_AGENT_ASSIGNMENT, IP4_HOA_ONLY_SUPPORTED]"
        );
        assert_eq!(value(124, &[0; 8]), "[]");
        // A value that the capture cuts leaves the bracket open.
        let data = message(&[124, 10, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.vflag = 1;
        if let Err(Stop::Truncated) = radius_print(&mut ndo, &data[..26], 30) {
            nd_print_trunc(&mut ndo).expect("printed");
        }
        let text = String::from_utf8(out).expect("text");
        assert!(text.ends_with(", Value: [ [|radius]"), "{text}");
    }

    #[test]
    fn addresses() {
        assert_eq!(value(4, &[10, 0, 0, 1]), "10.0.0.1");
        assert_eq!(value(8, &[0xff; 4]), "User Selected");
        assert_eq!(value(14, &[0xff, 0xff, 0xff, 0xfe]), "NAS Select");
        assert_eq!(value(4, &[10, 0, 0]), "ERROR: length 3 != 4");
        let mut addr = vec![0x20, 1, 0xd, 0xb8];
        addr.extend([0; 12]);
        assert_eq!(value(95, &addr), "2001:db8::");
        assert_eq!(value(97, &[0, 32, 0x20, 1, 0xd, 0xb8]), "2001:db8::/32");
        assert_eq!(
            value(97, &[0, 64, 0x20, 1]),
            "2001::/64 (inconsistent prefix length)"
        );
        assert_eq!(
            value(97, &[0, 129]),
            "ERROR: netmask 129 not in range (0..128)"
        );
        assert_eq!(value(97, &[0]), "ERROR: length 1 not in range (2..18)");
        assert_eq!(value(125, &[&[48][..], &addr].concat()), "2001:db8::/48");
        assert_eq!(value(125, &addr), "ERROR: length 16 != 17");
    }

    #[test]
    fn locations_and_operators() {
        assert_eq!(value(126, b"1example"), "[REALM] example");
        assert_eq!(value(126, b"9x"), "[unknown namespace 57] x");
        assert_eq!(value(126, b"1"), "ERROR: length 1 < 2");
        let mut info = vec![0, 1, 0, 1];
        info.extend([0; 16]);
        info.extend(b"GPS");
        assert_eq!(
            value(127, &info),
            "index 1, code Civic, entity RADIUS, sighting time 0.000000000, \
             time to live 0.000000000, method \"GPS\""
        );
        info[2] = 9;
        assert!(value(127, &info).starts_with("index 1, code Unknown (9),"));
        assert_eq!(value(127, &info[..20]), "ERROR: length 20 < 21");
        // The hex column of hex_and_ascii_print is 40 characters wide.
        assert_eq!(
            value(128, &[0, 2, b'a']),
            format!("index 2, location\n\t    0x0000:  61{}  a", " ".repeat(37))
        );
        assert_eq!(value(128, &[0, 2]), "ERROR: length 2 < 3");
        let mut rules = vec![0x80, 0x01];
        rules.extend([0; 8]);
        assert_eq!(
            value(129, &rules),
            "flags [MBZ-15, Retransmission Allowed], retention expires 0.000000000"
        );
        rules.extend(b"no");
        assert!(value(129, &rules).ends_with(", note well \"no\""));
        assert_eq!(value(129, &[0; 9]), "ERROR: length 9 < 10");
    }

    #[test]
    fn strange_values() {
        let pass: Vec<u8> = (0..16).collect();
        assert_eq!(
            value(70, &pass),
            "User_challenge (0001020304050607) User_resp(08090A0B0C0D0E0F)"
        );
        assert_eq!(value(70, &pass[..8]), "ERROR: length 8 != 16");
        assert_eq!(
            value(71, &pass[..14]),
            "User cannot change password, Min password length: 1, \
             created at: 02030405, expires in: 06070809, Current Time: 0A0B0C0D"
        );
        assert_eq!(value(84, &pass[..9]), "0001020304050607");
        assert_eq!(value(84, &pass[..7]), "ERROR: length 7 != 8");
        assert_eq!(
            value(101, &[0, 0, 0, 201]),
            "Error cause 201: Residual Session Context Removed"
        );
        assert_eq!(
            value(101, &[0, 0, 0, 1]),
            "Error cause 1: Error-Cause 1 not known"
        );
        assert_eq!(value(101, &[0, 1]), "Error: length 2 != 4");
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        for code in 0..=255u8 {
            let mut attrs = vec![code, 20];
            attrs.extend([0xff; 18]);
            let data = message(&attrs);
            for cut in 0..=data.len() {
                for len in [0, 1, 2, 3, 4, 6, 10, 18, 19, 20, 0xff] {
                    let mut data = data[..cut].to_vec();
                    if let Some(byte) = data.get_mut(21) {
                        *byte = len;
                    }
                    for vflag in 0..3 {
                        radius(&data, vflag);
                    }
                }
            }
        }
    }
}
