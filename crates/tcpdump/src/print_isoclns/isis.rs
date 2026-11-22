// Copyright (c) 1992, 1993, 1994, 1995, 1996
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
//
// Original code by Matt Thomas, Digital Equipment Corporation
//
// Extensively modified by Hannes Gredler (hannes@gredler.at) for more
// complete IS-IS & CLNP support.
//
// specification:
//
// CLNP: ISO 8473 (respective ITU version is at https://www.itu.int/rec/T-REC-X.233/en/)
// ES-IS: ISO 9542
// IS-IS: ISO 10589

//! IS-IS, the part of print-isoclns.c from isis_print_mcid to isis_print.

#![deny(clippy::indexing_slicing)]

use super::osi_print_cksum;
use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string, get_isonsap_string};
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::gmpls::{
    DIFFSERV_TE_BC_VALUES, GMPLS_ENCODING_VALUES, GMPLS_LINK_PROT_VALUES, GMPLS_PSC1, GMPLS_PSC2,
    GMPLS_PSC3, GMPLS_PSC4, GMPLS_SWITCH_CAP_TSC_INDICATION_VALUES, GMPLS_SWITCH_CAP_VALUES,
    GMPLS_TSC,
};
use crate::netdissect::{Goto, MAC_ADDR_LEN, Netdissect, PrintResult, Stop, nd_print, tcheck};
use crate::nlpid::NLPID_VALUES;
use crate::oui::OUI_VALUES;
use crate::signature::{SIGNATURE_CHECK_VALUES, clear_field, signature_verify};
use crate::util_print::{
    bittok2str, mask2plen, nd_print_invalid, nd_print_trunc, nd_printjnp, print_unknown_data,
    printf_fixed, tok2str,
};

const SYSTEM_ID_LEN: usize = MAC_ADDR_LEN;
const NODE_ID_LEN: usize = SYSTEM_ID_LEN + 1;
const LSP_ID_LEN: usize = SYSTEM_ID_LEN + 2;

pub const ISIS_VERSION: u8 = 1;
pub const ISIS_LAN_PRIORITY_MASK: u8 = 0x7f;

pub const ISIS_PDU_L1_LAN_IIH: u8 = 15;
pub const ISIS_PDU_L2_LAN_IIH: u8 = 16;
pub const ISIS_PDU_PTP_IIH: u8 = 17;
pub const ISIS_PDU_L1_LSP: u8 = 18;
pub const ISIS_PDU_L2_LSP: u8 = 20;
pub const ISIS_PDU_L1_CSNP: u8 = 24;
pub const ISIS_PDU_L2_CSNP: u8 = 25;
pub const ISIS_PDU_L1_PSNP: u8 = 26;
pub const ISIS_PDU_L2_PSNP: u8 = 27;

/// print-isoclns.c, isis_pdu_values.
pub const ISIS_PDU_VALUES: &[(u8, &str)] = &[
    (ISIS_PDU_L1_LAN_IIH, "L1 Lan IIH"),
    (ISIS_PDU_L2_LAN_IIH, "L2 Lan IIH"),
    (ISIS_PDU_PTP_IIH, "p2p IIH"),
    (ISIS_PDU_L1_LSP, "L1 LSP"),
    (ISIS_PDU_L2_LSP, "L2 LSP"),
    (ISIS_PDU_L1_CSNP, "L1 CSNP"),
    (ISIS_PDU_L2_CSNP, "L2 CSNP"),
    (ISIS_PDU_L1_PSNP, "L1 PSNP"),
    (ISIS_PDU_L2_PSNP, "L2 PSNP"),
];

pub const ISIS_TLV_AREA_ADDR: u8 = 1;
pub const ISIS_TLV_IS_REACH: u8 = 2;
pub const ISIS_TLV_ESNEIGH: u8 = 3;
pub const ISIS_TLV_PART_DIS: u8 = 4;
pub const ISIS_TLV_PREFIX_NEIGH: u8 = 5;
pub const ISIS_TLV_ISNEIGH: u8 = 6;
pub const ISIS_TLV_INSTANCE_ID: u8 = 7;
pub const ISIS_TLV_PADDING: u8 = 8;
pub const ISIS_TLV_LSP: u8 = 9;
pub const ISIS_TLV_AUTH: u8 = 10;
pub const ISIS_TLV_CHECKSUM: u8 = 12;
pub const ISIS_TLV_CHECKSUM_MINLEN: u32 = 2;
pub const ISIS_TLV_POI: u8 = 13;
pub const ISIS_TLV_LSP_BUFFERSIZE: u8 = 14;
pub const ISIS_TLV_EXT_IS_REACH: u8 = 22;
pub const ISIS_TLV_IS_ALIAS_ID: u8 = 24;
pub const ISIS_TLV_DECNET_PHASE4: u8 = 42;
pub const ISIS_TLV_LUCENT_PRIVATE: u8 = 66;
pub const ISIS_TLV_INT_IP_REACH: u8 = 128;
pub const ISIS_TLV_PROTOCOLS: u8 = 129;
pub const ISIS_TLV_EXT_IP_REACH: u8 = 130;
pub const ISIS_TLV_IDRP_INFO: u8 = 131;
pub const ISIS_TLV_IPADDR: u8 = 132;
pub const ISIS_TLV_IPAUTH: u8 = 133;
pub const ISIS_TLV_TE_ROUTER_ID: u8 = 134;
pub const ISIS_TLV_EXTD_IP_REACH: u8 = 135;
pub const ISIS_TLV_HOSTNAME: u8 = 137;
pub const ISIS_TLV_SHARED_RISK_GROUP: u8 = 138;
pub const ISIS_TLV_MT_PORT_CAP: u8 = 143;
pub const ISIS_TLV_MT_CAPABILITY: u8 = 144;
pub const ISIS_TLV_NORTEL_PRIVATE1: u8 = 176;
pub const ISIS_TLV_NORTEL_PRIVATE2: u8 = 177;
pub const ISIS_TLV_RESTART_SIGNALING: u8 = 211;
pub const ISIS_TLV_RESTART_SIGNALING_FLAGLEN: u32 = 1;
pub const ISIS_TLV_RESTART_SIGNALING_HOLDTIMELEN: u32 = 2;
pub const ISIS_TLV_MT_IS_REACH: u8 = 222;
pub const ISIS_TLV_MT_SUPPORTED: u8 = 229;
pub const ISIS_TLV_IP6ADDR: u8 = 232;
pub const ISIS_TLV_MT_IP_REACH: u8 = 235;
pub const ISIS_TLV_IP6_REACH: u8 = 236;
pub const ISIS_TLV_MT_IP6_REACH: u8 = 237;
pub const ISIS_TLV_PTP_ADJ: u8 = 240;
pub const ISIS_TLV_IIH_SEQNR: u8 = 241;
pub const ISIS_TLV_ROUTER_CAPABILITY: u8 = 242;
pub const ISIS_TLV_VENDOR_PRIVATE: u8 = 250;

/// print-isoclns.c, isis_tlv_values.
pub const ISIS_TLV_VALUES: &[(u8, &str)] = &[
    (ISIS_TLV_AREA_ADDR, "Area address(es)"),
    (ISIS_TLV_IS_REACH, "IS Reachability"),
    (ISIS_TLV_ESNEIGH, "ES Neighbor(s)"),
    (ISIS_TLV_PART_DIS, "Partition DIS"),
    (ISIS_TLV_PREFIX_NEIGH, "Prefix Neighbors"),
    (ISIS_TLV_ISNEIGH, "IS Neighbor(s)"),
    (ISIS_TLV_INSTANCE_ID, "Instance Identifier"),
    (ISIS_TLV_PADDING, "Padding"),
    (ISIS_TLV_LSP, "LSP entries"),
    (ISIS_TLV_AUTH, "Authentication"),
    (ISIS_TLV_CHECKSUM, "Checksum"),
    (ISIS_TLV_POI, "Purge Originator Identifier"),
    (ISIS_TLV_LSP_BUFFERSIZE, "LSP Buffersize"),
    (ISIS_TLV_EXT_IS_REACH, "Extended IS Reachability"),
    (ISIS_TLV_IS_ALIAS_ID, "IS Alias ID"),
    (ISIS_TLV_DECNET_PHASE4, "DECnet Phase IV"),
    (ISIS_TLV_LUCENT_PRIVATE, "Lucent Proprietary"),
    (ISIS_TLV_INT_IP_REACH, "IPv4 Internal Reachability"),
    (ISIS_TLV_PROTOCOLS, "Protocols supported"),
    (ISIS_TLV_EXT_IP_REACH, "IPv4 External Reachability"),
    (ISIS_TLV_IDRP_INFO, "Inter-Domain Information Type"),
    (ISIS_TLV_IPADDR, "IPv4 Interface address(es)"),
    (ISIS_TLV_IPAUTH, "IPv4 authentication (deprecated)"),
    (ISIS_TLV_TE_ROUTER_ID, "Traffic Engineering Router ID"),
    (ISIS_TLV_EXTD_IP_REACH, "Extended IPv4 Reachability"),
    (ISIS_TLV_SHARED_RISK_GROUP, "Shared Risk Link Group"),
    (ISIS_TLV_MT_PORT_CAP, "Multi-Topology-Aware Port Capability"),
    (ISIS_TLV_MT_CAPABILITY, "Multi-Topology Capability"),
    (ISIS_TLV_NORTEL_PRIVATE1, "Nortel Proprietary"),
    (ISIS_TLV_NORTEL_PRIVATE2, "Nortel Proprietary"),
    (ISIS_TLV_HOSTNAME, "Hostname"),
    (ISIS_TLV_RESTART_SIGNALING, "Restart Signaling"),
    (ISIS_TLV_MT_IS_REACH, "Multi Topology IS Reachability"),
    (ISIS_TLV_MT_SUPPORTED, "Multi Topology"),
    (ISIS_TLV_IP6ADDR, "IPv6 Interface address(es)"),
    (ISIS_TLV_MT_IP_REACH, "Multi-Topology IPv4 Reachability"),
    (ISIS_TLV_IP6_REACH, "IPv6 reachability"),
    (ISIS_TLV_MT_IP6_REACH, "Multi-Topology IP6 Reachability"),
    (ISIS_TLV_PTP_ADJ, "Point-to-point Adjacency State"),
    (ISIS_TLV_IIH_SEQNR, "Hello PDU Sequence Number"),
    (ISIS_TLV_ROUTER_CAPABILITY, "IS-IS Router Capability"),
    (ISIS_TLV_VENDOR_PRIVATE, "Vendor Private"),
];

/// print-isoclns.c, isis_tlv_router_capability_flags.
pub const ISIS_TLV_ROUTER_CAPABILITY_FLAGS: &[(u8, &str)] = &[(0x01, "S bit"), (0x02, "D bit")];

pub const ISIS_SUBTLV_ROUTER_CAP_SR: u8 = 2;

/// print-isoclns.c, isis_router_capability_subtlv_values.
pub const ISIS_ROUTER_CAPABILITY_SUBTLV_VALUES: &[(u8, &str)] =
    &[(ISIS_SUBTLV_ROUTER_CAP_SR, "SR-Capabilities")];

/// print-isoclns.c, isis_router_capability_sr_flags.
pub const ISIS_ROUTER_CAPABILITY_SR_FLAGS: &[(u8, &str)] = &[(0x80, "ipv4"), (0x40, "ipv6")];

pub const ISIS_SUBTLV_EXT_IS_REACH_ADMIN_GROUP: u8 = 3;
pub const ISIS_SUBTLV_EXT_IS_REACH_LINK_LOCAL_REMOTE_ID: u8 = 4;
pub const ISIS_SUBTLV_EXT_IS_REACH_LINK_REMOTE_ID: u8 = 5;
pub const ISIS_SUBTLV_EXT_IS_REACH_IPV4_INTF_ADDR: u8 = 6;
pub const ISIS_SUBTLV_EXT_IS_REACH_IPV4_NEIGHBOR_ADDR: u8 = 8;
pub const ISIS_SUBTLV_EXT_IS_REACH_MAX_LINK_BW: u8 = 9;
pub const ISIS_SUBTLV_EXT_IS_REACH_RESERVABLE_BW: u8 = 10;
pub const ISIS_SUBTLV_EXT_IS_REACH_UNRESERVED_BW: u8 = 11;
pub const ISIS_SUBTLV_EXT_IS_REACH_BW_CONSTRAINTS_OLD: u8 = 12;
pub const ISIS_SUBTLV_EXT_IS_REACH_TE_METRIC: u8 = 18;
pub const ISIS_SUBTLV_EXT_IS_REACH_LINK_ATTRIBUTE: u8 = 19;
pub const ISIS_SUBTLV_EXT_IS_REACH_LINK_PROTECTION_TYPE: u8 = 20;
pub const ISIS_SUBTLV_EXT_IS_REACH_INTF_SW_CAP_DESCR: u8 = 21;
pub const ISIS_SUBTLV_EXT_IS_REACH_BW_CONSTRAINTS: u8 = 22;
pub const ISIS_SUBTLV_EXT_IS_REACH_LAN_ADJ_SEGMENT_ID: u8 = 32;
pub const ISIS_SUBTLV_SPB_METRIC: u8 = 29;

/// print-isoclns.c, isis_ext_is_reach_subtlv_values.
pub const ISIS_EXT_IS_REACH_SUBTLV_VALUES: &[(u8, &str)] = &[
    (
        ISIS_SUBTLV_EXT_IS_REACH_ADMIN_GROUP,
        "Administrative groups",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_LINK_LOCAL_REMOTE_ID,
        "Link Local/Remote Identifier",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_LINK_REMOTE_ID,
        "Link Remote Identifier",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_IPV4_INTF_ADDR,
        "IPv4 interface address",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_IPV4_NEIGHBOR_ADDR,
        "IPv4 neighbor address",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_MAX_LINK_BW,
        "Maximum link bandwidth",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_RESERVABLE_BW,
        "Reservable link bandwidth",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_UNRESERVED_BW,
        "Unreserved bandwidth",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_TE_METRIC,
        "Traffic Engineering Metric",
    ),
    (ISIS_SUBTLV_EXT_IS_REACH_LINK_ATTRIBUTE, "Link Attribute"),
    (
        ISIS_SUBTLV_EXT_IS_REACH_LINK_PROTECTION_TYPE,
        "Link Protection Type",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_INTF_SW_CAP_DESCR,
        "Interface Switching Capability",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_BW_CONSTRAINTS_OLD,
        "Bandwidth Constraints (old)",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_BW_CONSTRAINTS,
        "Bandwidth Constraints",
    ),
    (
        ISIS_SUBTLV_EXT_IS_REACH_LAN_ADJ_SEGMENT_ID,
        "LAN Adjacency Segment Identifier",
    ),
    (ISIS_SUBTLV_SPB_METRIC, "SPB Metric"),
    (250, "Reserved for cisco specific extensions"),
    (251, "Reserved for cisco specific extensions"),
    (252, "Reserved for cisco specific extensions"),
    (253, "Reserved for cisco specific extensions"),
    (254, "Reserved for cisco specific extensions"),
    (255, "Reserved for future expansion"),
];

pub const ISIS_SUBTLV_EXTD_IP_REACH_ADMIN_TAG32: u8 = 1;
pub const ISIS_SUBTLV_EXTD_IP_REACH_ADMIN_TAG64: u8 = 2;
pub const ISIS_SUBTLV_EXTD_IP_REACH_PREFIX_SID: u8 = 3;
pub const ISIS_SUBTLV_EXTD_IP_REACH_MGMT_PREFIX_COLOR: u8 = 117;

/// print-isoclns.c, isis_ext_ip_reach_subtlv_values.
pub const ISIS_EXT_IP_REACH_SUBTLV_VALUES: &[(u8, &str)] = &[
    (
        ISIS_SUBTLV_EXTD_IP_REACH_ADMIN_TAG32,
        "32-Bit Administrative tag",
    ),
    (
        ISIS_SUBTLV_EXTD_IP_REACH_ADMIN_TAG64,
        "64-Bit Administrative tag",
    ),
    (ISIS_SUBTLV_EXTD_IP_REACH_PREFIX_SID, "Prefix SID"),
    (
        ISIS_SUBTLV_EXTD_IP_REACH_MGMT_PREFIX_COLOR,
        "Management Prefix Color",
    ),
];

pub const ISIS_PREFIX_SID_FLAG_R: u8 = 0x80;
pub const ISIS_PREFIX_SID_FLAG_N: u8 = 0x40;
pub const ISIS_PREFIX_SID_FLAG_P: u8 = 0x20;
pub const ISIS_PREFIX_SID_FLAG_E: u8 = 0x10;
pub const ISIS_PREFIX_SID_FLAG_V: u8 = 0x08;
pub const ISIS_PREFIX_SID_FLAG_L: u8 = 0x04;

/// print-isoclns.c, prefix_sid_flag_values.
pub const PREFIX_SID_FLAG_VALUES: &[(u8, &str)] = &[
    (ISIS_PREFIX_SID_FLAG_R, "Readvertisement"),
    (ISIS_PREFIX_SID_FLAG_N, "Node"),
    (ISIS_PREFIX_SID_FLAG_P, "No-PHP"),
    (ISIS_PREFIX_SID_FLAG_E, "Explicit NULL"),
    (ISIS_PREFIX_SID_FLAG_V, "Value"),
    (ISIS_PREFIX_SID_FLAG_L, "Local"),
];

/// print-isoclns.c, prefix_sid_algo_values.
pub const PREFIX_SID_ALGO_VALUES: &[(u8, &str)] = &[(0, "SPF"), (1, "strict-SPF")];

/// print-isoclns.c, isis_subtlv_link_attribute_values.
pub const ISIS_SUBTLV_LINK_ATTRIBUTE_VALUES: &[(u16, &str)] = &[
    (0x01, "Local Protection Available"),
    (0x02, "Link excluded from local protection path"),
    (0x04, "Local maintenance required"),
];

/// print-isoclns.c, isis_lan_adj_sid_flag_values.
pub const ISIS_LAN_ADJ_SID_FLAG_VALUES: &[(u8, &str)] = &[
    (0x80, "Address family IPv6"),
    (0x40, "Backup"),
    (0x20, "Value"),
    (0x10, "Local significance"),
    (0x08, "Set of adjacencies"),
    (0x04, "Persistent"),
];

pub const ISIS_SUBTLV_AUTH_SIMPLE: u8 = 1;
pub const ISIS_SUBTLV_AUTH_GENERIC: u8 = 3;
pub const ISIS_SUBTLV_AUTH_MD5: u8 = 54;
pub const ISIS_SUBTLV_AUTH_MD5_LEN: u32 = 16;
pub const ISIS_SUBTLV_AUTH_PRIVATE: u8 = 255;

/// print-isoclns.c, isis_subtlv_auth_values.
pub const ISIS_SUBTLV_AUTH_VALUES: &[(u8, &str)] = &[
    (ISIS_SUBTLV_AUTH_SIMPLE, "simple text password"),
    (ISIS_SUBTLV_AUTH_GENERIC, "Generic Crypto key-id"),
    (ISIS_SUBTLV_AUTH_MD5, "HMAC-MD5 password"),
    (ISIS_SUBTLV_AUTH_PRIVATE, "Routing Domain private password"),
];

pub const ISIS_SUBTLV_IDRP_RES: u8 = 0;
pub const ISIS_SUBTLV_IDRP_LOCAL: u8 = 1;
pub const ISIS_SUBTLV_IDRP_ASN: u8 = 2;

/// print-isoclns.c, isis_subtlv_idrp_values.
pub const ISIS_SUBTLV_IDRP_VALUES: &[(u8, &str)] = &[
    (ISIS_SUBTLV_IDRP_RES, "Reserved"),
    (ISIS_SUBTLV_IDRP_LOCAL, "Routing-Domain Specific"),
    (ISIS_SUBTLV_IDRP_ASN, "AS Number Tag"),
];

pub const ISIS_SUBTLV_SPB_MCID: u8 = 4;
pub const ISIS_SUBTLV_SPB_DIGEST: u8 = 5;
pub const ISIS_SUBTLV_SPB_BVID: u8 = 6;
pub const ISIS_SUBTLV_SPB_INSTANCE: u8 = 1;
pub const ISIS_SUBTLV_SPBM_SI: u8 = 3;
pub const ISIS_SPB_MCID_LEN: usize = 51;
pub const ISIS_SUBTLV_SPB_MCID_MIN_LEN: u32 = 102;
pub const ISIS_SUBTLV_SPB_DIGEST_MIN_LEN: u32 = 33;
pub const ISIS_SUBTLV_SPB_INSTANCE_MIN_LEN: u32 = 19;
pub const ISIS_SUBTLV_SPB_INSTANCE_VLAN_TUPLE_LEN: u32 = 8;

/// print-isoclns.c, isis_mt_port_cap_subtlv_values.
pub const ISIS_MT_PORT_CAP_SUBTLV_VALUES: &[(u8, &str)] = &[
    (ISIS_SUBTLV_SPB_MCID, "SPB MCID"),
    (ISIS_SUBTLV_SPB_DIGEST, "SPB Digest"),
    (ISIS_SUBTLV_SPB_BVID, "SPB BVID"),
];

/// print-isoclns.c, isis_mt_capability_subtlv_values.
pub const ISIS_MT_CAPABILITY_SUBTLV_VALUES: &[(u8, &str)] = &[
    (ISIS_SUBTLV_SPB_INSTANCE, "SPB Instance"),
    (
        ISIS_SUBTLV_SPBM_SI,
        "SPBM Service Identifier and Unicast Address",
    ),
];

/// print-isoclns.c, isis_mt_flag_values.
pub const ISIS_MT_FLAG_VALUES: &[(u16, &str)] =
    &[(0x4000, "ATT bit set"), (0x8000, "Overload bit set")];

/// print-isoclns.c, isis_mt_values.
pub const ISIS_MT_VALUES: &[(u16, &str)] = &[
    (0, "IPv4 unicast"),
    (1, "In-Band Management"),
    (2, "IPv6 unicast"),
    (3, "Multicast"),
    (4095, "Development, Experimental or Proprietary"),
];

/// print-isoclns.c, isis_iih_circuit_type_values.
pub const ISIS_IIH_CIRCUIT_TYPE_VALUES: &[(u8, &str)] = &[
    (1, "Level 1 only"),
    (2, "Level 2 only"),
    (3, "Level 1, Level 2"),
];

pub const ISIS_LSP_TYPE_UNUSED0: u8 = 0;
pub const ISIS_LSP_TYPE_LEVEL_1: u8 = 1;
pub const ISIS_LSP_TYPE_UNUSED2: u8 = 2;
pub const ISIS_LSP_TYPE_LEVEL_2: u8 = 3;

/// print-isoclns.c, isis_lsp_istype_values.
pub const ISIS_LSP_ISTYPE_VALUES: &[(u8, &str)] = &[
    (ISIS_LSP_TYPE_UNUSED0, "Unused 0x0 (invalid)"),
    (ISIS_LSP_TYPE_LEVEL_1, "L1 IS"),
    (ISIS_LSP_TYPE_UNUSED2, "Unused 0x2 (invalid)"),
    (ISIS_LSP_TYPE_LEVEL_2, "L2 IS"),
];

pub const ISIS_PTP_ADJ_UP: u8 = 0;
pub const ISIS_PTP_ADJ_INIT: u8 = 1;
pub const ISIS_PTP_ADJ_DOWN: u8 = 2;

/// print-isoclns.c, isis_ptp_adjacency_values.
pub const ISIS_PTP_ADJACENCY_VALUES: &[(u8, &str)] = &[
    (ISIS_PTP_ADJ_UP, "Up"),
    (ISIS_PTP_ADJ_INIT, "Initializing"),
    (ISIS_PTP_ADJ_DOWN, "Down"),
];

/// print-isoclns.c, isis_is_reach_virtual_values.
pub const ISIS_IS_REACH_VIRTUAL_VALUES: &[(u8, &str)] = &[(0, "IsNotVirtual"), (1, "IsVirtual")];

/// print-isoclns.c, isis_restart_flag_values.
pub const ISIS_RESTART_FLAG_VALUES: &[(u8, &str)] = &[
    (0x1, "Restart Request"),
    (0x2, "Restart Acknowledgement"),
    (0x4, "Suppress adjacency advertisement"),
];

/// The sizes of the headers, the sizeof of the structures in
/// print-isoclns.c.
const ISIS_COMMON_HEADER_SIZE: usize = 8;
const ISIS_IIH_LAN_HEADER_SIZE: usize = 19;
const ISIS_IIH_PTP_HEADER_SIZE: usize = 12;
const ISIS_LSP_HEADER_SIZE: usize = 19;
const ISIS_CSNP_HEADER_SIZE: usize = 25;
const ISIS_PSNP_HEADER_SIZE: usize = 9;

/// The size of struct isis_metric_block.
const METRIC_BLOCK_SIZE: u32 = 4;
/// struct isis_tlv_is_reach, a metric block and a node ID.
const IS_REACH_SIZE: u32 = 11;
/// struct isis_tlv_es_reach, a metric block and a system ID.
const ES_REACH_SIZE: u32 = 10;
/// struct isis_tlv_ip_reach, a metric block, a prefix and a mask.
const IP_REACH_SIZE: u32 = 12;
/// struct isis_tlv_lsp.
const TLV_LSP_SIZE: u32 = 16;

/// The indent of the lines of most TLVs.
const TLV_INDENT: &str = "\n\t      ";

/// `External` or `Internal` after the I/E bit of a metric.
/// print-isoclns.c, ISIS_LSP_TLV_METRIC_IE.
fn metric_ie(metric: u8) -> &'static str {
    if metric & 0x40 != 0 {
        "External"
    } else {
        "Internal"
    }
}

/// `down` or `up` after the up/down bit of a metric or a status byte.
fn up_down(byte: u8) -> &'static str {
    if byte & 0x80 != 0 { "down" } else { "up" }
}

/// The bandwidth in an IEEE float of bytes per second, as the original
/// prints it in megabits per second.
fn mbps(bits: u32) -> String {
    // The original computes in float and prints the promoted double.
    let bw = f32::from_bits(bits) * 8.0 / 1_000_000.0;
    printf_fixed(f64::from(bw), 3)
}

/// Prints a multiple spanning tree configuration identifier.
/// print-isoclns.c, isis_print_mcid.
fn isis_print_mcid(ndo: &mut Netdissect, data: &[u8], off: usize) -> PrintResult {
    if tcheck_len(data, off, ISIS_SPB_MCID_LEN).is_err() {
        return nd_print_trunc(ndo);
    }
    nd_print!(ndo, "ID: {}, Name: ", get_u8(data, off)?)?;
    nd_printjnp(ndo, data, off + 1, 32)?;
    nd_print!(
        ndo,
        "\n\t              Lvl: {}",
        get_be_u16(data, off + 33)?
    )?;
    nd_print!(ndo, ", Digest: ")?;
    for byte in get_bytes(data, off + 35, 16)? {
        nd_print!(ndo, "{byte:02x} ")?;
    }
    Ok(())
}

/// Prints the subTLVs of a port capability TLV. The original returns
/// whether a subTLV was bad, which no caller looks at.
/// print-isoclns.c, isis_print_mt_port_cap_subtlv.
fn isis_print_mt_port_cap_subtlv(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    mut len: u32,
) -> PrintResult {
    while len > 2 {
        let stlv_type = get_u8(data, off)?;
        let mut stlv_len = u32::from(get_u8(data, off + 1)?);
        let name = tok2str(ISIS_MT_PORT_CAP_SUBTLV_VALUES, stlv_type).unwrap_or("unknown");
        nd_print!(
            ndo,
            "\n\t       {name} subTLV #{stlv_type}, length: {stlv_len}"
        )?;
        off += 2;
        len -= 2;
        if len < stlv_len {
            return nd_print!(ndo, " (> containing TLV length)");
        }
        if tcheck_len(data, off, stlv_len as usize).is_err() {
            return nd_print_trunc(ndo);
        }
        match stlv_type {
            ISIS_SUBTLV_SPB_MCID => {
                if stlv_len < ISIS_SUBTLV_SPB_MCID_MIN_LEN {
                    return nd_print!(ndo, " (too short)");
                }
                nd_print!(ndo, "\n\t         MCID: ")?;
                isis_print_mcid(ndo, data, off)?;
                nd_print!(ndo, "\n\t         AUX-MCID: ")?;
                isis_print_mcid(ndo, data, off + ISIS_SPB_MCID_LEN)?;
                off += ISIS_SUBTLV_SPB_MCID_MIN_LEN as usize;
                len -= ISIS_SUBTLV_SPB_MCID_MIN_LEN;
                stlv_len -= ISIS_SUBTLV_SPB_MCID_MIN_LEN;
            }
            ISIS_SUBTLV_SPB_DIGEST => {
                if stlv_len < ISIS_SUBTLV_SPB_DIGEST_MIN_LEN {
                    return nd_print!(ndo, " (too short)");
                }
                let b = get_u8(data, off)?;
                nd_print!(
                    ndo,
                    "\n\t        RES: {} V: {} A: {} D: {}",
                    b >> 5,
                    (b >> 4) & 0x01,
                    (b >> 2) & 0x03,
                    b & 0x03
                )?;
                off += 1;
                nd_print!(ndo, "\n\t         Digest: ")?;
                for i in 1..=8 {
                    nd_print!(ndo, "{:08x} ", get_be_u32(data, off)?)?;
                    if i % 4 == 0 && i != 8 {
                        nd_print!(ndo, "\n\t                 ")?;
                    }
                    off += 4;
                }
                len -= ISIS_SUBTLV_SPB_DIGEST_MIN_LEN;
                stlv_len -= ISIS_SUBTLV_SPB_DIGEST_MIN_LEN;
            }
            ISIS_SUBTLV_SPB_BVID => {
                while stlv_len != 0 {
                    if stlv_len < 4 {
                        return nd_print!(ndo, " (too short)");
                    }
                    nd_print!(ndo, "\n\t           ECT: {:08x}", get_be_u32(data, off)?)?;
                    off += 4;
                    len -= 4;
                    stlv_len -= 4;
                    if stlv_len < 2 {
                        return nd_print!(ndo, " (too short)");
                    }
                    let v = get_be_u16(data, off)?;
                    nd_print!(
                        ndo,
                        " BVID: {}, U:{:01x} M:{:01x} ",
                        v >> 4,
                        (v >> 3) & 0x01,
                        (v >> 2) & 0x01
                    )?;
                    off += 2;
                    len -= 2;
                    stlv_len -= 2;
                }
            }
            _ => {}
        }
        off += stlv_len as usize;
        len -= stlv_len;
    }
    Ok(())
}

/// Prints the subTLVs of a multi-topology capability TLV. The original
/// returns whether a subTLV was bad, which no caller looks at.
/// print-isoclns.c, isis_print_mt_capability_subtlv.
fn isis_print_mt_capability_subtlv(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    mut len: u32,
) -> PrintResult {
    while len > 2 {
        let stlv_type = get_u8(data, off)?;
        let mut stlv_len = u32::from(get_u8(data, off + 1)?);
        off += 2;
        len -= 2;
        let name = tok2str(ISIS_MT_CAPABILITY_SUBTLV_VALUES, stlv_type).unwrap_or("unknown");
        nd_print!(
            ndo,
            "\n\t      {name} subTLV #{stlv_type}, length: {stlv_len}"
        )?;
        if len < stlv_len {
            return nd_print!(ndo, " (> containing TLV length)");
        }
        if tcheck_len(data, off, stlv_len as usize).is_err() {
            return nd_print_trunc(ndo);
        }
        match stlv_type {
            ISIS_SUBTLV_SPB_INSTANCE => {
                if stlv_len < ISIS_SUBTLV_SPB_INSTANCE_MIN_LEN {
                    return nd_print!(ndo, " (too short)");
                }
                nd_print!(
                    ndo,
                    "\n\t        CIST Root-ID: {:08x}",
                    get_be_u32(data, off)?
                )?;
                nd_print!(ndo, " {:08x}", get_be_u32(data, off + 4)?)?;
                nd_print!(ndo, ", Path Cost: {:08x}", get_be_u32(data, off + 8)?)?;
                nd_print!(ndo, ", Prio: {}", get_be_u16(data, off + 12)?)?;
                off += 14;
                nd_print!(ndo, "\n\t        RES: {}", get_be_u16(data, off)? >> 5)?;
                nd_print!(ndo, ", V: {}", (get_be_u16(data, off)? >> 4) & 0x0001)?;
                nd_print!(
                    ndo,
                    ", SPSource-ID: {}",
                    get_be_u32(data, off)? & 0x000f_ffff
                )?;
                off += 4;
                let mut treecount = get_u8(data, off)?;
                nd_print!(ndo, ", No of Trees: {treecount:x}")?;
                off += 1;
                len -= ISIS_SUBTLV_SPB_INSTANCE_MIN_LEN;
                stlv_len -= ISIS_SUBTLV_SPB_INSTANCE_MIN_LEN;
                while treecount != 0 {
                    if stlv_len < ISIS_SUBTLV_SPB_INSTANCE_VLAN_TUPLE_LEN {
                        return nd_print_trunc(ndo);
                    }
                    let b = get_u8(data, off)?;
                    nd_print!(
                        ndo,
                        "\n\t         U:{}, M:{}, A:{}, RES:{}",
                        b >> 7,
                        (b >> 6) & 0x01,
                        (b >> 5) & 0x01,
                        b & 0x1f
                    )?;
                    off += 1;
                    nd_print!(ndo, ", ECT: {:08x}", get_be_u32(data, off)?)?;
                    off += 4;
                    let vids = get_be_u24(data, off)?;
                    nd_print!(
                        ndo,
                        ", BVID: {}, SPVID: {}",
                        (vids >> 12) & 0x000fff,
                        vids & 0x000fff
                    )?;
                    off += 3;
                    len -= ISIS_SUBTLV_SPB_INSTANCE_VLAN_TUPLE_LEN;
                    stlv_len -= ISIS_SUBTLV_SPB_INSTANCE_VLAN_TUPLE_LEN;
                    treecount -= 1;
                }
            }
            ISIS_SUBTLV_SPBM_SI => {
                if stlv_len < 8 {
                    return nd_print_trunc(ndo);
                }
                nd_print!(ndo, "\n\t        BMAC: {:08x}", get_be_u32(data, off)?)?;
                nd_print!(ndo, "{:04x}", get_be_u16(data, off + 4)?)?;
                off += 6;
                let v = get_be_u16(data, off)?;
                nd_print!(ndo, ", RES: {}, VID: {}", v >> 12, v & 0x0fff)?;
                off += 2;
                len -= 8;
                stlv_len -= 8;
                while stlv_len >= 4 {
                    let v = get_be_u32(data, off)?;
                    nd_print!(
                        ndo,
                        "\n\t        T: {}, R: {}, RES: {}, ISID: {}",
                        v >> 31,
                        (v >> 30) & 0x01,
                        (v >> 24) & 0x03f,
                        v & 0x0ff_ffff
                    )?;
                    off += 4;
                    len -= 4;
                    stlv_len -= 4;
                }
            }
            _ => {}
        }
        off += stlv_len as usize;
        len -= stlv_len;
    }
    Ok(())
}

/// A system, node or LSP ID of `id_len` bytes at `off`, such as
/// `1921.6800.1001.00-00`. print-isoclns.c, isis_print_id.
fn isis_print_id(data: &[u8], off: usize, id_len: usize) -> Result<String, Stop> {
    let mut id = String::new();
    for i in 0..id_len.min(SYSTEM_ID_LEN) {
        id.push_str(&format!("{:02x}", get_u8(data, off + i)?));
        if i == 1 || i == 3 {
            id.push('.');
        }
    }
    if id_len >= NODE_ID_LEN {
        id.push_str(&format!(".{:02x}", get_u8(data, off + SYSTEM_ID_LEN)?));
    }
    if id_len == LSP_ID_LEN {
        id.push_str(&format!("-{:02x}", get_u8(data, off + NODE_ID_LEN)?));
    }
    Ok(id)
}

/// Prints the 4-byte metric block of the old TLVs.
/// print-isoclns.c, isis_print_metric_block.
fn isis_print_metric_block(ndo: &mut Netdissect, data: &[u8], off: usize) -> PrintResult {
    let default = get_u8(data, off)?;
    nd_print!(
        ndo,
        ", Default Metric: {}, {}",
        default & 0x3f,
        metric_ie(default)
    )?;
    for (i, name) in ["Delay", "Expense", "Error"].iter().enumerate() {
        let metric = get_u8(data, off + 1 + i)?;
        // A set bit means that the metric is not supported.
        if metric & 0x80 == 0 {
            nd_print!(
                ndo,
                "\n\t\t  {name} Metric: {}, {}",
                metric & 0x3f,
                metric_ie(metric)
            )?;
        }
    }
    Ok(())
}

/// Prints the old IPv4 reachability entries and returns false where the
/// original returns 0. print-isoclns.c, isis_print_tlv_ip_reach.
fn isis_print_tlv_ip_reach(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    indent: &str,
    mut length: u32,
) -> Result<bool, Stop> {
    while length > 0 {
        if length < IP_REACH_SIZE {
            nd_print!(ndo, "short IPv4 Reachability ({length} vs {IP_REACH_SIZE})")?;
            return Ok(false);
        }
        if tcheck_len(data, off, IP_REACH_SIZE as usize).is_err() {
            return Ok(false);
        }
        let prefix_len = mask2plen(get_be_u32(data, off + 8)?);
        let prefix = get_ipaddr_string(ndo, data, off + 4)?;
        if prefix_len == -1 {
            let mask = get_ipaddr_string(ndo, data, off + 8)?;
            nd_print!(ndo, "{indent}IPv4 prefix: {prefix} mask {mask}")?;
        } else {
            nd_print!(ndo, "{indent}IPv4 prefix: {prefix:>15}/{prefix_len}")?;
        }
        let default = get_u8(data, off)?;
        nd_print!(
            ndo,
            ", Distribution: {}, Metric: {}, {}",
            up_down(default),
            default & 0x3f,
            metric_ie(default)
        )?;
        for (i, name) in ["Delay", "Expense", "Error"].iter().enumerate() {
            let metric = get_u8(data, off + 1 + i)?;
            if metric & 0x80 == 0 {
                nd_print!(
                    ndo,
                    "{indent}  {name} Metric: {}, {}",
                    metric & 0x3f,
                    metric_ie(metric)
                )?;
            }
        }
        length -= IP_REACH_SIZE;
        off += IP_REACH_SIZE as usize;
    }
    Ok(true)
}

/// Prints a subTLV of the extended IP reachability TLVs and returns false
/// where the original returns 0.
/// print-isoclns.c, isis_print_ip_reach_subtlv.
fn isis_print_ip_reach_subtlv(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    subt: u8,
    mut subl: u32,
    indent: &str,
) -> Result<bool, Stop> {
    let name = tok2str(ISIS_EXT_IP_REACH_SUBTLV_VALUES, subt).unwrap_or("unknown");
    nd_print!(ndo, "{indent}{name} subTLV #{subt}, length: {subl}")?;
    if tcheck_len(data, off, subl as usize).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(false);
    }
    match subt {
        ISIS_SUBTLV_EXTD_IP_REACH_MGMT_PREFIX_COLOR | ISIS_SUBTLV_EXTD_IP_REACH_ADMIN_TAG32 => {
            while subl >= 4 {
                let tag = get_be_u32(data, off)?;
                nd_print!(ndo, ", 0x{tag:08x} (={tag})")?;
                off += 4;
                subl -= 4;
            }
        }
        ISIS_SUBTLV_EXTD_IP_REACH_ADMIN_TAG64 => {
            while subl >= 8 {
                let high = get_be_u32(data, off)?;
                let low = get_be_u32(data, off + 4)?;
                nd_print!(ndo, ", 0x{high:08x}{low:08x}")?;
                off += 8;
                subl -= 8;
            }
        }
        ISIS_SUBTLV_EXTD_IP_REACH_PREFIX_SID => {
            let flags = get_u8(data, off)?;
            let algo = get_u8(data, off + 1)?;
            let value = flags & ISIS_PREFIX_SID_FLAG_V != 0;
            let sid = if value {
                if subl < 5 {
                    nd_print_trunc(ndo)?;
                    return Ok(false);
                }
                get_be_u24(data, off + 2)?
            } else {
                if subl < 6 {
                    nd_print_trunc(ndo)?;
                    return Ok(false);
                }
                get_be_u32(data, off + 2)?
            };
            let flag_names = bittok2str(PREFIX_SID_FLAG_VALUES, flags.into())
                .unwrap_or_else(|| "None".to_string());
            let algo_name = tok2str(PREFIX_SID_ALGO_VALUES, algo).unwrap_or("Unknown");
            let kind = if value { "label" } else { "index" };
            nd_print!(
                ndo,
                ", Flags [{flag_names}], Algo {algo_name} ({algo}), {kind} {sid}"
            )?;
        }
        _ => {
            if !print_unknown_data(ndo, data, off, "\n\t\t    ", subl)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Prints a neighbor of the extended IS reachability TLVs and returns the
/// number of bytes it took, or 0 where the original fails.
/// print-isoclns.c, isis_print_ext_is_reach.
fn isis_print_ext_is_reach(
    ndo: &mut Netdissect,
    data: &[u8],
    off: usize,
    indent: &str,
    tlv_type: u8,
    tlv_remaining: u32,
) -> Result<u32, Stop> {
    match ext_is_reach_body(ndo, data, off, indent, tlv_type, tlv_remaining) {
        Ok(processed) => Ok(processed),
        Err(Goto::Trunc) => Ok(0),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The body of `isis_print_ext_is_reach`.
fn ext_is_reach_body(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    indent: &str,
    tlv_type: u8,
    mut remaining: u32,
) -> Result<u32, Goto> {
    tcheck(data, off, NODE_ID_LEN)?;
    if remaining < NODE_ID_LEN as u32 {
        return Ok(0);
    }
    let neighbor = isis_print_id(data, off, NODE_ID_LEN)?;
    nd_print!(ndo, "{indent}IS Neighbor: {neighbor}")?;
    off += NODE_ID_LEN;
    remaining -= NODE_ID_LEN as u32;
    let mut processed = NODE_ID_LEN as u32;

    // The metric of an alias is an implicit 0.
    if tlv_type != ISIS_TLV_IS_ALIAS_ID {
        tcheck(data, off, 3)?;
        if remaining < 3 {
            return Ok(0);
        }
        nd_print!(ndo, ", Metric: {}", get_be_u24(data, off)?)?;
        off += 3;
        remaining -= 3;
        processed += 3;
    }

    tcheck(data, off, 1)?;
    if remaining < 1 {
        return Ok(0);
    }
    let mut sum_len = u32::from(get_u8(data, off)?);
    off += 1;
    remaining -= 1;
    processed += 1;
    let no = if sum_len != 0 { "" } else { "no " };
    nd_print!(ndo, ", {no}sub-TLVs present")?;
    if sum_len == 0 {
        return Ok(processed);
    }
    nd_print!(ndo, " ({sum_len})")?;
    let indent = format!("{indent}  ");
    while sum_len != 0 {
        tcheck(data, off, 2)?;
        if remaining < 2 {
            nd_print!(
                ndo,
                "{indent}Remaining data in TLV shorter than a subTLV header"
            )?;
            processed += remaining;
            break;
        }
        if sum_len < 2 {
            nd_print!(
                ndo,
                "{indent}Remaining data in subTLVs shorter than a subTLV header"
            )?;
            processed += sum_len;
            break;
        }
        let subtlv_type = get_u8(data, off)?;
        let mut subtlv_len = u32::from(get_u8(data, off + 1)?);
        off += 2;
        remaining -= 2;
        sum_len -= 2;
        processed += 2;
        let name = tok2str(ISIS_EXT_IS_REACH_SUBTLV_VALUES, subtlv_type).unwrap_or("unknown");
        nd_print!(
            ndo,
            "{indent}{name} subTLV #{subtlv_type}, length: {subtlv_len}"
        )?;
        if sum_len < subtlv_len {
            nd_print!(
                ndo,
                " (remaining data in subTLVs shorter than the current subTLV)"
            )?;
            processed += sum_len;
            break;
        }
        if remaining < subtlv_len {
            nd_print!(ndo, " (> remaining tlv length)")?;
            processed += remaining;
            break;
        }
        tcheck(data, off, subtlv_len as usize)?;

        // The cases that step through the subTLV take the bytes from its
        // length, from the sum and into the processed bytes as they go.
        let mut step = |off: &mut usize, subtlv_len: &mut u32, n: u32| {
            *off += n as usize;
            *subtlv_len -= n;
            sum_len -= n;
            processed += n;
        };
        match subtlv_type {
            ISIS_SUBTLV_EXT_IS_REACH_ADMIN_GROUP
            | ISIS_SUBTLV_EXT_IS_REACH_LINK_LOCAL_REMOTE_ID
            | ISIS_SUBTLV_EXT_IS_REACH_LINK_REMOTE_ID => {
                if subtlv_len >= 4 {
                    nd_print!(ndo, ", 0x{:08x}", get_be_u32(data, off)?)?;
                    // RFC 4205.
                    if subtlv_len == 8 {
                        nd_print!(ndo, ", 0x{:08x}", get_be_u32(data, off + 4)?)?;
                    }
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_IPV4_INTF_ADDR
            | ISIS_SUBTLV_EXT_IS_REACH_IPV4_NEIGHBOR_ADDR => {
                if subtlv_len >= 4 {
                    let addr = get_ipaddr_string(ndo, data, off)?;
                    nd_print!(ndo, ", {addr}")?;
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_MAX_LINK_BW | ISIS_SUBTLV_EXT_IS_REACH_RESERVABLE_BW => {
                if subtlv_len >= 4 {
                    nd_print!(ndo, ", {} Mbps", mbps(get_be_u32(data, off)?))?;
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_UNRESERVED_BW => {
                if subtlv_len >= 32 {
                    for te_class in 0..8 {
                        let bw = mbps(get_be_u32(data, off)?);
                        nd_print!(ndo, "{indent}  TE-Class {te_class}: {bw} Mbps")?;
                        step(&mut off, &mut subtlv_len, 4);
                    }
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_BW_CONSTRAINTS
            | ISIS_SUBTLV_EXT_IS_REACH_BW_CONSTRAINTS_OLD => {
                if subtlv_len != 0 {
                    let model = get_u8(data, off)?;
                    let name = tok2str(DIFFSERV_TE_BC_VALUES, model).unwrap_or("unknown");
                    nd_print!(
                        ndo,
                        "{indent}Bandwidth Constraints Model ID: {name} ({model})"
                    )?;
                    step(&mut off, &mut subtlv_len, 1);
                    let mut te_class = 0;
                    while subtlv_len >= 4 {
                        let bw = mbps(get_be_u32(data, off)?);
                        nd_print!(
                            ndo,
                            "{indent}  Bandwidth constraint CT{te_class}: {bw} Mbps"
                        )?;
                        step(&mut off, &mut subtlv_len, 4);
                        te_class += 1;
                    }
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_TE_METRIC => {
                if subtlv_len >= 3 {
                    nd_print!(ndo, ", {}", get_be_u24(data, off)?)?;
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_LINK_ATTRIBUTE => {
                if subtlv_len == 2 {
                    let attr = get_be_u16(data, off)?;
                    let names = bittok2str(ISIS_SUBTLV_LINK_ATTRIBUTE_VALUES, attr.into())
                        .unwrap_or_else(|| "Unknown".to_string());
                    nd_print!(ndo, ", [ {names} ] (0x{attr:04x})")?;
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_LINK_PROTECTION_TYPE => {
                if subtlv_len >= 2 {
                    let names = bittok2str(GMPLS_LINK_PROT_VALUES, get_u8(data, off)?.into())
                        .unwrap_or_else(|| "none".to_string());
                    let priority = get_u8(data, off + 1)?;
                    nd_print!(ndo, ", {names}, Priority {priority}")?;
                }
            }
            ISIS_SUBTLV_SPB_METRIC => {
                if subtlv_len >= 6 {
                    nd_print!(ndo, ", LM: {}", get_be_u24(data, off)?)?;
                    step(&mut off, &mut subtlv_len, 3);
                    nd_print!(ndo, ", P: {}", get_u8(data, off)?)?;
                    step(&mut off, &mut subtlv_len, 1);
                    nd_print!(ndo, ", P-ID: {}", get_be_u16(data, off)?)?;
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_INTF_SW_CAP_DESCR => {
                if subtlv_len >= 36 {
                    let switch_cap = get_u8(data, off)?;
                    let name = tok2str(GMPLS_SWITCH_CAP_VALUES, switch_cap).unwrap_or("Unknown");
                    nd_print!(ndo, "{indent}  Interface Switching Capability:{name}")?;
                    let encoding =
                        tok2str(GMPLS_ENCODING_VALUES, get_u8(data, off + 1)?).unwrap_or("Unknown");
                    nd_print!(ndo, ", LSP Encoding: {encoding}")?;
                    step(&mut off, &mut subtlv_len, 4);
                    nd_print!(ndo, "{indent}  Max LSP Bandwidth:")?;
                    for priority_level in 0..8 {
                        let bw = mbps(get_be_u32(data, off)?);
                        nd_print!(
                            ndo,
                            "{indent}    priority level {priority_level}: {bw} Mbps"
                        )?;
                        step(&mut off, &mut subtlv_len, 4);
                    }
                    match switch_cap {
                        GMPLS_PSC1 | GMPLS_PSC2 | GMPLS_PSC3 | GMPLS_PSC4 => {
                            if subtlv_len >= 6 {
                                let bw = mbps(get_be_u32(data, off)?);
                                nd_print!(ndo, "{indent}  Min LSP Bandwidth: {bw} Mbps")?;
                                let mtu = get_be_u16(data, off + 4)?;
                                nd_print!(ndo, "{indent}  Interface MTU: {mtu}")?;
                            }
                        }
                        GMPLS_TSC => {
                            if subtlv_len >= 8 {
                                let bw = mbps(get_be_u32(data, off)?);
                                nd_print!(ndo, "{indent}  Min LSP Bandwidth: {bw} Mbps")?;
                                let indication = get_u8(data, off + 4)?;
                                let name =
                                    tok2str(GMPLS_SWITCH_CAP_TSC_INDICATION_VALUES, indication)
                                        .map_or_else(
                                            || format!("Unknown ({indication})"),
                                            str::to_owned,
                                        );
                                nd_print!(ndo, "{indent}  Indication {name}")?;
                            }
                        }
                        _ => {
                            // The rest is not specified yet and gets a dump.
                            if subtlv_len != 0
                                && !print_unknown_data(ndo, data, off, "\n\t\t    ", subtlv_len)?
                            {
                                return Ok(0);
                            }
                        }
                    }
                }
            }
            ISIS_SUBTLV_EXT_IS_REACH_LAN_ADJ_SEGMENT_ID => {
                if subtlv_len >= 8 {
                    let flags = get_u8(data, off)?;
                    let names = bittok2str(ISIS_LAN_ADJ_SID_FLAG_VALUES, flags.into())
                        .unwrap_or_else(|| "none".to_string());
                    nd_print!(ndo, "{indent}  Flags: [{names}]")?;
                    let value = flags & 0x20 != 0;
                    let local = flags & 0x10 != 0;
                    step(&mut off, &mut subtlv_len, 1);
                    nd_print!(ndo, "{indent}  Weight: {}", get_u8(data, off)?)?;
                    step(&mut off, &mut subtlv_len, 1);
                    if subtlv_len >= SYSTEM_ID_LEN as u32 {
                        tcheck(data, off, SYSTEM_ID_LEN)?;
                        let id = isis_print_id(data, off, SYSTEM_ID_LEN)?;
                        nd_print!(ndo, "{indent}  Neighbor System-ID: {id}")?;
                    }
                    // RFC 8667, section 2.2.2. Both flags mean a label of 3
                    // bytes, neither an index of 4 bytes.
                    if value && local {
                        let label = get_be_u24(data, off + SYSTEM_ID_LEN)?;
                        nd_print!(ndo, "{indent}  Label: {label}")?;
                    } else if !value && !local {
                        let index = get_be_u32(data, off + SYSTEM_ID_LEN)?;
                        nd_print!(ndo, "{indent}  Index: {index}")?;
                    } else {
                        nd_print_invalid(ndo)?;
                    }
                }
            }
            _ => {
                if !print_unknown_data(ndo, data, off, "\n\t\t    ", subtlv_len)? {
                    return Ok(0);
                }
            }
        }
        off += subtlv_len as usize;
        remaining -= subtlv_len;
        sum_len -= subtlv_len;
        processed += subtlv_len;
    }
    Ok(processed)
}

/// Prints a multi-topology ID and returns its length, or 0 when the TLV
/// has no room for it. print-isoclns.c, isis_print_mtid.
fn isis_print_mtid(
    ndo: &mut Netdissect,
    data: &[u8],
    off: usize,
    indent: &str,
    tlv_remaining: u32,
) -> Result<u32, Stop> {
    if tlv_remaining < 2 {
        return Ok(0);
    }
    let v = get_be_u16(data, off)?;
    let mtid = v & 0x0fff;
    let name = tok2str(ISIS_MT_VALUES, mtid).unwrap_or("Reserved for IETF Consensus");
    nd_print!(ndo, "{indent}{name}")?;
    let flags = bittok2str(ISIS_MT_FLAG_VALUES, u32::from(v & 0xf000))
        .unwrap_or_else(|| "none".to_string());
    nd_print!(ndo, " Topology (0x{mtid:03x}), Flags: [{flags}]")?;
    Ok(2)
}

/// Prints a prefix of the extended IP reachability TLVs with its subTLVs
/// and returns the number of bytes it took, or 0 where the original
/// fails. print-isoclns.c, isis_print_extd_ip_reach.
fn isis_print_extd_ip_reach(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    indent: &str,
    ipv6: bool,
) -> Result<u32, Stop> {
    let metric = get_be_u32(data, off)?;
    let mut processed: u32 = 4;
    off += 4;

    let status_byte;
    let bit_length;
    if ipv6 {
        status_byte = get_u8(data, off)?;
        bit_length = get_u8(data, off + 1)?;
        if bit_length > 128 {
            nd_print!(ndo, "{indent}IPv6 prefix: bad bit length {bit_length}")?;
            return Ok(0);
        }
        off += 2;
        processed += 2;
    } else {
        status_byte = get_u8(data, off)?;
        off += 1;
        bit_length = status_byte & 0x3f;
        if bit_length > 32 {
            nd_print!(ndo, "{indent}IPv4 prefix: bad bit length {bit_length}")?;
            return Ok(0);
        }
        processed += 1;
    }

    // The prefix takes only the bytes of its length, the copy has the rest
    // zeroed.
    let byte_length = usize::from(bit_length).div_ceil(8);
    let mut prefix = [0; 16];
    if let Some(start) = prefix.get_mut(..byte_length) {
        start.copy_from_slice(get_bytes(data, off, byte_length)?);
    }
    off += byte_length;
    processed += byte_length as u32;

    if ipv6 {
        let text = get_ip6addr_string(ndo, &prefix, 0)?;
        nd_print!(ndo, "{indent}IPv6 prefix: {text}/{bit_length}")?;
    } else {
        let text = get_ipaddr_string(ndo, &prefix, 0)?;
        nd_print!(ndo, "{indent}IPv4 prefix: {text:>15}/{bit_length}")?;
    }
    nd_print!(
        ndo,
        ", Distribution: {}, Metric: {metric}",
        up_down(status_byte)
    )?;

    let has_subtlvs = if ipv6 {
        let present = status_byte & 0x20 != 0;
        let more = if present { ", sub-TLVs present" } else { "" };
        nd_print!(ndo, ", {}{more}", metric_ie(status_byte))?;
        present
    } else {
        let present = status_byte & 0x40 != 0;
        if present {
            nd_print!(ndo, ", sub-TLVs present")?;
        }
        present
    };

    if has_subtlvs {
        // The first byte is the sum of the lengths of the subTLVs of the
        // prefix.
        let mut sublen = u32::from(get_u8(data, off)?);
        off += 1;
        processed += sublen + 1;
        nd_print!(ndo, " ({sublen})")?;
        let indent = format!("{indent}  ");
        while sublen > 0 {
            let subtlv_type = get_u8(data, off)?;
            let subtlv_len = get_u8(data, off + 1)?;
            off += 2;
            if !isis_print_ip_reach_subtlv(ndo, data, off, subtlv_type, subtlv_len.into(), &indent)?
            {
                return Ok(0);
            }
            off += usize::from(subtlv_len);
            // Like the original, a subTLV longer than the sum wraps it
            // around and the loop goes on until the data ends.
            sublen = sublen.wrapping_sub(u32::from(subtlv_len) + 2);
        }
    }
    Ok(processed)
}

/// Prints the subTLVs of a router capability TLV.
/// print-isoclns.c, isis_print_router_cap_subtlv.
fn isis_print_router_cap_subtlv(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    mut tlen: u8,
) -> PrintResult {
    while tlen >= 2 {
        let subt = get_u8(data, off)?;
        let subl = get_u8(data, off + 1)?;
        tlen -= 2;
        off += 2;
        let name = tok2str(ISIS_ROUTER_CAPABILITY_SUBTLV_VALUES, subt).unwrap_or("unknown");
        nd_print!(ndo, "\n\t\t{name} subTLV #{subt}, length: {subl}")?;
        if subl > tlen {
            break;
        }
        if tcheck_len(data, off, usize::from(subl)).is_err() {
            return Ok(());
        }
        match subt {
            ISIS_SUBTLV_ROUTER_CAP_SR => {
                let flags = get_u8(data, off)?;
                let range = get_be_u24(data, off + 1)?;
                let names = bittok2str(ISIS_ROUTER_CAPABILITY_SR_FLAGS, flags.into())
                    .unwrap_or_else(|| "None".to_string());
                nd_print!(ndo, ", Flags [{names}], Range {range}")?;
                let mut sid_off = off + 4;
                // The original takes the length in a byte, so a subTLV
                // shorter than 4 bytes wraps it around.
                let mut sid_tlen = subl.wrapping_sub(4);
                while sid_tlen >= 5 {
                    let sid_type = get_u8(data, sid_off)?;
                    let sid_len = get_u8(data, sid_off + 1)?;
                    sid_tlen -= 2;
                    sid_off += 2;
                    if sid_len > sid_tlen {
                        break;
                    }
                    match sid_type {
                        1 => match sid_len {
                            3 => nd_print!(ndo, ", SID value {}", get_be_u24(data, sid_off)?)?,
                            4 => nd_print!(ndo, ", SID value {}", get_be_u32(data, sid_off)?)?,
                            _ => nd_print!(ndo, ", Unknown SID length{sid_len}")?,
                        },
                        _ => {
                            print_unknown_data(ndo, data, sid_off, "\n\t\t  ", sid_len.into())?;
                        }
                    }
                    sid_off += usize::from(sid_len);
                    sid_tlen -= sid_len;
                }
            }
            _ => {
                print_unknown_data(ndo, data, off, "\n\t\t", subl.into())?;
            }
        }
        tlen -= subl;
        off += usize::from(subl);
    }
    Ok(())
}

/// Prints an IS-IS PDU and returns false where the original returns 0,
/// for a header that it cannot decode. print-isoclns.c, isis_print.
pub(super) fn isis_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    match isis_body(ndo, p, length) {
        Ok(decoded) => Ok(decoded),
        Err(Goto::Trunc) => {
            nd_print_trunc(ndo)?;
            Ok(true)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The fixed header of a PDU type, from the end of the common header.
struct PduHeader {
    /// The size of the header after the common one.
    size: usize,
    /// The offset of the PDU length in the header.
    pdu_len_offset: usize,
}

/// The body of `isis_print`.
fn isis_body(ndo: &mut Netdissect, p: &[u8], mut length: u32) -> Result<bool, Goto> {
    ndo.protocol = "isis";
    let mut packet_len = length;
    tcheck(p, 0, ISIS_COMMON_HEADER_SIZE)?;
    if (length as usize) < ISIS_COMMON_HEADER_SIZE {
        return Err(Goto::Trunc);
    }
    let pptr = ISIS_COMMON_HEADER_SIZE;
    if ndo.eflag == 0 {
        nd_print!(ndo, "IS-IS")?;
    }

    let version = get_u8(p, 2)?;
    if version != ISIS_VERSION {
        nd_print!(ndo, "version {version} packet not supported")?;
        return Ok(false);
    }
    let pdu_id_length = get_u8(p, 3)?;
    if pdu_id_length != SYSTEM_ID_LEN as u8 && pdu_id_length != 0 {
        nd_print!(ndo, "system ID length of {pdu_id_length} is not supported")?;
        return Ok(false);
    }
    let pdu_version = get_u8(p, 5)?;
    if pdu_version != ISIS_VERSION {
        nd_print!(ndo, "version {pdu_version} packet not supported")?;
        return Ok(false);
    }
    let fixed_len = get_u8(p, 1)?;
    if length < u32::from(fixed_len) {
        nd_print!(
            ndo,
            "fixed header length {fixed_len} > packet length {length}"
        )?;
        return Ok(false);
    }
    if usize::from(fixed_len) < ISIS_COMMON_HEADER_SIZE {
        nd_print!(
            ndo,
            "fixed header length {fixed_len} < minimum header size {ISIS_COMMON_HEADER_SIZE}"
        )?;
        return Ok(false);
    }
    let pdu_max_area = get_u8(p, 7)?;
    let max_area = match pdu_max_area {
        0 => 3,
        255 => {
            nd_print!(ndo, "bad packet -- 255 areas")?;
            return Ok(false);
        }
        n => n,
    };
    // A length of 0 means 6. Only 0 and 6 come past the check above, so
    // the later check of the original for other lengths never fires.
    let id_length = if pdu_id_length == 0 { 6 } else { pdu_id_length };

    let pdu_type = get_u8(p, 4)?;
    let sep = if ndo.eflag != 0 { "" } else { ", " };
    if ndo.vflag == 0 {
        let name = tok2str(ISIS_PDU_VALUES, pdu_type)
            .map_or_else(|| format!("unknown PDU-Type {pdu_type}"), str::to_owned);
        nd_print!(ndo, "{sep}{name}")?;
    } else {
        nd_print!(ndo, "{sep}length {length}")?;
        let name = tok2str(ISIS_PDU_VALUES, pdu_type)
            .map_or_else(|| format!("unknown, type {pdu_type}"), str::to_owned);
        nd_print!(
            ndo,
            "\n\t{name}, hlen: {fixed_len}, v: {version}, pdu-v: {pdu_version}, \
             sys-id-len: {id_length} ({pdu_id_length}), max-area: {max_area} ({pdu_max_area})"
        )?;
        if ndo.vflag > 1 && !print_unknown_data(ndo, p, 0, "\n\t", 8)? {
            return Ok(false);
        }
    }

    let header = match pdu_type {
        ISIS_PDU_L1_LAN_IIH | ISIS_PDU_L2_LAN_IIH => PduHeader {
            size: ISIS_IIH_LAN_HEADER_SIZE,
            pdu_len_offset: 9,
        },
        ISIS_PDU_PTP_IIH => PduHeader {
            size: ISIS_IIH_PTP_HEADER_SIZE,
            pdu_len_offset: 9,
        },
        ISIS_PDU_L1_LSP | ISIS_PDU_L2_LSP => PduHeader {
            size: ISIS_LSP_HEADER_SIZE,
            pdu_len_offset: 0,
        },
        ISIS_PDU_L1_CSNP | ISIS_PDU_L2_CSNP => PduHeader {
            size: ISIS_CSNP_HEADER_SIZE,
            pdu_len_offset: 0,
        },
        ISIS_PDU_L1_PSNP | ISIS_PDU_L2_PSNP => PduHeader {
            size: ISIS_PSNP_HEADER_SIZE,
            pdu_len_offset: 0,
        },
        _ => {
            if ndo.vflag == 0 {
                nd_print!(ndo, ", length {length}")?;
                return Ok(true);
            }
            print_unknown_data(ndo, p, pptr, "\n\t  ", length)?;
            return Ok(false);
        }
    };
    let full_size = ISIS_COMMON_HEADER_SIZE + header.size;
    if usize::from(fixed_len) != full_size {
        // The original names the size of the LSP header alone for an LSP
        // and starts with a dash for a PSNP.
        match pdu_type {
            ISIS_PDU_L1_LSP | ISIS_PDU_L2_LSP => nd_print!(
                ndo,
                ", bogus fixed header length {fixed_len} should be {ISIS_LSP_HEADER_SIZE}"
            )?,
            ISIS_PDU_L1_PSNP | ISIS_PDU_L2_PSNP => nd_print!(
                ndo,
                "- bogus fixed header length {fixed_len} should be {full_size}"
            )?,
            _ => nd_print!(
                ndo,
                ", bogus fixed header length {fixed_len} should be {full_size}"
            )?,
        }
        return Ok(false);
    }
    tcheck(p, pptr, header.size)?;
    if (length as usize) < full_size {
        return Err(Goto::Trunc);
    }
    if ndo.vflag == 0 {
        print_brief_header(ndo, p, pptr, pdu_type)?;
        nd_print!(ndo, ", length {length}")?;
        return Ok(true);
    }
    let pdu_len = get_be_u16(p, pptr + header.pdu_len_offset)?;
    // The TLVs get decoded only as far as the PDU length says.
    if packet_len > u32::from(pdu_len) {
        packet_len = pdu_len.into();
        length = pdu_len.into();
    }
    print_verbose_header(ndo, p, pptr, pdu_type, pdu_len, length)?;
    if ndo.vflag > 1 && !print_unknown_data(ndo, p, pptr, "\n\t  ", header.size as u32)? {
        return Ok(false);
    }
    // print-isoclns.c, INVALID_OR_DECREMENT.
    if packet_len < full_size as u32 {
        nd_print!(ndo, " [packet length {packet_len} < {full_size}]")?;
        nd_print_invalid(ndo)?;
        return Ok(true);
    }
    packet_len -= full_size as u32;

    let mut pptr = full_size;
    while packet_len > 0 {
        tcheck(p, pptr, 2)?;
        if packet_len < 2 {
            return Err(Goto::Trunc);
        }
        let tlv_type = get_u8(p, pptr)?;
        let tlv_len = get_u8(p, pptr + 1)?;
        pptr += 2;
        packet_len -= 2;
        let name = tok2str(ISIS_TLV_VALUES, tlv_type).unwrap_or("unknown");
        nd_print!(ndo, "\n\t    {name} TLV #{tlv_type}, length: {tlv_len}")?;
        if packet_len < u32::from(tlv_len) {
            return Err(Goto::Trunc);
        }
        if let Some(decoded) = isis_print_tlv(ndo, p, pptr, tlv_type, tlv_len, length)? {
            return Ok(decoded);
        }
        // The label tlv_trunc of the original.
        if ndo.vflag > 1 && !print_unknown_data(ndo, p, pptr, TLV_INDENT, tlv_len.into())? {
            return Ok(false);
        }
        pptr += usize::from(tlv_len);
        packet_len -= u32::from(tlv_len);
    }
    // The original prints the straggler bytes left after the loop, which
    // ends only when none are left.
    Ok(true)
}

/// Prints the fixed header of a PDU in the brief form without -v.
fn print_brief_header(ndo: &mut Netdissect, p: &[u8], pptr: usize, pdu_type: u8) -> PrintResult {
    match pdu_type {
        ISIS_PDU_L1_LAN_IIH | ISIS_PDU_L2_LAN_IIH => {
            let source = isis_print_id(p, pptr + 1, SYSTEM_ID_LEN)?;
            nd_print!(ndo, ", src-id {source}")?;
            let lan = isis_print_id(p, pptr + 12, NODE_ID_LEN)?;
            let priority = get_u8(p, pptr + 11)?;
            nd_print!(ndo, ", lan-id {lan}, prio {priority}")
        }
        ISIS_PDU_PTP_IIH => {
            let source = isis_print_id(p, pptr + 1, SYSTEM_ID_LEN)?;
            nd_print!(ndo, ", src-id {source}")
        }
        ISIS_PDU_L1_LSP | ISIS_PDU_L2_LSP => {
            let lsp = isis_print_id(p, pptr + 4, LSP_ID_LEN)?;
            let seq = get_be_u32(p, pptr + 12)?;
            let lifetime = get_be_u16(p, pptr + 2)?;
            nd_print!(
                ndo,
                ", lsp-id {lsp}, seq 0x{seq:08x}, lifetime {lifetime:5}s"
            )
        }
        _ => {
            let source = isis_print_id(p, pptr + 2, NODE_ID_LEN)?;
            nd_print!(ndo, ", src-id {source}")
        }
    }
}

/// Prints the fixed header of a PDU with -v.
fn print_verbose_header(
    ndo: &mut Netdissect,
    p: &[u8],
    pptr: usize,
    pdu_type: u8,
    pdu_len: u16,
    length: u32,
) -> PrintResult {
    match pdu_type {
        ISIS_PDU_L1_LAN_IIH | ISIS_PDU_L2_LAN_IIH => {
            let source = isis_print_id(p, pptr + 1, SYSTEM_ID_LEN)?;
            let holding_time = get_be_u16(p, pptr + 7)?;
            let circuit = circuit_type(get_u8(p, pptr)?);
            nd_print!(
                ndo,
                "\n\t  source-id: {source},  holding time: {holding_time}s, Flags: [{circuit}]"
            )?;
            let lan = isis_print_id(p, pptr + 12, NODE_ID_LEN)?;
            let priority = get_u8(p, pptr + 11)? & ISIS_LAN_PRIORITY_MASK;
            nd_print!(
                ndo,
                "\n\t  lan-id:    {lan}, Priority: {priority}, PDU length: {pdu_len}"
            )
        }
        ISIS_PDU_PTP_IIH => {
            let source = isis_print_id(p, pptr + 1, SYSTEM_ID_LEN)?;
            let holding_time = get_be_u16(p, pptr + 7)?;
            let circuit = circuit_type(get_u8(p, pptr)?);
            nd_print!(
                ndo,
                "\n\t  source-id: {source}, holding time: {holding_time}s, Flags: [{circuit}]"
            )?;
            let circuit_id = get_u8(p, pptr + 11)?;
            nd_print!(
                ndo,
                "\n\t  circuit-id: 0x{circuit_id:02x}, PDU length: {pdu_len}"
            )
        }
        ISIS_PDU_L1_LSP | ISIS_PDU_L2_LSP => {
            let lsp = isis_print_id(p, pptr + 4, LSP_ID_LEN)?;
            let seq = get_be_u32(p, pptr + 12)?;
            let lifetime = get_be_u16(p, pptr + 2)?;
            let checksum = get_be_u16(p, pptr + 16)?;
            nd_print!(
                ndo,
                "\n\t  lsp-id: {lsp}, seq: 0x{seq:08x}, lifetime: {lifetime:5}s\n\t  chksum: 0x{checksum:04x}"
            )?;
            // The checksum covers the PDU from the LSP ID on.
            osi_print_cksum(
                ndo,
                after(p, pptr + 4),
                checksum,
                12,
                length.wrapping_sub(12),
            )?;
            let typeblock = get_u8(p, pptr + 18)?;
            let overload = if typeblock & 0x4 != 0 {
                "Overload bit set, "
            } else {
                ""
            };
            nd_print!(ndo, ", PDU length: {pdu_len}, Flags: [ {overload}")?;
            if typeblock & 0x78 != 0 {
                for (bit, name) in [
                    (0x8, "default "),
                    (0x10, "delay "),
                    (0x20, "expense "),
                    (0x40, "error "),
                ] {
                    if typeblock & bit != 0 {
                        nd_print!(ndo, "{name}")?;
                    }
                }
                nd_print!(ndo, "ATT bit set, ")?;
            }
            if typeblock & 0x80 != 0 {
                nd_print!(ndo, "P bit set, ")?;
            }
            let istype = typeblock & 0x3;
            let name = tok2str(ISIS_LSP_ISTYPE_VALUES, istype)
                .map_or_else(|| format!("Unknown(0x{istype:x})"), str::to_owned);
            nd_print!(ndo, "{name} ]")
        }
        ISIS_PDU_L1_CSNP | ISIS_PDU_L2_CSNP => {
            let source = isis_print_id(p, pptr + 2, NODE_ID_LEN)?;
            nd_print!(ndo, "\n\t  source-id:    {source}, PDU length: {pdu_len}")?;
            let start = isis_print_id(p, pptr + 9, LSP_ID_LEN)?;
            nd_print!(ndo, "\n\t  start lsp-id: {start}")?;
            let end = isis_print_id(p, pptr + 17, LSP_ID_LEN)?;
            nd_print!(ndo, "\n\t  end lsp-id:   {end}")
        }
        _ => {
            let source = isis_print_id(p, pptr + 2, NODE_ID_LEN)?;
            nd_print!(ndo, "\n\t  source-id:    {source}, PDU length: {pdu_len}")
        }
    }
}

/// The name of a circuit type.
fn circuit_type(circuit: u8) -> String {
    tok2str(ISIS_IIH_CIRCUIT_TYPE_VALUES, circuit).map_or_else(
        || format!("unknown circuit type 0x{circuit:02x}"),
        str::to_owned,
    )
}

/// Prints the entries of a TLV list such as the extended IS or IP
/// reachability, where each call of `entry` prints one entry and returns
/// its length, or 0 where the original jumps to `trunc`.
fn print_entries(
    ndo: &mut Netdissect,
    mut tptr: usize,
    mut tlen: u32,
    mut entry: impl FnMut(&mut Netdissect, usize, u32) -> Result<u32, Stop>,
) -> Result<(), Goto> {
    while tlen != 0 {
        let len = entry(ndo, tptr, tlen)?;
        if len == 0 {
            return Err(Goto::Trunc);
        }
        if tlen < len {
            nd_print!(ndo, " [remaining tlv length {tlen} < {len}]")?;
            nd_print_invalid(ndo)?;
            break;
        }
        tlen -= len;
        tptr += len as usize;
    }
    Ok(())
}

/// Prints the multi-topology ID that starts some TLVs and returns where
/// the rest begins and how long it is.
fn print_tlv_mtid(
    ndo: &mut Netdissect,
    p: &[u8],
    tptr: usize,
    tlen: u32,
) -> Result<(usize, u32), Goto> {
    let mt_len = isis_print_mtid(ndo, p, tptr, TLV_INDENT, tlen)?;
    if mt_len == 0 {
        return Err(Goto::Trunc);
    }
    Ok((tptr + mt_len as usize, tlen - mt_len))
}

/// Prints the value of a TLV at `pptr`. Returns `Some` with the result of
/// `isis_print` where the original returns from it, and `None` where it
/// goes on with the dump at the label tlv_trunc.
fn isis_print_tlv(
    ndo: &mut Netdissect,
    p: &[u8],
    pptr: usize,
    tlv_type: u8,
    tlv_len: u8,
    length: u32,
) -> Result<Option<bool>, Goto> {
    let mut tptr = pptr;
    let mut tlen = u32::from(tlv_len);
    match tlv_type {
        ISIS_TLV_AREA_ADDR => {
            while tlen != 0 {
                let alen = u32::from(get_u8(p, tptr)?);
                tptr += 1;
                tlen -= 1;
                if tlen < alen {
                    return Ok(None);
                }
                let area = get_isonsap_string(p, tptr, alen as usize)?;
                nd_print!(ndo, "{TLV_INDENT}Area address (length: {alen}): {area}")?;
                tptr += alen as usize;
                tlen -= alen;
            }
        }
        ISIS_TLV_ISNEIGH => {
            while tlen != 0 {
                if tlen < MAC_ADDR_LEN as u32 {
                    return Ok(None);
                }
                tcheck(p, tptr, MAC_ADDR_LEN)?;
                let snpa = isis_print_id(p, tptr, MAC_ADDR_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}SNPA: {snpa}")?;
                tlen -= MAC_ADDR_LEN as u32;
                tptr += MAC_ADDR_LEN;
            }
        }
        ISIS_TLV_INSTANCE_ID => {
            if tlen < 4 {
                return Ok(None);
            }
            let num_vals = (tlen - 2) / 2;
            let colon = if num_vals != 0 { ":" } else { "" };
            nd_print!(
                ndo,
                "{TLV_INDENT}Instance ID: {}, ITIDs({num_vals}){colon} ",
                get_be_u16(p, tptr)?
            )?;
            tptr += 2;
            for i in 0..num_vals {
                nd_print!(ndo, "{}", get_be_u16(p, tptr)?)?;
                if i < num_vals - 1 {
                    nd_print!(ndo, ", ")?;
                }
                tptr += 2;
            }
        }
        ISIS_TLV_PADDING => {}
        ISIS_TLV_MT_IS_REACH | ISIS_TLV_IS_ALIAS_ID | ISIS_TLV_EXT_IS_REACH => {
            if tlv_type == ISIS_TLV_MT_IS_REACH {
                (tptr, tlen) = print_tlv_mtid(ndo, p, tptr, tlen)?;
            }
            print_entries(ndo, tptr, tlen, |ndo, tptr, tlen| {
                isis_print_ext_is_reach(ndo, p, tptr, TLV_INDENT, tlv_type, tlen)
            })?;
        }
        ISIS_TLV_IS_REACH => {
            if tlen < 1 {
                return Ok(None);
            }
            let virtual_flag = get_u8(p, tptr)?;
            let name = tok2str(ISIS_IS_REACH_VIRTUAL_VALUES, virtual_flag).map_or_else(
                || format!("bogus virtual flag 0x{virtual_flag:02x}"),
                str::to_owned,
            );
            nd_print!(ndo, "{TLV_INDENT}{name}")?;
            tptr += 1;
            tlen -= 1;
            while tlen != 0 {
                if tlen < IS_REACH_SIZE {
                    return Ok(None);
                }
                tcheck(p, tptr, IS_REACH_SIZE as usize)?;
                let neighbor = isis_print_id(p, tptr + 4, NODE_ID_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}IS Neighbor: {neighbor}")?;
                isis_print_metric_block(ndo, p, tptr)?;
                tlen -= IS_REACH_SIZE;
                tptr += IS_REACH_SIZE as usize;
            }
        }
        ISIS_TLV_ESNEIGH => {
            while tlen != 0 {
                if tlen < ES_REACH_SIZE {
                    return Ok(None);
                }
                tcheck(p, tptr, ES_REACH_SIZE as usize)?;
                let neighbor = isis_print_id(p, tptr + 4, SYSTEM_ID_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}ES Neighbor: {neighbor}")?;
                isis_print_metric_block(ndo, p, tptr)?;
                tlen -= ES_REACH_SIZE;
                tptr += ES_REACH_SIZE as usize;
            }
        }
        ISIS_TLV_INT_IP_REACH | ISIS_TLV_EXT_IP_REACH => {
            if !isis_print_tlv_ip_reach(ndo, p, pptr, TLV_INDENT, tlv_len.into())? {
                return Ok(Some(true));
            }
        }
        ISIS_TLV_EXTD_IP_REACH
        | ISIS_TLV_MT_IP_REACH
        | ISIS_TLV_IP6_REACH
        | ISIS_TLV_MT_IP6_REACH => {
            if matches!(tlv_type, ISIS_TLV_MT_IP_REACH | ISIS_TLV_MT_IP6_REACH) {
                (tptr, tlen) = print_tlv_mtid(ndo, p, tptr, tlen)?;
            }
            let ipv6 = matches!(tlv_type, ISIS_TLV_IP6_REACH | ISIS_TLV_MT_IP6_REACH);
            print_entries(ndo, tptr, tlen, |ndo, tptr, _| {
                isis_print_extd_ip_reach(ndo, p, tptr, TLV_INDENT, ipv6)
            })?;
        }
        ISIS_TLV_IP6ADDR => {
            while tlen != 0 {
                if tlen < 16 {
                    return Ok(None);
                }
                let addr = get_ip6addr_string(ndo, p, tptr)?;
                nd_print!(ndo, "{TLV_INDENT}IPv6 interface address: {addr}")?;
                tptr += 16;
                tlen -= 16;
            }
        }
        ISIS_TLV_AUTH => return print_tlv_auth(ndo, p, tptr, tlen, length),
        ISIS_TLV_PTP_ADJ => {
            if tlen >= 1 {
                let state = get_u8(p, tptr)?;
                let name = tok2str(ISIS_PTP_ADJACENCY_VALUES, state).unwrap_or("unknown");
                nd_print!(ndo, "{TLV_INDENT}Adjacency State: {name} ({state})")?;
                tlen -= 1;
            }
            if tlen > 4 {
                let id = get_be_u32(p, tptr + 1)?;
                nd_print!(ndo, "{TLV_INDENT}Extended Local circuit-ID: 0x{id:08x}")?;
                tlen -= 4;
            }
            if tlen >= SYSTEM_ID_LEN as u32 {
                tcheck(p, tptr + 5, SYSTEM_ID_LEN)?;
                let id = isis_print_id(p, tptr + 5, SYSTEM_ID_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}Neighbor System-ID: {id}")?;
                tlen -= SYSTEM_ID_LEN as u32;
            }
            if tlen >= 4 {
                let id = get_be_u32(p, tptr + 11)?;
                nd_print!(
                    ndo,
                    "{TLV_INDENT}Neighbor Extended Local circuit-ID: 0x{id:08x}"
                )?;
            }
        }
        ISIS_TLV_PROTOCOLS => {
            nd_print!(ndo, "{TLV_INDENT}NLPID(s): ")?;
            while tlen != 0 {
                let nlpid = get_u8(p, tptr)?;
                let name = tok2str(NLPID_VALUES, nlpid).unwrap_or("unknown");
                nd_print!(ndo, "{name} (0x{nlpid:02x})")?;
                if tlen > 1 {
                    nd_print!(ndo, ", ")?;
                }
                tptr += 1;
                tlen -= 1;
            }
        }
        ISIS_TLV_MT_PORT_CAP => {
            if tlen < 2 {
                return Ok(None);
            }
            let v = get_be_u16(p, tptr)?;
            nd_print!(ndo, "\n\t       RES: {}, MTID(s): {}", v >> 12, v & 0x0fff)?;
            if tlen > 2 {
                isis_print_mt_port_cap_subtlv(ndo, p, tptr + 2, tlen - 2)?;
            }
        }
        ISIS_TLV_MT_CAPABILITY => {
            if tlen < 2 {
                return Ok(None);
            }
            let v = get_be_u16(p, tptr)?;
            nd_print!(
                ndo,
                "{TLV_INDENT}O: {}, RES: {}, MTID(s): {}",
                (v >> 15) & 0x01,
                (v >> 12) & 0x07,
                v & 0x0fff
            )?;
            if tlen > 2 {
                isis_print_mt_capability_subtlv(ndo, p, tptr + 2, tlen - 2)?;
            }
        }
        ISIS_TLV_TE_ROUTER_ID => {
            if tlen < 4 {
                return Ok(None);
            }
            let id = get_ipaddr_string(ndo, p, pptr)?;
            nd_print!(ndo, "{TLV_INDENT}Traffic Engineering Router ID: {id}")?;
        }
        ISIS_TLV_IPADDR => {
            while tlen != 0 {
                if tlen < 4 {
                    return Ok(None);
                }
                let addr = get_ipaddr_string(ndo, p, tptr)?;
                nd_print!(ndo, "{TLV_INDENT}IPv4 interface address: {addr}")?;
                tptr += 4;
                tlen -= 4;
            }
        }
        ISIS_TLV_HOSTNAME => {
            nd_print!(ndo, "{TLV_INDENT}Hostname: ")?;
            nd_printjnp(ndo, p, tptr, tlen)?;
        }
        ISIS_TLV_SHARED_RISK_GROUP => return print_tlv_shared_risk_group(ndo, p, tptr, tlen),
        ISIS_TLV_LSP => {
            while tlen != 0 {
                if tlen < TLV_LSP_SIZE {
                    return Ok(None);
                }
                tcheck(p, tptr + 2 + LSP_ID_LEN - 1, 1)?;
                let lsp = isis_print_id(p, tptr + 2, LSP_ID_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}lsp-id: {lsp}")?;
                nd_print!(ndo, ", seq: 0x{:08x}", get_be_u32(p, tptr + 10)?)?;
                nd_print!(ndo, ", lifetime: {:5}s", get_be_u16(p, tptr)?)?;
                nd_print!(ndo, ", chksum: 0x{:04x}", get_be_u16(p, tptr + 14)?)?;
                tlen -= TLV_LSP_SIZE;
                tptr += TLV_LSP_SIZE as usize;
            }
        }
        ISIS_TLV_CHECKSUM => {
            if tlen >= ISIS_TLV_CHECKSUM_MINLEN {
                tcheck(p, tptr, ISIS_TLV_CHECKSUM_MINLEN as usize)?;
                let checksum = get_be_u16(p, tptr)?;
                nd_print!(ndo, "{TLV_INDENT}checksum: 0x{checksum:04x} ")?;
                // A zero checksum is not checked. RFC 3358 zeroes it when
                // an HMAC-MD5 TLV is present.
                osi_print_cksum(ndo, p, checksum, tptr, length)?;
            }
        }
        ISIS_TLV_POI => {
            if tlen < 1 {
                return Ok(None);
            }
            let num_system_ids = get_u8(p, tptr)?;
            tptr += 1;
            tlen -= 1;
            if num_system_ids == 0 {
                nd_print!(ndo, " No system IDs supplied")?;
            } else {
                if tlen < SYSTEM_ID_LEN as u32 {
                    return Ok(None);
                }
                tcheck(p, tptr, SYSTEM_ID_LEN)?;
                let id = isis_print_id(p, tptr, SYSTEM_ID_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}Purge Originator System-ID: {id}")?;
                tptr += SYSTEM_ID_LEN;
                tlen -= SYSTEM_ID_LEN as u32;
                if num_system_ids > 1 {
                    if tlen < SYSTEM_ID_LEN as u32 {
                        return Ok(None);
                    }
                    // The original checks a byte past the second ID too.
                    tcheck(p, tptr, 2 * SYSTEM_ID_LEN + 1)?;
                    let id = isis_print_id(p, tptr, SYSTEM_ID_LEN)?;
                    nd_print!(ndo, "{TLV_INDENT}Received from System-ID: {id}")?;
                }
            }
        }
        ISIS_TLV_MT_SUPPORTED => {
            // The IDs take 2 bytes each, the loop goes down to a last odd
            // byte.
            while tlen != 0 {
                if tlen == 1 {
                    nd_print!(ndo, "{TLV_INDENT}invalid MT-ID")?;
                    break;
                }
                (tptr, tlen) = print_tlv_mtid(ndo, p, tptr, tlen)?;
            }
        }
        ISIS_TLV_RESTART_SIGNALING => {
            if tlen >= ISIS_TLV_RESTART_SIGNALING_FLAGLEN {
                tcheck(p, tptr, ISIS_TLV_RESTART_SIGNALING_FLAGLEN as usize)?;
                let flags = bittok2str(ISIS_RESTART_FLAG_VALUES, get_u8(p, tptr)?.into())
                    .unwrap_or_else(|| "none".to_string());
                nd_print!(ndo, "{TLV_INDENT}Flags [{flags}]")?;
                tptr += ISIS_TLV_RESTART_SIGNALING_FLAGLEN as usize;
                tlen -= ISIS_TLV_RESTART_SIGNALING_FLAGLEN;
                if tlen >= ISIS_TLV_RESTART_SIGNALING_HOLDTIMELEN {
                    tcheck(p, tptr, ISIS_TLV_RESTART_SIGNALING_HOLDTIMELEN as usize)?;
                    let time = get_be_u16(p, tptr)?;
                    nd_print!(ndo, ", Remaining holding time {time}s")?;
                    tptr += ISIS_TLV_RESTART_SIGNALING_HOLDTIMELEN as usize;
                    tlen -= ISIS_TLV_RESTART_SIGNALING_HOLDTIMELEN;
                    // An optional system ID.
                    if tlen == SYSTEM_ID_LEN as u32 {
                        tcheck(p, tptr, SYSTEM_ID_LEN)?;
                        let id = isis_print_id(p, tptr, SYSTEM_ID_LEN)?;
                        nd_print!(ndo, ", for {id}")?;
                    }
                }
            }
        }
        ISIS_TLV_IDRP_INFO => {
            if tlen >= 1 {
                let idrp = get_u8(p, tptr)?;
                let name = tok2str(ISIS_SUBTLV_IDRP_VALUES, idrp)
                    .map_or_else(|| format!("Unknown (0x{idrp:02x})"), str::to_owned);
                nd_print!(ndo, "{TLV_INDENT}Inter-Domain Information Type: {name}")?;
                tptr += 1;
                tlen -= 1;
                if idrp == ISIS_SUBTLV_IDRP_ASN {
                    if tlen < 2 {
                        return Ok(None);
                    }
                    nd_print!(ndo, "AS Number: {}", get_be_u16(p, tptr)?)?;
                } else if !print_unknown_data(ndo, p, tptr, TLV_INDENT, tlen)? {
                    return Ok(Some(false));
                }
            }
        }
        ISIS_TLV_LSP_BUFFERSIZE => {
            if tlen >= 2 {
                nd_print!(ndo, "{TLV_INDENT}LSP Buffersize: {}", get_be_u16(p, tptr)?)?;
            }
        }
        ISIS_TLV_PART_DIS => {
            while tlen != 0 {
                if tlen < SYSTEM_ID_LEN as u32 {
                    return Ok(None);
                }
                tcheck(p, tptr, SYSTEM_ID_LEN)?;
                let id = isis_print_id(p, tptr, SYSTEM_ID_LEN)?;
                nd_print!(ndo, "{TLV_INDENT}{id}")?;
                tptr += SYSTEM_ID_LEN;
                tlen -= SYSTEM_ID_LEN as u32;
            }
        }
        ISIS_TLV_PREFIX_NEIGH => {
            if tlen >= METRIC_BLOCK_SIZE {
                tcheck(p, tptr, METRIC_BLOCK_SIZE as usize)?;
                nd_print!(ndo, "{TLV_INDENT}Metric Block")?;
                isis_print_metric_block(ndo, p, tptr)?;
                tptr += METRIC_BLOCK_SIZE as usize;
                tlen -= METRIC_BLOCK_SIZE;
                while tlen != 0 {
                    // The length of the prefix counts semi-octets.
                    let prefix_len = u32::from(get_u8(p, tptr)?);
                    tptr += 1;
                    tlen -= 1;
                    if prefix_len < 2 {
                        nd_print!(ndo, "\n\t\tAddress: prefix length {prefix_len} < 2")?;
                        break;
                    }
                    if tlen < prefix_len / 2 {
                        break;
                    }
                    let address = get_isonsap_string(p, tptr, (prefix_len / 2) as usize)?;
                    nd_print!(ndo, "\n\t\tAddress: {address}/{}", prefix_len * 4)?;
                    tptr += (prefix_len / 2) as usize;
                    tlen -= prefix_len / 2;
                }
            }
        }
        ISIS_TLV_IIH_SEQNR => {
            if tlen >= 4 {
                nd_print!(ndo, "{TLV_INDENT}Sequence number: {}", get_be_u32(p, tptr)?)?;
            }
        }
        ISIS_TLV_ROUTER_CAPABILITY => {
            if tlen < 5 {
                nd_print!(ndo, " [object length {tlen} < 5]")?;
                nd_print_invalid(ndo)?;
            } else {
                let id = get_ipaddr_string(ndo, p, tptr)?;
                nd_print!(ndo, "{TLV_INDENT}Router-ID {id}")?;
                let flags = bittok2str(
                    ISIS_TLV_ROUTER_CAPABILITY_FLAGS,
                    get_u8(p, tptr + 4)?.into(),
                )
                .unwrap_or_else(|| "none".to_string());
                nd_print!(ndo, ", Flags [{flags}]")?;
                // An optional set of subTLVs.
                if tlen > 5 {
                    isis_print_router_cap_subtlv(ndo, p, tptr + 5, tlv_len - 5)?;
                }
            }
        }
        ISIS_TLV_VENDOR_PRIVATE => {
            if tlen >= 3 {
                let vendor_id = get_be_u24(p, tptr)?;
                let name = tok2str(OUI_VALUES, vendor_id).unwrap_or("Unknown");
                nd_print!(ndo, "{TLV_INDENT}Vendor: {name} ({vendor_id})")?;
                tptr += 3;
                tlen -= 3;
                if tlen != 0 && !print_unknown_data(ndo, p, tptr, "\n\t\t", tlen)? {
                    return Ok(Some(false));
                }
            }
        }
        // The TLVs without a decoder, ISIS_TLV_DECNET_PHASE4,
        // ISIS_TLV_LUCENT_PRIVATE, ISIS_TLV_IPAUTH and the Nortel ones among
        // them, get a dump unless -vv dumps all TLVs anyway.
        _ => {
            if ndo.vflag <= 1 && !print_unknown_data(ndo, p, pptr, "\n\t\t", tlv_len.into())? {
                return Ok(Some(false));
            }
        }
    }
    Ok(None)
}

/// Prints an authentication TLV, after `isis_print_tlv`.
fn print_tlv_auth(
    ndo: &mut Netdissect,
    p: &[u8],
    mut tptr: usize,
    mut tlen: u32,
    length: u32,
) -> Result<Option<bool>, Goto> {
    if tlen < 1 {
        return Ok(None);
    }
    let auth_type = get_u8(p, tptr)?;
    tptr += 1;
    tlen -= 1;
    let name = tok2str(ISIS_SUBTLV_AUTH_VALUES, auth_type).map_or_else(
        || format!("unknown Authentication type 0x{auth_type:02x}"),
        str::to_owned,
    );
    nd_print!(ndo, "{TLV_INDENT}{name}: ")?;
    match auth_type {
        ISIS_SUBTLV_AUTH_SIMPLE => nd_printjnp(ndo, p, tptr, tlen)?,
        ISIS_SUBTLV_AUTH_MD5 => {
            for i in 0..tlen as usize {
                nd_print!(ndo, "{:02x}", get_u8(p, tptr + i)?)?;
            }
            if tlen != ISIS_SUBTLV_AUTH_MD5_LEN {
                nd_print!(ndo, ", (invalid subTLV) ")?;
            }
            // The signature covers the whole PDU with the checksum and
            // the remaining lifetime of an LSP header cleared, at their
            // places after the common header whatever the PDU type.
            // print-isoclns.c, isis_clear_checksum_lifetime.
            let sigcheck = signature_verify(ndo, p, 0, length as usize, tptr, |copy| {
                let lsp = ISIS_COMMON_HEADER_SIZE;
                clear_field(copy, lsp + 2, 2);
                clear_field(copy, lsp + 4 + LSP_ID_LEN + 4, 2);
            })?;
            let check = tok2str(SIGNATURE_CHECK_VALUES, sigcheck).unwrap_or("Unknown");
            nd_print!(ndo, " ({check})")?;
        }
        ISIS_SUBTLV_AUTH_GENERIC => {
            if tlen < 2 {
                return Ok(None);
            }
            nd_print!(ndo, "{}, password: ", get_be_u16(p, tptr)?)?;
            tptr += 2;
            tlen -= 2;
            for i in 0..tlen as usize {
                nd_print!(ndo, "{:02x}", get_u8(p, tptr + i)?)?;
            }
        }
        _ => {
            if !print_unknown_data(ndo, p, tptr, "\n\t\t  ", tlen)? {
                return Ok(Some(false));
            }
        }
    }
    Ok(None)
}

/// Prints a shared risk link group TLV, after `isis_print_tlv`.
fn print_tlv_shared_risk_group(
    ndo: &mut Netdissect,
    p: &[u8],
    mut tptr: usize,
    mut tlen: u32,
) -> Result<Option<bool>, Goto> {
    if tlen < NODE_ID_LEN as u32 {
        return Ok(None);
    }
    tcheck(p, tptr, NODE_ID_LEN)?;
    let neighbor = isis_print_id(p, tptr, NODE_ID_LEN)?;
    nd_print!(ndo, "{TLV_INDENT}IS Neighbor: {neighbor}")?;
    tptr += NODE_ID_LEN;
    tlen -= NODE_ID_LEN as u32;
    if tlen < 1 {
        return Ok(None);
    }
    let numbered = if get_u8(p, tptr)? & 0x1 != 0 {
        "numbered"
    } else {
        "unnumbered"
    };
    nd_print!(ndo, ", Flags: [{numbered}]")?;
    tptr += 1;
    tlen -= 1;
    for name in ["interface", "neighbor"] {
        if tlen < 4 {
            return Ok(None);
        }
        let addr = get_ipaddr_string(ndo, p, tptr)?;
        nd_print!(ndo, "{TLV_INDENT}IPv4 {name} address: {addr}")?;
        tptr += 4;
        tlen -= 4;
    }
    while tlen != 0 {
        if tlen < 4 {
            return Ok(None);
        }
        nd_print!(ndo, "{TLV_INDENT}Link-ID: 0x{:08x}", get_be_u32(p, tptr)?)?;
        tptr += 4;
        tlen -= 4;
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-isoclns.c");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("isis.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables = [
            (values(ISIS_PDU_VALUES), "isis_pdu_values"),
            (values(ISIS_TLV_VALUES), "isis_tlv_values"),
            (
                values(ISIS_TLV_ROUTER_CAPABILITY_FLAGS),
                "isis_tlv_router_capability_flags",
            ),
            (
                values(ISIS_ROUTER_CAPABILITY_SUBTLV_VALUES),
                "isis_router_capability_subtlv_values",
            ),
            (
                values(ISIS_ROUTER_CAPABILITY_SR_FLAGS),
                "isis_router_capability_sr_flags",
            ),
            (
                values(ISIS_EXT_IS_REACH_SUBTLV_VALUES),
                "isis_ext_is_reach_subtlv_values",
            ),
            (
                values(ISIS_EXT_IP_REACH_SUBTLV_VALUES),
                "isis_ext_ip_reach_subtlv_values",
            ),
            (values(PREFIX_SID_FLAG_VALUES), "prefix_sid_flag_values"),
            (values(PREFIX_SID_ALGO_VALUES), "prefix_sid_algo_values"),
            (
                values(ISIS_SUBTLV_LINK_ATTRIBUTE_VALUES),
                "isis_subtlv_link_attribute_values",
            ),
            (
                values(ISIS_LAN_ADJ_SID_FLAG_VALUES),
                "isis_lan_adj_sid_flag_values",
            ),
            (values(ISIS_SUBTLV_AUTH_VALUES), "isis_subtlv_auth_values"),
            (values(ISIS_SUBTLV_IDRP_VALUES), "isis_subtlv_idrp_values"),
            (
                values(ISIS_MT_PORT_CAP_SUBTLV_VALUES),
                "isis_mt_port_cap_subtlv_values",
            ),
            (
                values(ISIS_MT_CAPABILITY_SUBTLV_VALUES),
                "isis_mt_capability_subtlv_values",
            ),
            (values(ISIS_MT_FLAG_VALUES), "isis_mt_flag_values"),
            (values(ISIS_MT_VALUES), "isis_mt_values"),
            (
                values(ISIS_IIH_CIRCUIT_TYPE_VALUES),
                "isis_iih_circuit_type_values",
            ),
            (values(ISIS_LSP_ISTYPE_VALUES), "isis_lsp_istype_values"),
            (
                values(ISIS_PTP_ADJACENCY_VALUES),
                "isis_ptp_adjacency_values",
            ),
            (
                values(ISIS_IS_REACH_VIRTUAL_VALUES),
                "isis_is_reach_virtual_values",
            ),
            (values(ISIS_RESTART_FLAG_VALUES), "isis_restart_flag_values"),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    /// The output of isis_print with -n for `packet`, with a note where
    /// the original returns 0 or stops the whole packet.
    fn isis(packet: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            match isis_print(&mut ndo, packet, length) {
                Ok(true) => {}
                Ok(false) => nd_print!(ndo, " [undecoded]").expect("printed"),
                Err(stop) => nd_print!(ndo, " [{stop:?}]").expect("printed"),
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn len(packet: &[u8]) -> u32 {
        u32::try_from(packet.len()).expect("a small packet")
    }

    const SYSTEM_ID: [u8; 6] = [0x19, 0x21, 0x68, 0x00, 0x10, 0x01];

    /// A level 1 LAN hello with a priority of 64 and a holding time of 30
    /// seconds.
    fn lan_hello() -> Vec<u8> {
        let mut packet = vec![0x83, 27, 1, 0, ISIS_PDU_L1_LAN_IIH, 1, 0, 0, 1];
        packet.extend(SYSTEM_ID);
        packet.extend([0, 30, 0, 27, 0x40]);
        packet.extend(SYSTEM_ID);
        packet.push(1);
        packet
    }

    /// A level 1 PSNP with `tlvs` after its header.
    fn psnp(tlvs: &[u8]) -> Vec<u8> {
        let total = u16::try_from(17 + tlvs.len()).expect("a small packet");
        let mut packet = vec![0x83, 17, 1, 0, ISIS_PDU_L1_PSNP, 1, 0, 0];
        packet.extend(total.to_be_bytes());
        packet.extend(SYSTEM_ID);
        packet.push(0);
        packet.extend(tlvs);
        packet
    }

    /// The verbose output of the header of `psnp` for a PDU of `length`
    /// bytes.
    fn psnp_header(length: usize) -> String {
        format!(
            "IS-IS, length {length}\n\tL1 PSNP, hlen: 17, v: 1, pdu-v: 1, \
             sys-id-len: 6 (0), max-area: 3 (0)\n\t  source-id:    1921.6800.1001.00, \
             PDU length: {length}"
        )
    }

    #[test]
    fn ids() {
        let id = [0x19, 0x21, 0x68, 0x00, 0x10, 0x01, 0x02, 0x03];
        assert_eq!(
            isis_print_id(&id, 0, SYSTEM_ID_LEN).unwrap(),
            "1921.6800.1001"
        );
        assert_eq!(
            isis_print_id(&id, 0, NODE_ID_LEN).unwrap(),
            "1921.6800.1001.02"
        );
        assert_eq!(
            isis_print_id(&id, 0, LSP_ID_LEN).unwrap(),
            "1921.6800.1001.02-03"
        );
        assert!(isis_print_id(&id, 1, LSP_ID_LEN).is_err());
    }

    #[test]
    fn hellos() {
        let packet = lan_hello();
        assert_eq!(
            isis(&packet, len(&packet), 0),
            "IS-IS, L1 Lan IIH, src-id 1921.6800.1001, lan-id 1921.6800.1001.01, prio 64, \
             length 27"
        );
        assert_eq!(
            isis(&packet, len(&packet), 1),
            "IS-IS, length 27\n\tL1 Lan IIH, hlen: 27, v: 1, pdu-v: 1, sys-id-len: 6 (0), \
             max-area: 3 (0)\n\t  source-id: 1921.6800.1001,  holding time: 30s, \
             Flags: [Level 1 only]\n\t  lan-id:    1921.6800.1001.01, Priority: 64, \
             PDU length: 27"
        );
        // A PDU length below the header size leaves no room for TLVs.
        let mut short = packet.clone();
        short[18] = 20;
        assert!(
            isis(&short, len(&short), 1)
                .ends_with("PDU length: 20 [packet length 20 < 27] (invalid)")
        );
        // A cut header.
        assert_eq!(
            isis(&packet[..20], len(&packet), 0),
            "IS-IS, L1 Lan IIH [|isis]"
        );
    }

    #[test]
    fn header_checks() {
        let packet = lan_hello();
        let with = |index: usize, value: u8| {
            let mut changed = packet.clone();
            changed[index] = value;
            isis(&changed, len(&changed), 0)
        };
        assert_eq!(
            with(2, 2),
            "IS-ISversion 2 packet not supported [undecoded]"
        );
        assert_eq!(
            with(3, 3),
            "IS-ISsystem ID length of 3 is not supported [undecoded]"
        );
        assert_eq!(
            with(5, 0),
            "IS-ISversion 0 packet not supported [undecoded]"
        );
        assert_eq!(
            with(1, 28),
            "IS-ISfixed header length 28 > packet length 27 [undecoded]"
        );
        assert_eq!(
            with(1, 7),
            "IS-ISfixed header length 7 < minimum header size 8 [undecoded]"
        );
        assert_eq!(with(7, 255), "IS-ISbad packet -- 255 areas [undecoded]");
        assert_eq!(
            with(4, ISIS_PDU_L2_CSNP),
            "IS-IS, L2 CSNP, bogus fixed header length 27 should be 33 [undecoded]"
        );
        // The original names the size of the LSP header alone.
        let mut lsp = packet.clone();
        lsp[1] = 26;
        lsp[4] = ISIS_PDU_L1_LSP;
        assert_eq!(
            isis(&lsp, len(&lsp), 0),
            "IS-IS, L1 LSP, bogus fixed header length 26 should be 19 [undecoded]"
        );
        assert_eq!(
            with(4, ISIS_PDU_L1_PSNP),
            "IS-IS, L1 PSNP- bogus fixed header length 27 should be 17 [undecoded]"
        );
        assert_eq!(with(4, 99), "IS-IS, unknown PDU-Type 99, length 27");
        assert_eq!(isis(&packet[..7], 27, 0), " [|isis]");
    }

    #[test]
    fn simple_tlvs() {
        let tlvs = [
            &[ISIS_TLV_HOSTNAME, 3, b'r', b'1', 0][..],
            &[ISIS_TLV_LSP_BUFFERSIZE, 2, 0x05, 0xdc],
            &[ISIS_TLV_EXTD_IP_REACH, 8, 0, 0, 0, 10, 0x18, 10, 1, 2],
            &[ISIS_TLV_DECNET_PHASE4, 2, 0xab, 0xcd],
        ]
        .concat();
        let packet = psnp(&tlvs);
        let expected = psnp_header(packet.len())
            + "\n\t    Hostname TLV #137, length: 3\n\t      Hostname: r1"
            + "\n\t    LSP Buffersize TLV #14, length: 2\n\t      LSP Buffersize: 1500"
            + "\n\t    Extended IPv4 Reachability TLV #135, length: 8"
            + "\n\t      IPv4 prefix:        10.1.2.0/24, Distribution: up, Metric: 10"
            + "\n\t    DECnet Phase IV TLV #42, length: 2\n\t\t0x0000:  abcd";
        assert_eq!(isis(&packet, len(&packet), 1), expected);
    }

    #[test]
    fn reachability() {
        let mut neighbor = vec![ISIS_TLV_EXT_IS_REACH, 16];
        neighbor.extend(SYSTEM_ID);
        neighbor.extend([
            0,
            0,
            0,
            10,
            5,
            ISIS_SUBTLV_EXT_IS_REACH_TE_METRIC,
            3,
            0,
            0,
            20,
        ]);
        let packet = psnp(&neighbor);
        assert_eq!(
            isis(&packet, len(&packet), 1),
            psnp_header(packet.len())
                + "\n\t    Extended IS Reachability TLV #22, length: 16"
                + "\n\t      IS Neighbor: 1921.6800.1001.00, Metric: 10, sub-TLVs present (5)"
                + "\n\t        Traffic Engineering Metric subTLV #18, length: 3, 20"
        );
        // A prefix longer than an IPv4 address ends the PDU.
        let packet = psnp(&[ISIS_TLV_EXTD_IP_REACH, 5, 0, 0, 0, 1, 0x21]);
        assert_eq!(
            isis(&packet, len(&packet), 1),
            psnp_header(packet.len())
                + "\n\t    Extended IPv4 Reachability TLV #135, length: 5"
                + "\n\t      IPv4 prefix: bad bit length 33 [|isis]"
        );
        // A TLV longer than the rest of the PDU.
        let packet = psnp(&[ISIS_TLV_PADDING, 4, 0]);
        assert_eq!(
            isis(&packet, len(&packet), 1),
            psnp_header(packet.len()) + "\n\t    Padding TLV #8, length: 4 [|isis]"
        );
    }

    /// Prints `tlv` whole with -v and -vv and cut short with -vv. A panic
    /// fails the test.
    fn print_all_ways(tlv: &[u8]) {
        let packet = psnp(tlv);
        isis(&packet, len(&packet), 1);
        for cut in [0, 1, 3] {
            let captured = &packet[..packet.len() - cut.min(tlv.len())];
            isis(captured, len(&packet), 2);
        }
    }

    /// The bodies a hostile TLV gets, from `length` bytes of a pattern.
    fn bodies(length: u8) -> impl Iterator<Item = Vec<u8>> {
        let length = usize::from(length);
        [0xff, 0x05]
            .into_iter()
            .map(move |fill| vec![fill; length])
            .chain(std::iter::once(
                (0..length).map(|i| (i * 7 % 256) as u8).collect(),
            ))
    }

    #[test]
    fn hostile_tlvs_do_not_panic() {
        for tlv_type in 0..=255 {
            for length in 0..=48 {
                for body in bodies(length) {
                    let mut tlv = vec![tlv_type, length];
                    tlv.extend(&body);
                    print_all_ways(&tlv);
                    // A length past the end of the PDU.
                    tlv[1] = length.saturating_add(3);
                    print_all_ways(&tlv);
                }
            }
        }
    }

    #[test]
    fn hostile_subtlvs_do_not_panic() {
        // The bytes of each TLV before its subTLVs, where the last one is
        // the sum of their lengths when the TLV has one.
        let mut neighbor = SYSTEM_ID.to_vec();
        neighbor.extend([0, 0, 0, 10]);
        let containers: [(u8, Vec<u8>, bool); 9] = [
            (ISIS_TLV_EXT_IS_REACH, neighbor.clone(), true),
            (
                ISIS_TLV_MT_IS_REACH,
                [&[0, 2][..], &neighbor].concat(),
                true,
            ),
            (ISIS_TLV_IS_ALIAS_ID, neighbor[..7].to_vec(), true),
            (ISIS_TLV_EXTD_IP_REACH, vec![0, 0, 0, 1, 0x48, 10], true),
            (ISIS_TLV_IP6_REACH, vec![0, 0, 0, 1, 0x20, 8, 0x20], true),
            (ISIS_TLV_ROUTER_CAPABILITY, vec![10, 0, 0, 1, 3], false),
            (ISIS_TLV_MT_PORT_CAP, vec![0, 1], false),
            (ISIS_TLV_MT_CAPABILITY, vec![0, 1], false),
            (ISIS_TLV_AUTH, Vec::new(), false),
        ];
        for (tlv_type, head, has_sum) in &containers {
            for subtlv_type in 0..=255 {
                for length in [0, 1, 2, 3, 4, 5, 8, 9, 19, 33, 36, 102] {
                    for body in bodies(length) {
                        let mut value = head.clone();
                        if *has_sum {
                            value.push(length.saturating_add(2));
                        }
                        value.push(subtlv_type);
                        if *tlv_type != ISIS_TLV_AUTH {
                            value.push(length);
                        }
                        value.extend(&body);
                        let mut tlv = vec![*tlv_type, u8::try_from(value.len()).unwrap_or(255)];
                        tlv.extend(&value);
                        print_all_ways(&tlv);
                    }
                }
            }
        }
    }

    #[test]
    fn hostile_headers_do_not_panic() {
        let mut lsp = vec![0x83, 27, 1, 0, ISIS_PDU_L2_LSP, 1, 0, 0, 0, 40, 4, 0xb0];
        lsp.extend([
            0x19, 0x21, 0x68, 0x00, 0x10, 0x01, 0, 0, 0, 0, 0, 1, 0, 0, 0xff,
        ]);
        lsp.extend([ISIS_TLV_CHECKSUM, 2, 0x12, 0x34, ISIS_TLV_PTP_ADJ, 15]);
        lsp.extend([2; 15]);
        let mut ptp = vec![0x83, 20, 1, 6, ISIS_PDU_PTP_IIH, 1, 0, 5, 3];
        ptp.extend(SYSTEM_ID);
        ptp.extend([0, 30, 0, 9, 1, ISIS_TLV_AREA_ADDR, 4, 3, 0x49, 0, 1]);
        let mut csnp = vec![0x83, 33, 1, 0, ISIS_PDU_L1_CSNP, 1, 0, 0, 0, 33];
        csnp.extend([0x22; 23]);
        for packet in [lan_hello(), lsp, ptp, csnp] {
            for index in 0..packet.len() {
                for value in [0, 1, 6, 0x7f, 0xff] {
                    let mut changed = packet.clone();
                    changed[index] = value;
                    for end in 0..=changed.len() {
                        for vflag in [0, 1, 2] {
                            isis(&changed[..end], len(&changed), vflag);
                            isis(&changed[..end], u32::MAX, vflag);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn multi_topology_ids() {
        let packet = psnp(&[ISIS_TLV_MT_SUPPORTED, 5, 0x80, 0x02, 0x0f, 0xff, 0]);
        assert_eq!(
            isis(&packet, len(&packet), 1),
            psnp_header(packet.len())
                + "\n\t    Multi Topology TLV #229, length: 5"
                + "\n\t      IPv6 unicast Topology (0x002), Flags: [Overload bit set]"
                + "\n\t      Development, Experimental or Proprietary Topology (0xfff), \
                   Flags: [none]"
                + "\n\t      invalid MT-ID"
        );
    }
}
