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

use crate::addrtoname::{get_etheraddr_string, get_ipaddr_string, ieee8021q_tci_string};
use crate::ethertype::{ETHERTYPE_8021Q, ETHERTYPE_ARP, ETHERTYPE_IP};
use crate::extract::{after, get_be_u16, get_be_u32, get_be_u64, get_u8, tcheck_len_longjmp};
use crate::ipproto::IPPROTO_ICMP;
use crate::netdissect::{
    Cmp, Invalid, MAC_ADDR_LEN, Netdissect, PrintResult, nd_icheckmsg_u, nd_print,
};
use crate::oui::OUI_BSN;
use crate::print_ether::ether_print;
use crate::print_openflow::{
    Decoder, MsgTypeInfo, Req, of_bitmap_print, of_data_print, of_vendor_name, skip_invalid,
};
use crate::util_print::{nd_printjnp, nd_printn_get, tok2str, tok2str_or_else};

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
const OF_PHY_PORT_FIXLEN: u32 = 48;
const OF_ACTION_MINLEN: u32 = 8;
const OF_MATCH_FIXLEN: u32 = 40;
const OF_QUEUE_PROP_MINLEN: u32 = 8;
const OF_QUEUE_PROP_MIN_RATE_FIXLEN: u32 = 16;
const OF_PACKET_QUEUE_MINLEN: u32 = 8;
const OFP_MAX_PORT_NAME_LEN: u32 = 16;
const OF_DESC_STATS_REPLY_FIXLEN: u32 = 1056;
const OF_FLOW_STATS_REQUEST_FIXLEN: u32 = 44;
const OF_FLOW_STATS_REPLY_MINLEN: u32 = 88;
const OF_AGGREGATE_STATS_REPLY_FIXLEN: u32 = 24;
const OF_TABLE_STATS_REPLY_FIXLEN: u32 = 64;
const OF_PORT_STATS_REQUEST_FIXLEN: u32 = 8;
const OF_PORT_STATS_REPLY_FIXLEN: u32 = 104;
const OF_QUEUE_STATS_REQUEST_FIXLEN: u32 = 8;
const OF_QUEUE_STATS_REPLY_FIXLEN: u32 = 32;
const OFP_MAX_TABLE_NAME_LEN: u32 = 32;
const DESC_STR_LEN: u32 = 256;
const SERIAL_NUM_LEN: u32 = 32;
const OFP_VLAN_NONE: u16 = 0xffff;
const OFPPS_LINK_DOWN: u32 = 1;
const OFPPS_STP_MASK: u32 = 3 << 8;
const OFPFW_NW_SRC_SHIFT: u32 = 8;
const OFPFW_NW_SRC_MASK: u32 = 0x3f << 8;
const OFPFW_NW_DST_SHIFT: u32 = 14;
const OFPFW_NW_DST_MASK: u32 = 0x3f << 14;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPFW_U: u32 = 0xffc00000;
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
const OFPPC_PORT_DOWN: u32 = 1;
const OFPPC_NO_STP: u32 = 1 << 1;
const OFPPC_NO_RECV: u32 = 1 << 2;
const OFPPC_NO_RECV_STP: u32 = 1 << 3;
const OFPPC_NO_FLOOD: u32 = 1 << 4;
const OFPPC_NO_FWD: u32 = 1 << 5;
const OFPPC_NO_PACKET_IN: u32 = 1 << 6;
const OFPPS_STP_LISTEN: u32 = 0;
const OFPPS_STP_LEARN: u32 = 1 << 8;
const OFPPS_STP_FORWARD: u32 = 512;
const OFPPS_STP_BLOCK: u32 = 768;
const OFPP_MAX: u32 = 0xff00;
const OFPP_IN_PORT: u32 = 0xfff8;
const OFPP_TABLE: u32 = 0xfff9;
const OFPP_NORMAL: u32 = 0xfffa;
const OFPP_FLOOD: u32 = 0xfffb;
const OFPP_ALL: u32 = 0xfffc;
const OFPP_CONTROLLER: u32 = 0xfffd;
const OFPP_LOCAL: u32 = 0xfffe;
const OFPP_NONE: u32 = 0xffff;
const OFPPF_10MB_HD: u32 = 1;
const OFPPF_10MB_FD: u32 = 1 << 1;
const OFPPF_100MB_HD: u32 = 1 << 2;
const OFPPF_100MB_FD: u32 = 1 << 3;
const OFPPF_1GB_HD: u32 = 1 << 4;
const OFPPF_1GB_FD: u32 = 1 << 5;
const OFPPF_10GB_FD: u32 = 1 << 6;
const OFPPF_COPPER: u32 = 1 << 7;
const OFPPF_FIBER: u32 = 1 << 8;
const OFPPF_AUTONEG: u32 = 1 << 9;
const OFPPF_PAUSE: u32 = 1 << 10;
const OFPPF_PAUSE_ASYM: u32 = 1 << 11;
const OFPQT_NONE: u32 = 0x0000;
const OFPQT_MIN_RATE: u32 = 0x0001;
const OFPFW_IN_PORT: u32 = 1;
const OFPFW_DL_VLAN: u32 = 1 << 1;
const OFPFW_DL_SRC: u32 = 1 << 2;
const OFPFW_DL_DST: u32 = 1 << 3;
const OFPFW_DL_TYPE: u32 = 1 << 4;
const OFPFW_NW_PROTO: u32 = 1 << 5;
const OFPFW_TP_SRC: u32 = 1 << 6;
const OFPFW_TP_DST: u32 = 1 << 7;
const OFPFW_DL_VLAN_PCP: u32 = 1 << 20;
const OFPFW_NW_TOS: u32 = 1 << 21;
const OFPAT_OUTPUT: u32 = 0x0000;
const OFPAT_SET_VLAN_VID: u32 = 0x0001;
const OFPAT_SET_VLAN_PCP: u32 = 0x0002;
const OFPAT_STRIP_VLAN: u32 = 0x0003;
const OFPAT_SET_DL_SRC: u32 = 0x0004;
const OFPAT_SET_DL_DST: u32 = 0x0005;
const OFPAT_SET_NW_SRC: u32 = 0x0006;
const OFPAT_SET_NW_DST: u32 = 0x0007;
const OFPAT_SET_NW_TOS: u32 = 0x0008;
const OFPAT_SET_TP_SRC: u32 = 0x0009;
const OFPAT_SET_TP_DST: u32 = 0x000a;
const OFPAT_ENQUEUE: u32 = 0x000b;
const OFPAT_VENDOR: u32 = 0xffff;
const OFPC_FLOW_STATS: u32 = 1;
const OFPC_TABLE_STATS: u32 = 1 << 1;
const OFPC_PORT_STATS: u32 = 1 << 2;
const OFPC_STP: u32 = 1 << 3;
const OFPC_RESERVED: u32 = 1 << 4;
const OFPC_IP_REASM: u32 = 1 << 5;
const OFPC_QUEUE_STATS: u32 = 1 << 6;
const OFPC_ARP_MATCH_IP: u32 = 1 << 7;
const OFPC_FRAG_NORMAL: u32 = 0x0000;
const OFPC_FRAG_DROP: u32 = 0x0001;
const OFPC_FRAG_REASM: u32 = 0x0002;
const OFPFC_ADD: u32 = 0x0000;
const OFPFC_MODIFY: u32 = 0x0001;
const OFPFC_MODIFY_STRICT: u32 = 0x0002;
const OFPFC_DELETE: u32 = 0x0003;
const OFPFC_DELETE_STRICT: u32 = 0x0004;
const OFPFF_SEND_FLOW_REM: u32 = 1;
const OFPFF_CHECK_OVERLAP: u32 = 1 << 1;
const OFPFF_EMERG: u32 = 1 << 2;
const OFPST_DESC: u32 = 0x0000;
const OFPST_FLOW: u32 = 0x0001;
const OFPST_AGGREGATE: u32 = 0x0002;
const OFPST_TABLE: u32 = 0x0003;
const OFPST_PORT: u32 = 0x0004;
const OFPST_QUEUE: u32 = 0x0005;
const OFPST_VENDOR: u32 = 0xffff;
const OFPQ_ALL: u32 = 0xffffffff;
const OFPSF_REPLY_MORE: u32 = 0x0001;
const OFPR_NO_MATCH: u32 = 0x00;
const OFPR_ACTION: u32 = 0x01;
const OFPRR_IDLE_TIMEOUT: u32 = 0x00;
const OFPRR_HARD_TIMEOUT: u32 = 0x01;
const OFPRR_DELETE: u32 = 0x02;
const OFPPR_ADD: u32 = 0x00;
const OFPPR_DELETE: u32 = 0x01;
const OFPPR_MODIFY: u32 = 0x02;
const OFPET_HELLO_FAILED: u32 = 0x0000;
const OFPET_BAD_REQUEST: u32 = 0x0001;
const OFPET_BAD_ACTION: u32 = 0x0002;
const OFPET_FLOW_MOD_FAILED: u32 = 0x0003;
const OFPET_PORT_MOD_FAILED: u32 = 0x0004;
const OFPET_QUEUE_OP_FAILED: u32 = 0x0005;
const OFPHFC_INCOMPATIBLE: u32 = 0x0000;
const OFPHFC_EPERM: u32 = 0x0001;
const OFPBRC_BAD_VERSION: u32 = 0x0000;
const OFPBRC_BAD_TYPE: u32 = 0x0001;
const OFPBRC_BAD_STAT: u32 = 0x0002;
const OFPBRC_BAD_VENDOR: u32 = 0x0003;
const OFPBRC_BAD_SUBTYPE: u32 = 0x0004;
const OFPBRC_EPERM: u32 = 0x0005;
const OFPBRC_BAD_LEN: u32 = 0x0006;
const OFPBRC_BUFFER_EMPTY: u32 = 0x0007;
const OFPBRC_BUFFER_UNKNOWN: u32 = 0x0008;
const OFPBAC_BAD_TYPE: u32 = 0x0000;
const OFPBAC_BAD_LEN: u32 = 0x0001;
const OFPBAC_BAD_VENDOR: u32 = 0x0002;
const OFPBAC_BAD_VENDOR_TYPE: u32 = 0x0003;
const OFPBAC_BAD_OUT_PORT: u32 = 0x0004;
const OFPBAC_BAD_ARGUMENT: u32 = 0x0005;
const OFPBAC_EPERM: u32 = 0x0006;
const OFPBAC_TOO_MANY: u32 = 0x0007;
const OFPBAC_BAD_QUEUE: u32 = 0x0008;
const OFPFMFC_ALL_TABLES_FULL: u32 = 0x0000;
const OFPFMFC_OVERLAP: u32 = 0x0001;
const OFPFMFC_EPERM: u32 = 0x0002;
const OFPFMFC_BAD_EMERG_TIMEOUT: u32 = 0x0003;
const OFPFMFC_BAD_COMMAND: u32 = 0x0004;
const OFPFMFC_UNSUPPORTED: u32 = 0x0005;
const OFPPMFC_BAD_PORT: u32 = 0x0000;
const OFPPMFC_BAD_HW_ADDR: u32 = 0x0001;
const OFPQOFC_BAD_PORT: u32 = 0x0000;
const OFPQOFC_BAD_QUEUE: u32 = 0x0001;
const OFPQOFC_EPERM: u32 = 0x0002;
const BSN_ACTION_MIRROR: u32 = 1;
const BSN_ACTION_SET_TUNNEL_DST: u32 = 2;
const BSN_ACTION_CHECKSUM: u32 = 4;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPPC_U: u32 = 0xffffff80;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPPS_U: u32 = 0xfffffcfe;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPPF_U: u32 = 0xfffff000;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPAT_U: u32 = 0xfffff000;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPCAP_U: u32 = 0xffffff10;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPFF_U: u32 = 0xfffffff8;
/// The bits that print-openflow-1.0.c leaves unassigned.
const OFPSF_REPLY_U: u32 = 0xfffffffe;

/// print-openflow-1.0.c, ofppc_bm.
const OFPPC_BM: &[(u32, &str)] = &[
    (OFPPC_PORT_DOWN, "PORT_DOWN"),
    (OFPPC_NO_STP, "NO_STP"),
    (OFPPC_NO_RECV, "NO_RECV"),
    (OFPPC_NO_RECV_STP, "NO_RECV_STP"),
    (OFPPC_NO_FLOOD, "NO_FLOOD"),
    (OFPPC_NO_FWD, "NO_FWD"),
    (OFPPC_NO_PACKET_IN, "NO_PACKET_IN"),
];

/// print-openflow-1.0.c, ofpps_stp_str.
const OFPPS_STP_STR: &[(u32, &str)] = &[
    (OFPPS_STP_LISTEN, "STP_LISTEN"),
    (OFPPS_STP_LEARN, "STP_LEARN"),
    (OFPPS_STP_FORWARD, "STP_FORWARD"),
    (OFPPS_STP_BLOCK, "STP_BLOCK"),
];

/// print-openflow-1.0.c, ofpp_str.
const OFPP_STR: &[(u32, &str)] = &[
    (OFPP_MAX, "MAX"),
    (OFPP_IN_PORT, "IN_PORT"),
    (OFPP_TABLE, "TABLE"),
    (OFPP_NORMAL, "NORMAL"),
    (OFPP_FLOOD, "FLOOD"),
    (OFPP_ALL, "ALL"),
    (OFPP_CONTROLLER, "CONTROLLER"),
    (OFPP_LOCAL, "LOCAL"),
    (OFPP_NONE, "NONE"),
];

/// print-openflow-1.0.c, ofppf_bm.
const OFPPF_BM: &[(u32, &str)] = &[
    (OFPPF_10MB_HD, "10MB_HD"),
    (OFPPF_10MB_FD, "10MB_FD"),
    (OFPPF_100MB_HD, "100MB_HD"),
    (OFPPF_100MB_FD, "100MB_FD"),
    (OFPPF_1GB_HD, "1GB_HD"),
    (OFPPF_1GB_FD, "1GB_FD"),
    (OFPPF_10GB_FD, "10GB_FD"),
    (OFPPF_COPPER, "COPPER"),
    (OFPPF_FIBER, "FIBER"),
    (OFPPF_AUTONEG, "AUTONEG"),
    (OFPPF_PAUSE, "PAUSE"),
    (OFPPF_PAUSE_ASYM, "PAUSE_ASYM"),
];

/// print-openflow-1.0.c, ofpqt_str.
const OFPQT_STR: &[(u32, &str)] = &[(OFPQT_NONE, "NONE"), (OFPQT_MIN_RATE, "MIN_RATE")];

/// print-openflow-1.0.c, ofpfw_bm.
const OFPFW_BM: &[(u32, &str)] = &[
    (OFPFW_IN_PORT, "IN_PORT"),
    (OFPFW_DL_VLAN, "DL_VLAN"),
    (OFPFW_DL_SRC, "DL_SRC"),
    (OFPFW_DL_DST, "DL_DST"),
    (OFPFW_DL_TYPE, "DL_TYPE"),
    (OFPFW_NW_PROTO, "NW_PROTO"),
    (OFPFW_TP_SRC, "TP_SRC"),
    (OFPFW_TP_DST, "TP_DST"),
    (OFPFW_DL_VLAN_PCP, "DL_VLAN_PCP"),
    (OFPFW_NW_TOS, "NW_TOS"),
];

/// print-openflow-1.0.c, ofpat_str.
const OFPAT_STR: &[(u32, &str)] = &[
    (OFPAT_OUTPUT, "OUTPUT"),
    (OFPAT_SET_VLAN_VID, "SET_VLAN_VID"),
    (OFPAT_SET_VLAN_PCP, "SET_VLAN_PCP"),
    (OFPAT_STRIP_VLAN, "STRIP_VLAN"),
    (OFPAT_SET_DL_SRC, "SET_DL_SRC"),
    (OFPAT_SET_DL_DST, "SET_DL_DST"),
    (OFPAT_SET_NW_SRC, "SET_NW_SRC"),
    (OFPAT_SET_NW_DST, "SET_NW_DST"),
    (OFPAT_SET_NW_TOS, "SET_NW_TOS"),
    (OFPAT_SET_TP_SRC, "SET_TP_SRC"),
    (OFPAT_SET_TP_DST, "SET_TP_DST"),
    (OFPAT_ENQUEUE, "ENQUEUE"),
    (OFPAT_VENDOR, "VENDOR"),
];

/// print-openflow-1.0.c, ofpat_bm.
const OFPAT_BM: &[(u32, &str)] = &[
    (1 << OFPAT_OUTPUT, "OUTPUT"),
    (1 << OFPAT_SET_VLAN_VID, "SET_VLAN_VID"),
    (1 << OFPAT_SET_VLAN_PCP, "SET_VLAN_PCP"),
    (1 << OFPAT_STRIP_VLAN, "STRIP_VLAN"),
    (1 << OFPAT_SET_DL_SRC, "SET_DL_SRC"),
    (1 << OFPAT_SET_DL_DST, "SET_DL_DST"),
    (1 << OFPAT_SET_NW_SRC, "SET_NW_SRC"),
    (1 << OFPAT_SET_NW_DST, "SET_NW_DST"),
    (1 << OFPAT_SET_NW_TOS, "SET_NW_TOS"),
    (1 << OFPAT_SET_TP_SRC, "SET_TP_SRC"),
    (1 << OFPAT_SET_TP_DST, "SET_TP_DST"),
    (1 << OFPAT_ENQUEUE, "ENQUEUE"),
];

/// print-openflow-1.0.c, ofp_capabilities_bm.
const OFP_CAPABILITIES_BM: &[(u32, &str)] = &[
    (OFPC_FLOW_STATS, "FLOW_STATS"),
    (OFPC_TABLE_STATS, "TABLE_STATS"),
    (OFPC_PORT_STATS, "PORT_STATS"),
    (OFPC_STP, "STP"),
    (OFPC_RESERVED, "RESERVED"),
    (OFPC_IP_REASM, "IP_REASM"),
    (OFPC_QUEUE_STATS, "QUEUE_STATS"),
    (OFPC_ARP_MATCH_IP, "ARP_MATCH_IP"),
];

/// print-openflow-1.0.c, ofp_config_str.
const OFP_CONFIG_STR: &[(u32, &str)] = &[
    (OFPC_FRAG_NORMAL, "FRAG_NORMAL"),
    (OFPC_FRAG_DROP, "FRAG_DROP"),
    (OFPC_FRAG_REASM, "FRAG_REASM"),
];

/// print-openflow-1.0.c, ofpfc_str.
const OFPFC_STR: &[(u32, &str)] = &[
    (OFPFC_ADD, "ADD"),
    (OFPFC_MODIFY, "MODIFY"),
    (OFPFC_MODIFY_STRICT, "MODIFY_STRICT"),
    (OFPFC_DELETE, "DELETE"),
    (OFPFC_DELETE_STRICT, "DELETE_STRICT"),
];

/// print-openflow-1.0.c, bufferid_str.
const BUFFERID_STR: &[(u32, &str)] = &[(0xffffffff, "NONE")];

/// print-openflow-1.0.c, ofpff_bm.
const OFPFF_BM: &[(u32, &str)] = &[
    (OFPFF_SEND_FLOW_REM, "SEND_FLOW_REM"),
    (OFPFF_CHECK_OVERLAP, "CHECK_OVERLAP"),
    (OFPFF_EMERG, "EMERG"),
];

/// print-openflow-1.0.c, ofpst_str.
const OFPST_STR: &[(u32, &str)] = &[
    (OFPST_DESC, "DESC"),
    (OFPST_FLOW, "FLOW"),
    (OFPST_AGGREGATE, "AGGREGATE"),
    (OFPST_TABLE, "TABLE"),
    (OFPST_PORT, "PORT"),
    (OFPST_QUEUE, "QUEUE"),
    (OFPST_VENDOR, "VENDOR"),
];

/// print-openflow-1.0.c, tableid_str.
const TABLEID_STR: &[(u32, &str)] = &[(0xfe, "EMERG"), (0xff, "ALL")];

/// print-openflow-1.0.c, ofpq_str.
const OFPQ_STR: &[(u32, &str)] = &[(OFPQ_ALL, "ALL")];

/// print-openflow-1.0.c, ofpsf_reply_bm.
const OFPSF_REPLY_BM: &[(u32, &str)] = &[(OFPSF_REPLY_MORE, "MORE")];

/// print-openflow-1.0.c, ofpr_str.
const OFPR_STR: &[(u32, &str)] = &[(OFPR_NO_MATCH, "NO_MATCH"), (OFPR_ACTION, "ACTION")];

/// print-openflow-1.0.c, ofprr_str.
const OFPRR_STR: &[(u32, &str)] = &[
    (OFPRR_IDLE_TIMEOUT, "IDLE_TIMEOUT"),
    (OFPRR_HARD_TIMEOUT, "HARD_TIMEOUT"),
    (OFPRR_DELETE, "DELETE"),
];

/// print-openflow-1.0.c, ofppr_str.
const OFPPR_STR: &[(u32, &str)] = &[
    (OFPPR_ADD, "ADD"),
    (OFPPR_DELETE, "DELETE"),
    (OFPPR_MODIFY, "MODIFY"),
];

/// print-openflow-1.0.c, ofpet_str.
const OFPET_STR: &[(u32, &str)] = &[
    (OFPET_HELLO_FAILED, "HELLO_FAILED"),
    (OFPET_BAD_REQUEST, "BAD_REQUEST"),
    (OFPET_BAD_ACTION, "BAD_ACTION"),
    (OFPET_FLOW_MOD_FAILED, "FLOW_MOD_FAILED"),
    (OFPET_PORT_MOD_FAILED, "PORT_MOD_FAILED"),
    (OFPET_QUEUE_OP_FAILED, "QUEUE_OP_FAILED"),
];

/// print-openflow-1.0.c, ofphfc_str.
const OFPHFC_STR: &[(u32, &str)] = &[
    (OFPHFC_INCOMPATIBLE, "INCOMPATIBLE"),
    (OFPHFC_EPERM, "EPERM"),
];

/// print-openflow-1.0.c, ofpbrc_str.
const OFPBRC_STR: &[(u32, &str)] = &[
    (OFPBRC_BAD_VERSION, "BAD_VERSION"),
    (OFPBRC_BAD_TYPE, "BAD_TYPE"),
    (OFPBRC_BAD_STAT, "BAD_STAT"),
    (OFPBRC_BAD_VENDOR, "BAD_VENDOR"),
    (OFPBRC_BAD_SUBTYPE, "BAD_SUBTYPE"),
    (OFPBRC_EPERM, "EPERM"),
    (OFPBRC_BAD_LEN, "BAD_LEN"),
    (OFPBRC_BUFFER_EMPTY, "BUFFER_EMPTY"),
    (OFPBRC_BUFFER_UNKNOWN, "BUFFER_UNKNOWN"),
];

/// print-openflow-1.0.c, ofpbac_str.
const OFPBAC_STR: &[(u32, &str)] = &[
    (OFPBAC_BAD_TYPE, "BAD_TYPE"),
    (OFPBAC_BAD_LEN, "BAD_LEN"),
    (OFPBAC_BAD_VENDOR, "BAD_VENDOR"),
    (OFPBAC_BAD_VENDOR_TYPE, "BAD_VENDOR_TYPE"),
    (OFPBAC_BAD_OUT_PORT, "BAD_OUT_PORT"),
    (OFPBAC_BAD_ARGUMENT, "BAD_ARGUMENT"),
    (OFPBAC_EPERM, "EPERM"),
    (OFPBAC_TOO_MANY, "TOO_MANY"),
    (OFPBAC_BAD_QUEUE, "BAD_QUEUE"),
];

/// print-openflow-1.0.c, ofpfmfc_str.
const OFPFMFC_STR: &[(u32, &str)] = &[
    (OFPFMFC_ALL_TABLES_FULL, "ALL_TABLES_FULL"),
    (OFPFMFC_OVERLAP, "OVERLAP"),
    (OFPFMFC_EPERM, "EPERM"),
    (OFPFMFC_BAD_EMERG_TIMEOUT, "BAD_EMERG_TIMEOUT"),
    (OFPFMFC_BAD_COMMAND, "BAD_COMMAND"),
    (OFPFMFC_UNSUPPORTED, "UNSUPPORTED"),
];

/// print-openflow-1.0.c, ofppmfc_str.
const OFPPMFC_STR: &[(u32, &str)] = &[
    (OFPPMFC_BAD_PORT, "BAD_PORT"),
    (OFPPMFC_BAD_HW_ADDR, "BAD_HW_ADDR"),
];

/// print-openflow-1.0.c, ofpqofc_str.
const OFPQOFC_STR: &[(u32, &str)] = &[
    (OFPQOFC_BAD_PORT, "BAD_PORT"),
    (OFPQOFC_BAD_QUEUE, "BAD_QUEUE"),
    (OFPQOFC_EPERM, "EPERM"),
];

/// print-openflow-1.0.c, bsn_action_subtype_str.
const BSN_ACTION_SUBTYPE_STR: &[(u32, &str)] = &[
    (BSN_ACTION_MIRROR, "MIRROR"),
    (BSN_ACTION_SET_TUNNEL_DST, "SET_TUNNEL_DST"),
    (BSN_ACTION_CHECKSUM, "CHECKSUM"),
];

/// print-openflow-1.0.c, bsn_mirror_copy_stage_str.
const BSN_MIRROR_COPY_STAGE_STR: &[(u32, &str)] = &[(0, "INGRESS"), (1, "EGRESS")];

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
    let name = tok2str_or_else(BSN_SUBTYPE_STR, subtype, |v| format!("unknown (0x{v:08x})"));
    nd_print!(ndo, " subtype {name}")?;
    match subtype {
        BSN_GET_IP_MASK_REQUEST => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 8)?;
            nd_print!(ndo, ", index {}", get_u8(cp, 0)?)?;
            // pad, the last field
            tcheck_len_longjmp(cp, 1, 7)?;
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
            let report = tok2str_or_else(BSN_ONOFF_STR, report, |v| format!("bogus ({v})"));
            nd_print!(ndo, ", report_mirror_ports {report}")?;
            // pad, the last field
            tcheck_len_longjmp(cp, 1, 3)?;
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
        _ => tcheck_len_longjmp(cp, 0, len as usize)?,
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

/// Prints the vendor and the data of a vendor statistics body. The
/// vendor is mandatory, the data is optional. print-openflow-1.0.c,
/// of10_vendor_data_print.
fn of10_vendor_data_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| {
        nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 4)?;
        let vendor = get_be_u32(cp, 0)?;
        nd_print!(ndo, ", vendor 0x{vendor:08x} ({})", of_vendor_name(vendor))?;
        Ok(of_data_print(ndo, after(cp, 4), len - 4)?)
    })
}

/// The name of a port number. The original prints other numbers with
/// "%u".
fn port_name(port: u16) -> String {
    tok2str_or_else(OFPP_STR, u32::from(port), |v| v.to_string())
}

/// A VLAN ID of a match or an action. print-openflow-1.0.c, vlan_str.
fn vlan_str(vid: u16) -> String {
    if vid == OFP_VLAN_NONE {
        return "NONE".to_string();
    }
    let bogus = if vid > 0 && vid < 0x0fff {
        ""
    } else {
        " (bogus)"
    };
    format!("{vid}{bogus}")
}

/// A VLAN priority of a match or an action. print-openflow-1.0.c, pcp_str.
fn pcp_str(pcp: u8) -> String {
    let bogus = if pcp <= 7 { "" } else { " (bogus)" };
    format!("{pcp}{bogus}")
}

/// Prints an action of Big Switch Networks. print-openflow-1.0.c,
/// of10_bsn_actions_print.
fn of10_bsn_actions_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t ")?;
    skip_invalid(ndo, cp, len, |ndo| bsn_action(ndo, cp, len))
}

/// of10_bsn_actions_print up to its label `invalid`.
fn bsn_action(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<(), Invalid> {
    nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 4)?;
    let subtype = get_be_u32(cp, 0)?;
    let (cp, len) = (after(cp, 4), len - 4);
    let name = tok2str_or_else(BSN_ACTION_SUBTYPE_STR, subtype, |v| {
        format!("unknown (0x{v:08x})")
    });
    nd_print!(ndo, " subtype {name}")?;
    if subtype != BSN_ACTION_MIRROR {
        return Ok(tcheck_len_longjmp(cp, 0, len as usize)?);
    }
    nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 12)?;
    nd_print!(ndo, ", dest_port {}", get_be_u32(cp, 0)?)?;
    let vlan_tag = get_be_u32(cp, 4)?;
    let tpid = vlan_tag >> 16;
    // The low half of the tag is the TCI.
    let tci = (vlan_tag & 0xffff) as u16;
    match tpid {
        0 => nd_print!(ndo, ", vlan_tag none")?,
        _ if tpid == u32::from(ETHERTYPE_8021Q) => {
            nd_print!(ndo, ", vlan_tag 802.1Q ({})", ieee8021q_tci_string(tci))?;
        }
        _ => nd_print!(ndo, ", vlan_tag unknown (0x{tpid:04x})")?,
    }
    let stage = u32::from(get_u8(cp, 8)?);
    let stage = tok2str_or_else(BSN_MIRROR_COPY_STAGE_STR, stage, |v| {
        format!("unknown ({v})")
    });
    nd_print!(ndo, ", copy_stage {stage}")?;
    // pad, the last field
    Ok(tcheck_len_longjmp(cp, 9, 3)?)
}

/// Prints a vendor action. print-openflow-1.0.c, of10_vendor_action_print.
fn of10_vendor_action_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| {
        nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 4)?;
        let vendor = get_be_u32(cp, 0)?;
        nd_print!(ndo, ", vendor 0x{vendor:08x} ({})", of_vendor_name(vendor))?;
        let decoder: Decoder = if vendor == OUI_BSN {
            of10_bsn_actions_print
        } else {
            of_data_print
        };
        Ok(decoder(ndo, after(cp, 4), len - 4)?)
    })
}

/// Prints the frame in a PACKET_IN or PACKET_OUT message, from -vvv on as
/// Ethernet. print-openflow-1.0.c, of10_packet_data_print.
fn of10_packet_data_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len == 0 {
        return Ok(());
    }
    nd_print!(ndo, "\n\t data ({len} octets)")?;
    if ndo.vflag < 3 {
        return Ok(tcheck_len_longjmp(cp, 0, len as usize)?);
    }
    ndo.vflag -= 3;
    nd_print!(ndo, ", frame decoding below\n")?;
    // More messages may follow the frame, so it ends at `len` or at the
    // end of the capture, whichever comes first.
    let frame = cp.get(..len as usize).unwrap_or(cp);
    let caplen = u32::try_from(frame.len()).unwrap_or(u32::MAX);
    // The original restores the level of detail only when the frame does
    // not stop the packet.
    ether_print(ndo, frame, len, caplen)?;
    ndo.vflag += 3;
    Ok(())
}

/// [OF10] Section 5.2.1. print-openflow-1.0.c, of10_phy_port_print.
fn of10_phy_port_print(ndo: &mut Netdissect, cp: &[u8]) -> PrintResult {
    nd_print!(ndo, "\n\t  port_no {}", port_name(get_be_u16(cp, 0)?))?;
    nd_print!(ndo, ", hw_addr {}", get_etheraddr_string(ndo, cp, 2)?)?;
    nd_print!(ndo, ", name '")?;
    nd_printjnp(ndo, cp, 8, OFP_MAX_PORT_NAME_LEN)?;
    nd_print!(ndo, "'")?;
    let at = 8 + OFP_MAX_PORT_NAME_LEN as usize;
    if ndo.vflag < 2 {
        return Ok(tcheck_len_longjmp(cp, at, 24)?);
    }
    let config = get_be_u32(cp, at)?;
    nd_print!(ndo, "\n\t   config 0x{config:08x}")?;
    of_bitmap_print(ndo, OFPPC_BM, config, OFPPC_U)?;
    // The code point and the bit of the state print as one list.
    let state = get_be_u32(cp, at + 4)?;
    let stp = tok2str(OFPPS_STP_STR, state & OFPPS_STP_MASK).unwrap_or("");
    let link_down = if state & OFPPS_LINK_DOWN != 0 {
        ", LINK_DOWN"
    } else {
        ""
    };
    let bogus = if state & OFPPS_U != 0 { " (bogus)" } else { "" };
    nd_print!(ndo, "\n\t   state 0x{state:08x} ({stp}{link_down}){bogus}")?;
    for (i, name) in ["curr", "advertised", "supported", "peer"]
        .into_iter()
        .enumerate()
    {
        let features = get_be_u32(cp, at + 8 + 4 * i)?;
        nd_print!(ndo, "\n\t   {name} 0x{features:08x}")?;
        of_bitmap_print(ndo, OFPPF_BM, features, OFPPF_U)?;
    }
    Ok(())
}

/// [OF10] Section 5.2.2. print-openflow-1.0.c, of10_queue_props_print.
fn of10_queue_props_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| queue_props(ndo, cp, len))
}

/// of10_queue_props_print up to its label `invalid`.
fn queue_props(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<(), Invalid> {
    let mut at = 0;
    let mut len = len;
    while len != 0 {
        nd_print!(ndo, "\n\t  ")?;
        nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Lt, OF_QUEUE_PROP_MINLEN)?;
        let property = u32::from(get_be_u16(cp, at)?);
        let name = tok2str_or_else(OFPQT_STR, property, |v| format!("invalid (0x{v:04x})"));
        nd_print!(ndo, " property {name}")?;
        let plen = u32::from(get_be_u16(cp, at + 2)?);
        nd_print!(ndo, ", len {plen}")?;
        nd_icheckmsg_u(ndo, "property length", plen, Cmp::Lt, OF_QUEUE_PROP_MINLEN)?;
        nd_icheckmsg_u(ndo, "property length", plen, Cmp::Gt, len)?;
        // pad, sometimes the last field
        tcheck_len_longjmp(cp, at + 4, 4)?;
        at += OF_QUEUE_PROP_MINLEN as usize;
        // The checks above keep `len` at `plen` or more.
        len -= OF_QUEUE_PROP_MINLEN;
        let rest = plen - OF_QUEUE_PROP_MINLEN;
        let fixlen = match property {
            OFPQT_NONE => Some(OF_QUEUE_PROP_MINLEN),
            OFPQT_MIN_RATE => Some(OF_QUEUE_PROP_MIN_RATE_FIXLEN),
            _ => None,
        };
        if fixlen.is_some_and(|fixlen| plen != fixlen) {
            nd_print!(ndo, " (bogus)")?;
        }
        if property == OFPQT_MIN_RATE && plen == OF_QUEUE_PROP_MIN_RATE_FIXLEN {
            let rate = get_be_u16(cp, at)?;
            if rate > 1000 {
                nd_print!(ndo, ", rate disabled")?;
            } else {
                nd_print!(ndo, ", rate {}.{}%", rate / 10, rate % 10)?;
            }
            // pad, sometimes the last field
            tcheck_len_longjmp(cp, at + 2, 6)?;
        } else {
            tcheck_len_longjmp(cp, at, rest as usize)?;
        }
        at += rest as usize;
        len -= rest;
    }
    Ok(())
}

/// [OF10] Section 5.2.2. print-openflow-1.0.c, of10_queues_print.
fn of10_queues_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| queues(ndo, cp, len))
}

/// of10_queues_print up to its label `invalid`.
fn queues(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<(), Invalid> {
    let mut at = 0;
    let mut len = len;
    while len != 0 {
        nd_print!(ndo, "\n\t ")?;
        nd_icheckmsg_u(
            ndo,
            "remaining length",
            len,
            Cmp::Lt,
            OF_PACKET_QUEUE_MINLEN,
        )?;
        nd_print!(ndo, " queue_id {}", get_be_u32(cp, at)?)?;
        let desclen = u32::from(get_be_u16(cp, at + 4)?);
        nd_print!(ndo, ", len {desclen}")?;
        let what = "prop. desc. length";
        nd_icheckmsg_u(ndo, what, desclen, Cmp::Lt, OF_PACKET_QUEUE_MINLEN)?;
        nd_icheckmsg_u(ndo, what, desclen, Cmp::Gt, len)?;
        // pad, sometimes the last field
        tcheck_len_longjmp(cp, at + 6, 2)?;
        at += OF_PACKET_QUEUE_MINLEN as usize;
        // The checks above keep `len` at `desclen` or more.
        len -= OF_PACKET_QUEUE_MINLEN;
        let props = desclen - OF_PACKET_QUEUE_MINLEN;
        if ndo.vflag >= 2 {
            of10_queue_props_print(ndo, after(cp, at), props)?;
        } else {
            tcheck_len_longjmp(cp, at, props as usize)?;
        }
        at += props as usize;
        len -= props;
    }
    Ok(())
}

/// Prints the fields of a match that are not wildcards, each after `pfx`.
/// [OF10] Section 5.2.3. print-openflow-1.0.c, of10_match_print.
fn of10_match_print(ndo: &mut Netdissect, pfx: &str, cp: &[u8]) -> PrintResult {
    let wildcards = get_be_u32(cp, 0)?;
    if wildcards & OFPFW_U != 0 {
        nd_print!(ndo, "{pfx}wildcards 0x{wildcards:08x} (bogus)")?;
    }
    let matches = |bit: u32| wildcards & bit == 0;
    if matches(OFPFW_IN_PORT) {
        nd_print!(ndo, "{pfx}match in_port {}", port_name(get_be_u16(cp, 4)?))?;
    }
    if matches(OFPFW_DL_SRC) {
        nd_print!(
            ndo,
            "{pfx}match dl_src {}",
            get_etheraddr_string(ndo, cp, 6)?
        )?;
    }
    if matches(OFPFW_DL_DST) {
        nd_print!(
            ndo,
            "{pfx}match dl_dst {}",
            get_etheraddr_string(ndo, cp, 12)?
        )?;
    }
    if matches(OFPFW_DL_VLAN) {
        nd_print!(ndo, "{pfx}match dl_vlan {}", vlan_str(get_be_u16(cp, 18)?))?;
    }
    if matches(OFPFW_DL_VLAN_PCP) {
        nd_print!(ndo, "{pfx}match dl_vlan_pcp {}", pcp_str(get_u8(cp, 20)?))?;
    }
    // pad1
    let dl_type = get_be_u16(cp, 22)?;
    if matches(OFPFW_DL_TYPE) {
        nd_print!(ndo, "{pfx}match dl_type 0x{dl_type:04x}")?;
    }
    if matches(OFPFW_NW_TOS) {
        nd_print!(ndo, "{pfx}match nw_tos 0x{:02x}", get_u8(cp, 24)?)?;
    }
    let nw_proto = get_u8(cp, 25)?;
    if matches(OFPFW_NW_PROTO) {
        let arp = matches(OFPFW_DL_TYPE) && dl_type == ETHERTYPE_ARP;
        let field = if arp { "arp_opcode" } else { "nw_proto" };
        nd_print!(ndo, "{pfx}match {field} {nw_proto}")?;
    }
    // pad2
    for (field, mask, shift, at) in [
        ("nw_src", OFPFW_NW_SRC_MASK, OFPFW_NW_SRC_SHIFT, 28),
        ("nw_dst", OFPFW_NW_DST_MASK, OFPFW_NW_DST_SHIFT, 32),
    ] {
        let nw_bits = (wildcards & mask) >> shift;
        if nw_bits < 32 {
            let addr = get_ipaddr_string(ndo, cp, at)?;
            nd_print!(ndo, "{pfx}match {field} {addr}/{}", 32 - nw_bits)?;
        }
    }
    let icmp = matches(OFPFW_DL_TYPE)
        && dl_type == ETHERTYPE_IP
        && matches(OFPFW_NW_PROTO)
        && nw_proto == IPPROTO_ICMP;
    if matches(OFPFW_TP_SRC) {
        let field = if icmp { "icmp_type" } else { "tp_src" };
        nd_print!(ndo, "{pfx}match {field} {}", get_be_u16(cp, 36)?)?;
    }
    // The last read of the match was at nw_proto.
    if matches(OFPFW_TP_DST) {
        let field = if icmp { "icmp_code" } else { "tp_dst" };
        nd_print!(ndo, "{pfx}match {field} {}", get_be_u16(cp, 38)?)?;
    } else {
        tcheck_len_longjmp(cp, 38, 2)?;
    }
    Ok(())
}

/// Prints a list of actions, each after `pfx`. [OF10] Section 5.2.4.
/// print-openflow-1.0.c, of10_actions_print.
fn of10_actions_print(ndo: &mut Netdissect, pfx: &str, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| actions(ndo, pfx, cp, len))
}

/// of10_actions_print up to its label `invalid`.
fn actions(ndo: &mut Netdissect, pfx: &str, cp: &[u8], len: u32) -> Result<(), Invalid> {
    let mut at = 0;
    let mut len = len;
    while len != 0 {
        nd_print!(ndo, "{pfx}action")?;
        nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Lt, OF_ACTION_MINLEN)?;
        let action_type = u32::from(get_be_u16(cp, at)?);
        let name = tok2str_or_else(OFPAT_STR, action_type, |v| format!("invalid (0x{v:04x})"));
        nd_print!(ndo, " type {name}")?;
        let alen = u32::from(get_be_u16(cp, at + 2)?);
        nd_print!(ndo, ", len {alen}")?;
        // The four octets of "pad" in the specification belong to each
        // type of action.
        nd_icheckmsg_u(ndo, "alen", alen, Cmp::Lt, OF_ACTION_MINLEN)?;
        nd_icheckmsg_u(ndo, "alen", alen, Cmp::Gt, len)?;
        let body = after(cp, at + 4);
        let body_len = alen - 4;
        let bogus = match action_type {
            OFPAT_OUTPUT | OFPAT_SET_VLAN_VID | OFPAT_SET_VLAN_PCP | OFPAT_STRIP_VLAN
            | OFPAT_SET_NW_SRC | OFPAT_SET_NW_DST | OFPAT_SET_NW_TOS | OFPAT_SET_TP_SRC
            | OFPAT_SET_TP_DST => Some(alen != 8),
            OFPAT_SET_DL_SRC | OFPAT_SET_DL_DST | OFPAT_ENQUEUE => Some(alen != 16),
            // Already 8 or more.
            OFPAT_VENDOR => Some(alen % 8 != 0),
            _ => None,
        };
        if bogus == Some(true) {
            nd_print!(ndo, " (bogus)")?;
        }
        if bogus == Some(false) {
            action(ndo, action_type, body, body_len)?;
        } else {
            tcheck_len_longjmp(body, 0, body_len as usize)?;
        }
        at += alen as usize;
        // The checks above keep `len` at `alen` or more.
        len -= alen;
    }
    Ok(())
}

/// The body of `len` bytes of an action after its type and length, with
/// a length that suits the type. Part of of10_actions_print.
fn action(ndo: &mut Netdissect, action_type: u32, cp: &[u8], len: u32) -> PrintResult {
    match action_type {
        OFPAT_OUTPUT => {
            let port = get_be_u16(cp, 0)?;
            nd_print!(ndo, ", port {}", port_name(port))?;
            if u32::from(port) == OFPP_CONTROLLER {
                nd_print!(ndo, ", max_len {}", get_be_u16(cp, 2)?)?;
            } else {
                tcheck_len_longjmp(cp, 2, 2)?;
            }
        }
        OFPAT_SET_VLAN_VID => {
            nd_print!(ndo, ", vlan_vid {}", vlan_str(get_be_u16(cp, 0)?))?;
            // pad, sometimes the last field
            tcheck_len_longjmp(cp, 2, 2)?;
        }
        OFPAT_SET_VLAN_PCP => {
            nd_print!(ndo, ", vlan_pcp {}", pcp_str(get_u8(cp, 0)?))?;
            // pad, sometimes the last field
            tcheck_len_longjmp(cp, 1, 3)?;
        }
        OFPAT_SET_DL_SRC | OFPAT_SET_DL_DST => {
            nd_print!(ndo, ", dl_addr {}", get_etheraddr_string(ndo, cp, 0)?)?;
            // pad, sometimes the last field
            tcheck_len_longjmp(cp, MAC_ADDR_LEN, 6)?;
        }
        OFPAT_SET_NW_SRC | OFPAT_SET_NW_DST => {
            nd_print!(ndo, ", nw_addr {}", get_ipaddr_string(ndo, cp, 0)?)?;
        }
        OFPAT_SET_NW_TOS => {
            nd_print!(ndo, ", nw_tos 0x{:02x}", get_u8(cp, 0)?)?;
            // pad, sometimes the last field
            tcheck_len_longjmp(cp, 1, 3)?;
        }
        OFPAT_SET_TP_SRC | OFPAT_SET_TP_DST => {
            nd_print!(ndo, ", tp_port {}", get_be_u16(cp, 0)?)?;
            // pad, sometimes the last field
            tcheck_len_longjmp(cp, 2, 2)?;
        }
        OFPAT_ENQUEUE => {
            nd_print!(ndo, ", port {}", port_name(get_be_u16(cp, 0)?))?;
            // 6 octets of pad
            let queue = get_be_u32(cp, 8)?;
            let queue = tok2str_or_else(OFPQ_STR, queue, |v| v.to_string());
            nd_print!(ndo, ", queue_id {queue}")?;
        }
        OFPAT_VENDOR => of10_vendor_action_print(ndo, cp, len)?,
        // pad, sometimes the last field
        OFPAT_STRIP_VLAN => tcheck_len_longjmp(cp, 0, 4)?,
        // The caller skips the other types.
        _ => {}
    }
    Ok(())
}

/// [OF10] Section 5.3.1. print-openflow-1.0.c, of10_features_reply_print.
fn of10_features_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t dpid 0x{:016x}", get_be_u64(cp, 0)?)?;
    nd_print!(ndo, ", n_buffers {}", get_be_u32(cp, 8)?)?;
    nd_print!(ndo, ", n_tables {}", get_u8(cp, 12)?)?;
    // 3 octets of pad
    let capabilities = get_be_u32(cp, 16)?;
    nd_print!(ndo, "\n\t capabilities 0x{capabilities:08x}")?;
    of_bitmap_print(ndo, OFP_CAPABILITIES_BM, capabilities, OFPCAP_U)?;
    let actions = get_be_u32(cp, 20)?;
    nd_print!(ndo, "\n\t actions 0x{actions:08x}")?;
    of_bitmap_print(ndo, OFPAT_BM, actions, OFPAT_U)?;
    // The type of the message requires the fixed part.
    let (cp, len) = (after(cp, 24), len - OF_FEATURES_REPLY_MINLEN);
    skip_invalid(ndo, cp, len, |ndo| {
        let mut at = 0;
        let mut len = len;
        while len != 0 {
            let what = "\n\t  port def. length";
            nd_icheckmsg_u(ndo, what, len, Cmp::Lt, OF_PHY_PORT_FIXLEN)?;
            of10_phy_port_print(ndo, after(cp, at))?;
            at += OF_PHY_PORT_FIXLEN as usize;
            len -= OF_PHY_PORT_FIXLEN;
        }
        Ok(())
    })
}

/// [OF10] Section 5.3.2. print-openflow-1.0.c, of10_switch_config_msg_print.
fn of10_switch_config_msg_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let flags = u32::from(get_be_u16(cp, 0)?);
    let flags = tok2str_or_else(OFP_CONFIG_STR, flags, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, "\n\t flags {flags}")?;
    nd_print!(ndo, ", miss_send_len {}", get_be_u16(cp, 2)?)
}

/// Prints a 16-bit field after `name` when it is not zero.
fn nonzero_u16(ndo: &mut Netdissect, name: &str, cp: &[u8], at: usize) -> PrintResult {
    let value = get_be_u16(cp, at)?;
    if value != 0 {
        nd_print!(ndo, ", {name} {value}")?;
    }
    Ok(())
}

/// [OF10] Section 5.3.3. print-openflow-1.0.c, of10_flow_mod_print.
fn of10_flow_mod_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    of10_match_print(ndo, "\n\t ", cp)?;
    let at = OF_MATCH_FIXLEN as usize;
    nd_print!(ndo, "\n\t cookie 0x{:016x}", get_be_u64(cp, at)?)?;
    let command = u32::from(get_be_u16(cp, at + 8)?);
    let name = tok2str_or_else(OFPFC_STR, command, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, ", command {name}")?;
    nonzero_u16(ndo, "idle_timeout", cp, at + 10)?;
    nonzero_u16(ndo, "hard_timeout", cp, at + 12)?;
    nonzero_u16(ndo, "priority", cp, at + 14)?;
    if matches!(command, OFPFC_ADD | OFPFC_MODIFY | OFPFC_MODIFY_STRICT) {
        let buffer = get_be_u32(cp, at + 16)?;
        let buffer = tok2str_or_else(BUFFERID_STR, buffer, |v| format!("0x{v:08x}"));
        nd_print!(ndo, ", buffer_id {buffer}")?;
    }
    if matches!(command, OFPFC_DELETE | OFPFC_DELETE_STRICT) {
        nd_print!(ndo, ", out_port {}", port_name(get_be_u16(cp, at + 20)?))?;
    }
    let flags = get_be_u16(cp, at + 22)?;
    nd_print!(ndo, ", flags 0x{flags:04x}")?;
    of_bitmap_print(ndo, OFPFF_BM, u32::from(flags), OFPFF_U)?;
    // The type of the message requires the fixed part.
    let actions = after(cp, OF_FLOW_MOD_MINLEN as usize);
    of10_actions_print(ndo, "\n\t ", actions, len - OF_FLOW_MOD_MINLEN)
}

/// [OF10] Section 5.3.3. print-openflow-1.0.c, of10_port_mod_print.
fn of10_port_mod_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t port_no {}", port_name(get_be_u16(cp, 0)?))?;
    nd_print!(ndo, ", hw_addr {}", get_etheraddr_string(ndo, cp, 2)?)?;
    for (i, (name, table, unassigned)) in [
        ("config", OFPPC_BM, OFPPC_U),
        ("mask", OFPPC_BM, OFPPC_U),
        ("advertise", OFPPF_BM, OFPPF_U),
    ]
    .into_iter()
    .enumerate()
    {
        let value = get_be_u32(cp, 8 + 4 * i)?;
        nd_print!(ndo, "\n\t  {name} 0x{value:08x}")?;
        of_bitmap_print(ndo, table, value, unassigned)?;
    }
    // pad, the last field
    Ok(tcheck_len_longjmp(cp, 20, 4)?)
}

/// [OF10] Section 5.3.4. print-openflow-1.0.c,
/// of10_queue_get_config_request_print.
fn of10_queue_get_config_request_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t port {}", port_name(get_be_u16(cp, 0)?))?;
    // pad, the last field
    Ok(tcheck_len_longjmp(cp, 2, 2)?)
}

/// [OF10] Section 5.3.4. print-openflow-1.0.c,
/// of10_queue_get_config_reply_print.
fn of10_queue_get_config_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t port {}", port_name(get_be_u16(cp, 0)?))?;
    // pad, sometimes the last field
    tcheck_len_longjmp(cp, 2, 6)?;
    // The type of the message requires the fixed part.
    let fixlen = OF_QUEUE_GET_CONFIG_REPLY_MINLEN;
    of10_queues_print(ndo, after(cp, fixlen as usize), len - fixlen)
}

/// The name of a table ID. The original prints other IDs with "%u".
fn table_name(table_id: u8) -> String {
    tok2str_or_else(TABLEID_STR, u32::from(table_id), |v| v.to_string())
}

/// [OF10] Section 5.3.5. print-openflow-1.0.c, of10_stats_request_print.
fn of10_stats_request_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let stats_type = u32::from(get_be_u16(cp, 0)?);
    let name = tok2str_or_else(OFPST_STR, stats_type, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, "\n\t type {name}")?;
    let flags = get_be_u16(cp, 2)?;
    nd_print!(ndo, ", flags 0x{flags:04x}")?;
    if flags != 0 {
        nd_print!(ndo, " (bogus)")?;
    }
    // The type of the message requires the type and the flags.
    let (cp, len) = (after(cp, 4), len - OF_STATS_REQUEST_MINLEN);
    skip_invalid(ndo, cp, len, |ndo| stats_request(ndo, stats_type, cp, len))
}

/// The body of a statistics request of `stats_type`, of10_stats_request_print
/// up to its label `invalid`.
fn stats_request(
    ndo: &mut Netdissect,
    stats_type: u32,
    cp: &[u8],
    len: u32,
) -> Result<(), Invalid> {
    match stats_type {
        OFPST_DESC | OFPST_TABLE => nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, 0)?,
        OFPST_FLOW | OFPST_AGGREGATE => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, OF_FLOW_STATS_REQUEST_FIXLEN)?;
            of10_match_print(ndo, "\n\t ", cp)?;
            let at = OF_MATCH_FIXLEN as usize;
            nd_print!(ndo, "\n\t table_id {}", table_name(get_u8(cp, at)?))?;
            // pad
            nd_print!(ndo, ", out_port {}", port_name(get_be_u16(cp, at + 2)?))?;
        }
        OFPST_PORT => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, OF_PORT_STATS_REQUEST_FIXLEN)?;
            nd_print!(ndo, "\n\t port_no {}", port_name(get_be_u16(cp, 0)?))?;
            // pad, the last field
            tcheck_len_longjmp(cp, 2, 6)?;
        }
        OFPST_QUEUE => {
            nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, OF_QUEUE_STATS_REQUEST_FIXLEN)?;
            nd_print!(ndo, "\n\t port_no {}", port_name(get_be_u16(cp, 0)?))?;
            // pad
            let queue = tok2str_or_else(OFPQ_STR, get_be_u32(cp, 4)?, |v| v.to_string());
            nd_print!(ndo, ", queue_id {queue}")?;
        }
        OFPST_VENDOR => of10_vendor_data_print(ndo, cp, len)?,
        _ => {}
    }
    Ok(())
}

/// print-openflow-1.0.c, of10_desc_stats_reply_print.
fn of10_desc_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t ")?;
    skip_invalid(ndo, cp, len, |ndo| {
        nd_icheckmsg_u(ndo, "len", len, Cmp::Ne, OF_DESC_STATS_REPLY_FIXLEN)?;
        let mut at = 0;
        for (pfx, name, size) in [
            (" ", "mfr_desc", DESC_STR_LEN),
            ("\n\t  ", "hw_desc", DESC_STR_LEN),
            ("\n\t  ", "sw_desc", DESC_STR_LEN),
            ("\n\t  ", "serial_num", SERIAL_NUM_LEN),
            ("\n\t  ", "dp_desc", DESC_STR_LEN),
        ] {
            nd_print!(ndo, "{pfx}{name} '")?;
            nd_printjnp(ndo, cp, at, size)?;
            nd_print!(ndo, "'")?;
            at += size as usize;
        }
        Ok(())
    })
}

/// print-openflow-1.0.c, of10_flow_stats_reply_print.
fn of10_flow_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| flow_stats(ndo, cp, len))
}

/// of10_flow_stats_reply_print up to its label `invalid`.
fn flow_stats(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<(), Invalid> {
    let mut at = 0;
    let mut len = len;
    while len != 0 {
        nd_print!(ndo, "\n\t")?;
        let minlen = OF_FLOW_STATS_REPLY_MINLEN;
        nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Lt, minlen)?;
        let entry_len = u32::from(get_be_u16(cp, at)?);
        nd_print!(ndo, " length {entry_len}")?;
        nd_icheckmsg_u(ndo, "entry_len", entry_len, Cmp::Lt, minlen)?;
        nd_icheckmsg_u(ndo, "entry_len", entry_len, Cmp::Gt, len)?;
        nd_print!(ndo, ", table_id {}", table_name(get_u8(cp, at + 2)?))?;
        // pad
        of10_match_print(ndo, "\n\t  ", after(cp, at + 4))?;
        let fields = at + 4 + OF_MATCH_FIXLEN as usize;
        nd_print!(ndo, "\n\t  duration_sec {}", get_be_u32(cp, fields)?)?;
        nd_print!(ndo, ", duration_nsec {}", get_be_u32(cp, fields + 4)?)?;
        nd_print!(ndo, ", priority {}", get_be_u16(cp, fields + 8)?)?;
        nd_print!(ndo, ", idle_timeout {}", get_be_u16(cp, fields + 10)?)?;
        nd_print!(ndo, ", hard_timeout {}", get_be_u16(cp, fields + 12)?)?;
        // 6 octets of pad2
        nd_print!(ndo, ", cookie 0x{:016x}", get_be_u64(cp, fields + 20)?)?;
        nd_print!(ndo, ", packet_count {}", get_be_u64(cp, fields + 28)?)?;
        nd_print!(ndo, ", byte_count {}", get_be_u64(cp, fields + 36)?)?;
        at += minlen as usize;
        // The checks above keep `entry_len` between `minlen` and `len`.
        let actions = entry_len - minlen;
        of10_actions_print(ndo, "\n\t  ", after(cp, at), actions)?;
        at += actions as usize;
        len -= entry_len;
    }
    Ok(())
}

/// print-openflow-1.0.c, of10_aggregate_stats_reply_print.
fn of10_aggregate_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t")?;
    skip_invalid(ndo, cp, len, |ndo| {
        let fixlen = OF_AGGREGATE_STATS_REPLY_FIXLEN;
        nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Ne, fixlen)?;
        nd_print!(ndo, " packet_count {}", get_be_u64(cp, 0)?)?;
        nd_print!(ndo, ", byte_count {}", get_be_u64(cp, 8)?)?;
        nd_print!(ndo, ", flow_count {}", get_be_u32(cp, 16)?)?;
        // pad, the last field
        Ok(tcheck_len_longjmp(cp, 20, 4)?)
    })
}

/// print-openflow-1.0.c, of10_table_stats_reply_print.
fn of10_table_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| {
        let mut at = 0;
        let mut len = len;
        while len != 0 {
            nd_print!(ndo, "\n\t")?;
            let fixlen = OF_TABLE_STATS_REPLY_FIXLEN;
            nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Lt, fixlen)?;
            nd_print!(ndo, " table_id {}", table_name(get_u8(cp, at)?))?;
            // 3 octets of pad
            nd_print!(ndo, ", name '")?;
            nd_printjnp(ndo, cp, at + 4, OFP_MAX_TABLE_NAME_LEN)?;
            nd_print!(ndo, "'")?;
            let fields = at + 4 + OFP_MAX_TABLE_NAME_LEN as usize;
            let wildcards = get_be_u32(cp, fields)?;
            nd_print!(ndo, "\n\t  wildcards 0x{wildcards:08x}")?;
            of_bitmap_print(ndo, OFPFW_BM, wildcards, OFPFW_U)?;
            nd_print!(ndo, "\n\t  max_entries {}", get_be_u32(cp, fields + 4)?)?;
            nd_print!(ndo, ", active_count {}", get_be_u32(cp, fields + 8)?)?;
            nd_print!(ndo, ", lookup_count {}", get_be_u64(cp, fields + 12)?)?;
            nd_print!(ndo, ", matched_count {}", get_be_u64(cp, fields + 20)?)?;
            at += fixlen as usize;
            len -= fixlen;
        }
        Ok(())
    })
}

/// The counters of a port statistics entry, each 8 octets.
const PORT_COUNTERS: [&str; 12] = [
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_dropped",
    "tx_dropped",
    "rx_errors",
    "tx_errors",
    "rx_frame_err",
    "rx_over_err",
    "rx_crc_err",
    "collisions",
];

/// print-openflow-1.0.c, of10_port_stats_reply_print.
fn of10_port_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| {
        let mut at = 0;
        let mut len = len;
        while len != 0 {
            nd_print!(ndo, "\n\t ")?;
            let fixlen = OF_PORT_STATS_REPLY_FIXLEN;
            nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Lt, fixlen)?;
            nd_print!(ndo, " port_no {}", port_name(get_be_u16(cp, at)?))?;
            if ndo.vflag < 2 {
                tcheck_len_longjmp(cp, at + 2, fixlen as usize - 2)?;
            } else {
                // 6 octets of pad
                for (i, name) in PORT_COUNTERS.into_iter().enumerate() {
                    nd_print!(ndo, ", {name} {}", get_be_u64(cp, at + 8 + 8 * i)?)?;
                }
            }
            at += fixlen as usize;
            len -= fixlen;
        }
        Ok(())
    })
}

/// print-openflow-1.0.c, of10_queue_stats_reply_print.
fn of10_queue_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    skip_invalid(ndo, cp, len, |ndo| {
        let mut at = 0;
        let mut len = len;
        while len != 0 {
            nd_print!(ndo, "\n\t ")?;
            let fixlen = OF_QUEUE_STATS_REPLY_FIXLEN;
            nd_icheckmsg_u(ndo, "remaining length", len, Cmp::Lt, fixlen)?;
            nd_print!(ndo, " port_no {}", port_name(get_be_u16(cp, at)?))?;
            // pad
            nd_print!(ndo, ", queue_id {}", get_be_u32(cp, at + 4)?)?;
            nd_print!(ndo, ", tx_bytes {}", get_be_u64(cp, at + 8)?)?;
            nd_print!(ndo, ", tx_packets {}", get_be_u64(cp, at + 16)?)?;
            nd_print!(ndo, ", tx_errors {}", get_be_u64(cp, at + 24)?)?;
            at += fixlen as usize;
            len -= fixlen;
        }
        Ok(())
    })
}

/// [OF10] Section 5.3.5. print-openflow-1.0.c, of10_stats_reply_print.
fn of10_stats_reply_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let stats_type = u32::from(get_be_u16(cp, 0)?);
    let name = tok2str_or_else(OFPST_STR, stats_type, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, "\n\t type {name}")?;
    let flags = u32::from(get_be_u16(cp, 2)?);
    nd_print!(ndo, ", flags 0x{flags:04x}")?;
    of_bitmap_print(ndo, OFPSF_REPLY_BM, flags, OFPSF_REPLY_U)?;
    // The type of the message requires the type and the flags.
    let (cp, len) = (after(cp, 4), len - OF_STATS_REPLY_MINLEN);
    if ndo.vflag > 0 {
        let decoder: Option<Decoder> = match stats_type {
            OFPST_DESC => Some(of10_desc_stats_reply_print),
            OFPST_FLOW => Some(of10_flow_stats_reply_print),
            OFPST_AGGREGATE => Some(of10_aggregate_stats_reply_print),
            OFPST_TABLE => Some(of10_table_stats_reply_print),
            OFPST_PORT => Some(of10_port_stats_reply_print),
            OFPST_QUEUE => Some(of10_queue_stats_reply_print),
            OFPST_VENDOR => Some(of10_vendor_data_print),
            _ => None,
        };
        if let Some(decoder) = decoder {
            return decoder(ndo, cp, len);
        }
    }
    Ok(tcheck_len_longjmp(cp, 0, len as usize)?)
}

/// [OF10] Section 5.3.6. print-openflow-1.0.c, of10_packet_out_print.
fn of10_packet_out_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t buffer_id 0x{:08x}", get_be_u32(cp, 0)?)?;
    nd_print!(ndo, ", in_port {}", port_name(get_be_u16(cp, 4)?))?;
    let actions_len = u32::from(get_be_u16(cp, 6)?);
    nd_print!(ndo, ", actions_len {actions_len}")?;
    // The type of the message requires the fixed part.
    let (cp, len) = (after(cp, 8), len - OF_PACKET_OUT_MINLEN);
    skip_invalid(ndo, cp, len, |ndo| {
        nd_icheckmsg_u(ndo, "actions_len", actions_len, Cmp::Gt, len)?;
        of10_actions_print(ndo, "\n\t ", cp, actions_len)?;
        let data = after(cp, actions_len as usize);
        Ok(of10_packet_data_print(ndo, data, len - actions_len)?)
    })
}

/// [OF10] Section 5.4.1. print-openflow-1.0.c, of10_packet_in_print.
fn of10_packet_in_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let buffer = get_be_u32(cp, 0)?;
    let buffer = tok2str_or_else(BUFFERID_STR, buffer, |v| format!("0x{v:08x}"));
    nd_print!(ndo, "\n\t buffer_id {buffer}")?;
    nd_print!(ndo, ", total_len {}", get_be_u16(cp, 4)?)?;
    nd_print!(ndo, ", in_port {}", port_name(get_be_u16(cp, 6)?))?;
    let reason = u32::from(get_u8(cp, 8)?);
    let reason = tok2str_or_else(OFPR_STR, reason, |v| format!("invalid (0x{v:02x})"));
    nd_print!(ndo, ", reason {reason}")?;
    // pad, sometimes the last field
    tcheck_len_longjmp(cp, 9, 1)?;
    // The type of the message requires the 10 octets above.
    of10_packet_data_print(ndo, after(cp, 10), len - 10)
}

/// [OF10] Section 5.4.2. print-openflow-1.0.c, of10_flow_removed_print.
fn of10_flow_removed_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    of10_match_print(ndo, "\n\t ", cp)?;
    let at = OF_MATCH_FIXLEN as usize;
    nd_print!(ndo, "\n\t cookie 0x{:016x}", get_be_u64(cp, at)?)?;
    nonzero_u16(ndo, "priority", cp, at + 8)?;
    let reason = u32::from(get_u8(cp, at + 10)?);
    let reason = tok2str_or_else(OFPRR_STR, reason, |v| format!("unknown (0x{v:02x})"));
    nd_print!(ndo, ", reason {reason}")?;
    // pad
    nd_print!(ndo, ", duration_sec {}", get_be_u32(cp, at + 12)?)?;
    nd_print!(ndo, ", duration_nsec {}", get_be_u32(cp, at + 16)?)?;
    nonzero_u16(ndo, "idle_timeout", cp, at + 20)?;
    // pad2
    nd_print!(ndo, ", packet_count {}", get_be_u64(cp, at + 24)?)?;
    nd_print!(ndo, ", byte_count {}", get_be_u64(cp, at + 32)?)
}

/// [OF10] Section 5.4.3. print-openflow-1.0.c, of10_port_status_print.
fn of10_port_status_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let reason = u32::from(get_u8(cp, 0)?);
    let reason = tok2str_or_else(OFPPR_STR, reason, |v| format!("invalid (0x{v:02x})"));
    nd_print!(ndo, "\n\t reason {reason}")?;
    // 7 octets of pad
    of10_phy_port_print(ndo, after(cp, 8))
}

/// print-openflow-1.0.c, of10_ofpet2tokary. The codes of an error type.
fn ofpet_codes(error_type: u32) -> Option<&'static [(u32, &'static str)]> {
    Some(match error_type {
        OFPET_HELLO_FAILED => OFPHFC_STR,
        OFPET_BAD_REQUEST => OFPBRC_STR,
        OFPET_BAD_ACTION => OFPBAC_STR,
        OFPET_FLOW_MOD_FAILED => OFPFMFC_STR,
        OFPET_PORT_MOD_FAILED => OFPPMFC_STR,
        OFPET_QUEUE_OP_FAILED => OFPQOFC_STR,
        _ => return None,
    })
}

/// [OF10] Section 5.4.4. print-openflow-1.0.c, of10_error_print.
fn of10_error_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let error_type = u32::from(get_be_u16(cp, 0)?);
    let name = tok2str_or_else(OFPET_STR, error_type, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, "\n\t type {name}")?;
    let code = u32::from(get_be_u16(cp, 2)?);
    let codes = ofpet_codes(error_type).unwrap_or(&[]);
    let name = tok2str_or_else(codes, code, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, ", code {name}")?;
    // The type of the message requires the type and the code.
    of_data_print(ndo, after(cp, 4), len - OF_ERROR_MSG_MINLEN)
}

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
            ("ofppc_bm", OFPPC_BM),
            ("ofpps_stp_str", OFPPS_STP_STR),
            ("ofpp_str", OFPP_STR),
            ("ofppf_bm", OFPPF_BM),
            ("ofpqt_str", OFPQT_STR),
            ("ofpat_str", OFPAT_STR),
            ("ofpat_bm", OFPAT_BM),
            ("ofp_capabilities_bm", OFP_CAPABILITIES_BM),
            ("ofp_config_str", OFP_CONFIG_STR),
            ("ofpfc_str", OFPFC_STR),
            ("bufferid_str", BUFFERID_STR),
            ("ofpff_bm", OFPFF_BM),
            ("ofpfw_bm", OFPFW_BM),
            ("ofpst_str", OFPST_STR),
            ("tableid_str", TABLEID_STR),
            ("ofpq_str", OFPQ_STR),
            ("ofpsf_reply_bm", OFPSF_REPLY_BM),
            ("ofpr_str", OFPR_STR),
            ("ofprr_str", OFPRR_STR),
            ("ofppr_str", OFPPR_STR),
            ("ofpet_str", OFPET_STR),
            ("ofphfc_str", OFPHFC_STR),
            ("ofpbrc_str", OFPBRC_STR),
            ("ofpbac_str", OFPBAC_STR),
            ("ofpfmfc_str", OFPFMFC_STR),
            ("ofppmfc_str", OFPPMFC_STR),
            ("ofpqofc_str", OFPQOFC_STR),
            ("bsn_action_subtype_str", BSN_ACTION_SUBTYPE_STR),
            ("bsn_mirror_copy_stage_str", BSN_MIRROR_COPY_STAGE_STR),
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

    const MAC: [u8; 6] = [0, 1, 2, 3, 4, 5];

    /// A port description with the number `no`, the name "eth1" and the
    /// fields from config to peer.
    fn phy_port(no: u16, fields: [u32; 6]) -> Vec<u8> {
        let mut port = no.to_be_bytes().to_vec();
        port.extend(MAC);
        port.extend(b"eth1");
        port.extend([0; 12]);
        for field in fields {
            port.extend(field.to_be_bytes());
        }
        port
    }

    #[test]
    fn features_reply() {
        let mut body = 0xabc_u64.to_be_bytes().to_vec();
        body.extend([0, 0, 1, 0, 2, 0, 0, 0]);
        body.extend(0x97_u32.to_be_bytes());
        body.extend(0x1001_u32.to_be_bytes());
        body.extend(phy_port(1, [0x41, 0x311, 0xa0, 0, 0x1000, 0x200]));
        let head = "\n\t dpid 0x0000000000000abc, n_buffers 256, n_tables 2\
            \n\t capabilities 0x00000097 \
            (FLOW_STATS, TABLE_STATS, PORT_STATS, RESERVED, ARP_MATCH_IP) (bogus)\
            \n\t actions 0x00001001 (OUTPUT) (bogus)\
            \n\t  port_no 1, hw_addr 00:01:02:03:04:05, name 'eth1'";
        assert_eq!(body_with("FEATURES_REPLY", &body, 1), head);
        assert_eq!(
            body_with("FEATURES_REPLY", &body, 2),
            format!(
                "{head}\n\t   config 0x00000041 (PORT_DOWN, NO_PACKET_IN)\
                 \n\t   state 0x00000311 (STP_BLOCK, LINK_DOWN) (bogus)\
                 \n\t   curr 0x000000a0 (1GB_FD, COPPER)\
                 \n\t   advertised 0x00000000\
                 \n\t   supported 0x00001000 (bogus)\
                 \n\t   peer 0x00000200 (AUTONEG)"
            )
        );
        // The reserved capability alone is only bogus.
        body[16..20].copy_from_slice(&0x10_u32.to_be_bytes());
        body.extend([0; 10]);
        assert!(
            body_with("FEATURES_REPLY", &body, 1).contains("capabilities 0x00000010 (bogus)\n")
        );
        assert!(
            body_with("FEATURES_REPLY", &body, 1)
                .ends_with("'eth1' [\n\t  port def. length 10 < 48] (invalid)")
        );
    }

    #[test]
    fn port_messages() {
        let mut status = vec![2, 0, 0, 0, 0, 0, 0, 0];
        status.extend(phy_port(0xfffe, [0; 6]));
        assert_eq!(
            body_with("PORT_STATUS", &status, 1),
            "\n\t reason MODIFY\n\t  port_no LOCAL, hw_addr 00:01:02:03:04:05, name 'eth1'"
        );
        status[0] = 7;
        assert!(body_with("PORT_STATUS", &status, 1).starts_with("\n\t reason invalid (0x07)\n"));
        let mut port_mod = vec![0xff, 0xfe];
        port_mod.extend(MAC);
        for field in [1_u32, 0x80, 0x0c, 0] {
            port_mod.extend(field.to_be_bytes());
        }
        assert_eq!(
            body_with("PORT_MOD", &port_mod, 1),
            "\n\t port_no LOCAL, hw_addr 00:01:02:03:04:05\
             \n\t  config 0x00000001 (PORT_DOWN)\
             \n\t  mask 0x00000080 (bogus)\
             \n\t  advertise 0x0000000c (100MB_HD, 100MB_FD)"
        );
    }

    #[test]
    fn small_messages() {
        for (name, body, fields) in [
            (
                "GET_CONFIG_REPLY",
                &[0, 2, 0, 0x80][..],
                "flags FRAG_REASM, miss_send_len 128",
            ),
            (
                "SET_CONFIG",
                &[0, 7, 0, 0],
                "flags invalid (0x0007), miss_send_len 0",
            ),
            ("QUEUE_GET_CONFIG_REQUEST", &[0, 5, 0, 0], "port 5"),
            ("ERROR", &[0, 2, 0, 4], "type BAD_ACTION, code BAD_OUT_PORT"),
            (
                "ERROR",
                &[0, 2, 0, 9],
                "type BAD_ACTION, code invalid (0x0009)",
            ),
            (
                "ERROR",
                &[0, 0x77, 0, 1, 5, 6],
                "type invalid (0x0077), code invalid (0x0001)\n\t data (2 octets)",
            ),
        ] {
            assert_eq!(body_with(name, body, 1), format!("\n\t {fields}"), "{name}");
        }
    }

    /// A match of all the fields but `wildcards` with the EtherType
    /// `dl_type` and the IP protocol 1.
    fn match_of(wildcards: u32, dl_type: u16) -> Vec<u8> {
        let mut m = wildcards.to_be_bytes().to_vec();
        m.extend([0, 3]);
        m.extend(MAC);
        m.extend([0xa, 0xb, 0xc, 0xd, 0xe, 0xf]);
        m.extend([0x0f, 0xff, 8, 0]);
        m.extend(dl_type.to_be_bytes());
        m.extend([0x10, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 8, 0, 0]);
        m
    }

    /// The fields of a FLOW_REMOVED message after its match.
    const REMOVED: [u8; 40] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0, 2, 0, 0, 0, 0, 10, 0, 0, 0, 20, 0,
        30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 2, 0x58,
    ];

    /// The output of a FLOW_REMOVED message with `fields` after `match_`.
    fn removed_with(match_: &[u8], fields: &[u8]) -> String {
        body_with("FLOW_REMOVED", &[match_, fields].concat(), 1)
    }

    #[test]
    fn matches() {
        let all = "\n\t match in_port 3\n\t match dl_src 00:01:02:03:04:05\
            \n\t match dl_dst 0a:0b:0c:0d:0e:0f\n\t match dl_vlan 4095 (bogus)\
            \n\t match dl_vlan_pcp 8 (bogus)\n\t match dl_type 0x0800\n\t match nw_tos 0x10\
            \n\t match nw_proto 1\n\t match nw_src 10.0.0.1/32\n\t match nw_dst 10.0.0.2/32\
            \n\t match icmp_type 8\n\t match icmp_code 0\n\t cookie";
        assert!(removed_with(&match_of(0, 0x0800), &REMOVED).starts_with(all));
        // Without the EtherType the ports keep their names, and the
        // prefix lengths come from the wildcards.
        let wildcards = OFPFW_DL_TYPE | 8 << 8 | 32 << 14 | 1 << 22;
        assert!(
            removed_with(&match_of(wildcards, 0x0800), &REMOVED).ends_with(
                "\n\t wildcards 0x00480810 (bogus)\n\t match in_port 3\
                 \n\t match dl_src 00:01:02:03:04:05\n\t match dl_dst 0a:0b:0c:0d:0e:0f\
                 \n\t match dl_vlan 4095 (bogus)\n\t match dl_vlan_pcp 8 (bogus)\
                 \n\t match nw_tos 0x10\n\t match nw_proto 1\n\t match nw_src 10.0.0.1/24\
                 \n\t match tp_src 8\n\t match tp_dst 0\
                 \n\t cookie 0x1122334455667788, reason DELETE, duration_sec 10, \
                 duration_nsec 20, idle_timeout 30, packet_count 5, byte_count 600"
            )
        );
        let arp = removed_with(&match_of(0, 0x0806), &REMOVED);
        assert!(arp.contains("\n\t match arp_opcode 1\n"), "{arp}");
        assert!(
            arp.contains("\n\t match tp_src 8\n\t match tp_dst 0\n"),
            "{arp}"
        );
        let mut m = match_of(0x3f_ffff, 0x0800);
        m[18..20].copy_from_slice(&[0xff, 0xff]);
        let mut fields = REMOVED;
        fields[9] = 7;
        fields[10] = 9;
        assert_eq!(
            removed_with(&m, &fields),
            "\n\t cookie 0x1122334455667788, priority 7, reason unknown (0x09), \
             duration_sec 10, duration_nsec 20, idle_timeout 30, packet_count 5, byte_count 600"
        );
        m[0..4].copy_from_slice(&0x3f_fffd_u32.to_be_bytes());
        assert!(removed_with(&m, &fields).starts_with("\n\t match dl_vlan NONE\n\t cookie"));
    }

    /// The fields of a FLOW_MOD message between its match and its actions.
    fn flow_mod_fields(command: u8) -> Vec<u8> {
        let mut fields = 1_u64.to_be_bytes().to_vec();
        fields.extend([
            0, command, 0, 0, 0, 60, 0x80, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 9,
        ]);
        fields
    }

    /// The output of a FLOW_MOD message with `actions` and all wildcards.
    fn flow_mod_with(command: u8, actions: &[u8]) -> String {
        let body = [
            match_of(0x3f_ffff, 0),
            flow_mod_fields(command),
            actions.to_vec(),
        ]
        .concat();
        body_with("FLOW_MOD", &body, 1)
    }

    #[test]
    fn flow_mods() {
        let flags = "flags 0x0009 (SEND_FLOW_REM) (bogus)";
        assert_eq!(
            flow_mod_with(0, &[]),
            format!(
                "\n\t cookie 0x0000000000000001, command ADD, hard_timeout 60, \
                 priority 32768, buffer_id NONE, {flags}"
            )
        );
        assert_eq!(
            flow_mod_with(3, &[]),
            format!(
                "\n\t cookie 0x0000000000000001, command DELETE, hard_timeout 60, \
                 priority 32768, out_port NONE, {flags}"
            )
        );
        assert!(flow_mod_with(9, &[]).contains(", command invalid (0x0009), hard_timeout"));
    }

    #[test]
    fn actions() {
        for (action, fields) in [
            (
                &[0, 0, 0, 8, 0xff, 0xfd, 0, 0x80][..],
                "OUTPUT, len 8, port CONTROLLER, max_len 128",
            ),
            (&[0, 0, 0, 8, 0, 2, 0, 0x80], "OUTPUT, len 8, port 2"),
            (
                &[0, 1, 0, 8, 0xff, 0xff, 0, 0],
                "SET_VLAN_VID, len 8, vlan_vid NONE",
            ),
            (
                &[0, 1, 0, 8, 0, 0, 0, 0],
                "SET_VLAN_VID, len 8, vlan_vid 0 (bogus)",
            ),
            (&[0, 2, 0, 8, 3, 0, 0, 0], "SET_VLAN_PCP, len 8, vlan_pcp 3"),
            (&[0, 3, 0, 8, 0, 0, 0, 0], "STRIP_VLAN, len 8"),
            (
                &[0, 5, 0, 16, 0, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0],
                "SET_DL_DST, len 16, dl_addr 00:01:02:03:04:05",
            ),
            (
                &[0, 6, 0, 8, 10, 0, 0, 1],
                "SET_NW_SRC, len 8, nw_addr 10.0.0.1",
            ),
            (
                &[0, 8, 0, 8, 0x20, 0, 0, 0],
                "SET_NW_TOS, len 8, nw_tos 0x20",
            ),
            (&[0, 10, 0, 8, 0, 80, 0, 0], "SET_TP_DST, len 8, tp_port 80"),
            (
                &[0, 11, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
                "ENQUEUE, len 16, port 1, queue_id ALL",
            ),
            (
                &[0, 11, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
                "ENQUEUE, len 16, port 1, queue_id 7",
            ),
            (
                &[
                    0xff, 0xff, 0, 16, 0, 0xaa, 0xbb, 0xcc, 1, 2, 3, 4, 5, 6, 7, 8,
                ],
                "VENDOR, len 16, vendor 0x00aabbcc (unknown)\n\t data (8 octets)",
            ),
            (
                &[0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                "OUTPUT, len 16 (bogus)",
            ),
            (
                &[0xff, 0xff, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0],
                "VENDOR, len 12 (bogus)",
            ),
            (&[0, 0x20, 0, 8, 0, 0, 0, 0], "invalid (0x0020), len 8"),
        ] {
            let out = flow_mod_with(0, &[action, &[0, 3, 0, 8, 0, 0, 0, 0]].concat());
            let (_, out) = out.split_once("(bogus)").expect("flags");
            assert_eq!(
                out,
                format!("\n\t action type {fields}\n\t action type STRIP_VLAN, len 8")
            );
        }
        for (actions, fields) in [
            (
                &[0, 0, 0, 4, 0, 0, 0, 0][..],
                " type OUTPUT, len 4 [alen 4 < 8] (invalid)",
            ),
            (
                &[0, 0, 0, 16, 0, 0, 0, 0],
                " type OUTPUT, len 16 [alen 16 > 8] (invalid)",
            ),
            (&[0, 0, 0, 8], " [remaining length 4 < 8] (invalid)"),
        ] {
            let out = flow_mod_with(0, actions);
            assert!(
                out.ends_with(&format!("(bogus)\n\t action{fields}")),
                "{out}"
            );
        }
    }

    /// A vendor action of Big Switch Networks with `subtype` and `data`.
    fn bsn_action(subtype: u32, data: &[u8]) -> Vec<u8> {
        let alen = u16::try_from(12 + data.len()).expect("short");
        let mut action = vec![0xff, 0xff];
        action.extend(alen.to_be_bytes());
        action.extend(bsn(subtype, data));
        action
    }

    #[test]
    fn bsn_actions() {
        let vendor = "VENDOR, len 24, vendor 0x005c16c7 (Big Switch Networks)\n\t  subtype";
        for (vlan_tag, stage, fields) in [
            (
                0x8100_200a_u32,
                1,
                "802.1Q (vlan 10, p 1), copy_stage EGRESS",
            ),
            (0, 0, "none, copy_stage INGRESS"),
            (0x88a8_0001, 5, "unknown (0x88a8), copy_stage unknown (5)"),
        ] {
            let mut data = 7_u32.to_be_bytes().to_vec();
            data.extend(vlan_tag.to_be_bytes());
            data.extend([stage, 0, 0, 0]);
            let out = flow_mod_with(0, &bsn_action(BSN_ACTION_MIRROR, &data));
            assert!(
                out.ends_with(&format!(
                    "\n\t action type {vendor} MIRROR, dest_port 7, vlan_tag {fields}"
                )),
                "{out}"
            );
        }
        for (subtype, data, fields) in [
            (
                BSN_ACTION_MIRROR,
                &[0; 4][..],
                "MIRROR [len 4 != 12] (invalid)",
            ),
            (9, &[0; 4], "unknown (0x00000009)"),
        ] {
            let out = flow_mod_with(0, &bsn_action(subtype, data));
            assert!(
                out.ends_with(&format!(" (Big Switch Networks)\n\t  subtype {fields}")),
                "{out}"
            );
        }
        let out = flow_mod_with(0, &[0xff, 0xff, 0, 8, 0, 0x5c, 0x16, 0xc7]);
        assert!(
            out.ends_with(" (Big Switch Networks)\n\t  [len 0 < 4] (invalid)"),
            "{out}"
        );
    }

    #[test]
    fn queue_config_replies() {
        let props = [
            &[0, 1, 0, 16, 0, 0, 0, 0, 0x01, 0xf4, 0, 0, 0, 0, 0, 0][..],
            &[0, 0, 0, 8, 0, 0, 0, 0],
            &[0, 1, 0, 16, 0, 0, 0, 0, 0x03, 0xe9, 0, 0, 0, 0, 0, 0],
            &[0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0, 7, 0, 8, 0, 0, 0, 0],
        ]
        .concat();
        let mut body = vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 72, 0, 0];
        body.extend(&props);
        let head = "\n\t port 2\n\t  queue_id 1, len 72";
        assert_eq!(body_with("QUEUE_GET_CONFIG_REPLY", &body, 1), head);
        assert_eq!(
            body_with("QUEUE_GET_CONFIG_REPLY", &body, 2),
            format!(
                "{head}\n\t   property MIN_RATE, len 16, rate 50.0%\
                 \n\t   property NONE, len 8\
                 \n\t   property MIN_RATE, len 16, rate disabled\
                 \n\t   property NONE, len 16 (bogus)\
                 \n\t   property invalid (0x0007), len 8"
            )
        );
        for (queue, fields) in [
            (
                &[0, 0, 0, 1, 0, 4, 0, 0][..],
                " queue_id 1, len 4 [prop. desc. length 4 < 8]",
            ),
            (
                &[0, 0, 0, 1, 0, 100, 0, 0],
                " queue_id 1, len 100 [prop. desc. length 100 > 8]",
            ),
            (&[0, 0, 0, 1], " [remaining length 4 < 8]"),
        ] {
            let body = [&[0, 2, 0, 0, 0, 0, 0, 0][..], queue].concat();
            let out = body_with("QUEUE_GET_CONFIG_REPLY", &body, 1);
            assert_eq!(out, format!("\n\t port 2\n\t {fields} (invalid)"));
        }
        // An invalid property ends the properties of its queue only.
        let mut body = vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 16, 0, 0];
        body.extend([0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 0]);
        assert_eq!(
            body_with("QUEUE_GET_CONFIG_REPLY", &body, 2),
            "\n\t port 2\n\t  queue_id 1, len 16\
             \n\t   property NONE, len 4 [property length 4 < 8] (invalid)\
             \n\t  queue_id 2, len 8"
        );
        body[13] = 16;
        body[19] = 24;
        body.truncate(24);
        assert_eq!(
            body_with("QUEUE_GET_CONFIG_REPLY", &body, 2),
            "\n\t port 2\n\t  queue_id 1, len 16\
             \n\t   property NONE, len 24 [property length 24 > 8] (invalid)"
        );
    }

    /// An Ethernet frame with an ARP request.
    fn arp_frame() -> Vec<u8> {
        let mut frame = vec![0xff; 6];
        frame.extend(MAC);
        frame.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        frame.extend(MAC);
        frame.extend([10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2]);
        frame
    }

    #[test]
    fn packet_messages() {
        let mut packet_in = vec![0xff, 0xff, 0xff, 0xff, 0, 42, 0, 1, 0, 0];
        assert_eq!(
            body_with("PACKET_IN", &packet_in, 1),
            "\n\t buffer_id NONE, total_len 42, in_port 1, reason NO_MATCH"
        );
        packet_in[8] = 5;
        packet_in.extend(arp_frame());
        let fields = "\n\t buffer_id NONE, total_len 42, in_port 1, reason invalid (0x05)";
        assert_eq!(
            body_with("PACKET_IN", &packet_in, 2),
            format!("{fields}\n\t data (42 octets)")
        );
        // The frame decodes from -vvv on, and the level of detail is back
        // for the next message.
        let decoded = format!(
            "{fields}\n\t data (42 octets), frame decoding below\
             \nARP, Request who-has 10.0.0.2 tell 10.0.0.1, length 28"
        );
        let message = message_of(1, &OF10_MSGTYPEINFO, "PACKET_IN", &packet_in);
        let data = [message.clone(), message].concat();
        let out = print_with(&data, u32::try_from(data.len()).expect("short"), 3);
        assert_eq!(out.matches(&decoded).count(), 2, "{out}");

        let mut packet_out = vec![0, 0, 1, 0, 0, 1, 0, 8, 0, 0, 0, 8, 0, 2, 0, 0];
        packet_out.extend([1, 2, 3, 4]);
        let fields = "\n\t buffer_id 0x00000100, in_port 1, actions_len 8";
        assert_eq!(
            body_with("PACKET_OUT", &packet_out, 1),
            format!("{fields}\n\t action type OUTPUT, len 8, port 2\n\t data (4 octets)")
        );
        packet_out[7] = 16;
        assert_eq!(
            body_with("PACKET_OUT", &packet_out[..16], 1),
            "\n\t buffer_id 0x00000100, in_port 1, actions_len 16 [actions_len 16 > 8] (invalid)"
        );
    }

    #[test]
    fn damaged_main_messages_do_not_panic() {
        let mut features = vec![0; 24];
        features.extend(phy_port(1, [0x41, 0x311, 0xa0, 0, 0x1000, 0x200]));
        let mut packet_in = vec![0xff, 0xff, 0xff, 0xff, 0, 42, 0, 1, 0, 0];
        packet_in.extend(arp_frame());
        let mirror = [7, 0x81, 0, 0x20, 0x0a, 1, 0, 0, 0];
        let actions = [
            &[0, 0, 0, 8, 0xff, 0xfd, 0, 0x80][..],
            &[0, 11, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
            &bsn_action(BSN_ACTION_MIRROR, &[&[0, 0, 0][..], &mirror].concat()),
        ]
        .concat();
        let mut queues = vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 24, 0, 0];
        queues.extend([0, 1, 0, 16, 0, 0, 0, 0, 0x01, 0xf4, 0, 0, 0, 0, 0, 0]);
        let mut packet_out = vec![0, 0, 1, 0, 0, 1, 0, 8, 0, 0, 0, 8, 0, 2, 0, 0];
        packet_out.extend(arp_frame());
        let bodies = [
            ("FEATURES_REPLY", features),
            (
                "FLOW_MOD",
                [match_of(0, 0x0800), flow_mod_fields(0), actions].concat(),
            ),
            (
                "FLOW_REMOVED",
                [match_of(0, 0x0806), REMOVED.to_vec()].concat(),
            ),
            ("QUEUE_GET_CONFIG_REPLY", queues),
            ("PACKET_IN", packet_in),
            ("PACKET_OUT", packet_out),
            ("ERROR", vec![0, 2, 0, 4, 1, 2]),
        ];
        print_damaged(&bodies.map(|(name, body)| message_of(1, &OF10_MSGTYPEINFO, name, &body)));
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

    /// The body of a statistics message of `stats_type` with `flags`.
    fn stats(stats_type: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        [&stats_type.to_be_bytes()[..], &flags.to_be_bytes(), body].concat()
    }

    #[test]
    fn stats_requests() {
        let flow = [match_of(0x3f_ffff, 0), vec![0xff, 0, 0xff, 0xff]].concat();
        let mut aggregate = flow.clone();
        aggregate[40] = 0xfe;
        aggregate[42..44].copy_from_slice(&[0, 3]);
        let mut queue = vec![0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff];
        for (stats_type, flags, body, fields) in [
            (0, 0, &[][..], "DESC, flags 0x0000"),
            (
                3,
                1,
                &[1, 2, 3, 4],
                "TABLE, flags 0x0001 (bogus) [len 4 != 0] (invalid)",
            ),
            (
                1,
                0,
                &flow,
                "FLOW, flags 0x0000\n\t table_id ALL, out_port NONE",
            ),
            (
                2,
                0,
                &aggregate,
                "AGGREGATE, flags 0x0000\n\t table_id EMERG, out_port 3",
            ),
            (
                2,
                0,
                &flow[..40],
                "AGGREGATE, flags 0x0000 [len 40 != 44] (invalid)",
            ),
            (
                4,
                0,
                &[0xff, 0xfe, 0, 0, 0, 0, 0, 0],
                "PORT, flags 0x0000\n\t port_no LOCAL",
            ),
            (
                4,
                0,
                &[0xff, 0xfe],
                "PORT, flags 0x0000 [len 2 != 8] (invalid)",
            ),
            (
                5,
                0,
                &queue,
                "QUEUE, flags 0x0000\n\t port_no 1, queue_id ALL",
            ),
            (
                0xffff,
                0,
                &[0, 0xaa, 0xbb, 0xcc, 1, 2],
                "VENDOR, flags 0x0000, vendor 0x00aabbcc (unknown)\n\t data (2 octets)",
            ),
            (
                0xffff,
                0,
                &[1, 2],
                "VENDOR, flags 0x0000 [len 2 < 4] (invalid)",
            ),
            // The original leaves the body of other types alone.
            (9, 0, &[1, 2, 3], "invalid (0x0009), flags 0x0000"),
        ] {
            assert_eq!(
                body_with("STATS_REQUEST", &stats(stats_type, flags, body), 1),
                format!("\n\t type {fields}")
            );
        }
        queue[4..8].copy_from_slice(&[0, 0, 0, 7]);
        assert!(body_with("STATS_REQUEST", &stats(5, 0, &queue), 1).ends_with(", queue_id 7"));
    }

    /// The output of a STATS_REPLY message of `stats_type` with `body`.
    fn reply_with(stats_type: u16, body: &[u8], vflag: u32) -> String {
        let out = body_with("STATS_REPLY", &stats(stats_type, 0, body), vflag);
        out.split_once(", flags 0x0000")
            .expect("flags")
            .1
            .to_string()
    }

    /// A string field of `size` octets.
    fn field(text: &str, size: usize) -> Vec<u8> {
        let mut field = text.as_bytes().to_vec();
        field.resize(size, 0);
        field
    }

    #[test]
    fn stats_reply_headers() {
        for (flags, fields) in [(1, "0x0001 (MORE)"), (3, "0x0003 (MORE) (bogus)")] {
            assert_eq!(
                body_with("STATS_REPLY", &stats(9, flags, &[1, 2]), 1),
                format!("\n\t type invalid (0x0009), flags {fields}")
            );
        }
        assert_eq!(
            reply_with(0xffff, &[0, 0xaa, 0xbb, 0xcc], 1),
            ", vendor 0x00aabbcc (unknown)"
        );
    }

    #[test]
    fn desc_and_aggregate_stats() {
        let desc = [
            field("mfr", 256),
            field("hw", 256),
            field("sw", 256),
            field("42", 32),
            field("dp", 256),
        ]
        .concat();
        assert_eq!(
            reply_with(0, &desc, 1),
            "\n\t  mfr_desc 'mfr'\n\t  hw_desc 'hw'\n\t  sw_desc 'sw'\
             \n\t  serial_num '42'\n\t  dp_desc 'dp'"
        );
        assert_eq!(
            reply_with(0, &desc[..8], 1),
            "\n\t  [len 8 != 1056] (invalid)"
        );
        let mut aggregate = 1_u64.to_be_bytes().to_vec();
        aggregate.extend(2_u64.to_be_bytes());
        aggregate.extend([0, 0, 0, 3, 0, 0, 0, 0]);
        assert_eq!(
            reply_with(2, &aggregate, 1),
            "\n\t packet_count 1, byte_count 2, flow_count 3"
        );
        assert_eq!(
            reply_with(2, &aggregate[..20], 1),
            "\n\t [remaining length 20 != 24] (invalid)"
        );
    }

    /// A flow statistics entry of `entry_len` octets with an OUTPUT action.
    fn flow_entry(entry_len: u16) -> Vec<u8> {
        let mut entry = entry_len.to_be_bytes().to_vec();
        entry.extend([0, 0]);
        entry.extend(match_of(0x3f_ffff, 0));
        entry.extend([0, 0, 0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 0, 5, 0, 0, 0, 0, 0, 0]);
        for counter in [6_u64, 7, 8] {
            entry.extend(counter.to_be_bytes());
        }
        entry.extend([0, 0, 0, 8, 0, 2, 0, 0]);
        entry
    }

    #[test]
    fn flow_stats() {
        let entry = "\n\t length 96, table_id 0\
            \n\t  duration_sec 1, duration_nsec 2, priority 3, idle_timeout 4, hard_timeout 5, \
            cookie 0x0000000000000006, packet_count 7, byte_count 8\
            \n\t  action type OUTPUT, len 8, port 2";
        let body = [flow_entry(96), flow_entry(96)].concat();
        assert_eq!(reply_with(1, &body, 1), format!("{entry}{entry}"));
        for (body, fields) in [
            (
                flow_entry(80),
                "\n\t length 80 [entry_len 80 < 88] (invalid)",
            ),
            (
                flow_entry(200),
                "\n\t length 200 [entry_len 200 > 96] (invalid)",
            ),
            (
                [&flow_entry(96)[..], &[0; 4]].concat(),
                "\n\t [remaining length 4 < 88] (invalid)",
            ),
        ] {
            let out = reply_with(1, &body, 1);
            assert!(out.ends_with(fields), "{out}");
        }
    }

    #[test]
    fn table_port_and_queue_stats() {
        let mut table = vec![0xfe, 0, 0, 0];
        table.extend(field("t0", 32));
        for value in [0x0040_0f01_u32, 10, 2, 0, 3, 0, 4] {
            table.extend(value.to_be_bytes());
        }
        // The prefix lengths of the wildcards have no names.
        assert_eq!(
            reply_with(3, &table, 1),
            "\n\t table_id EMERG, name 't0'\n\t  wildcards 0x00400f01 (IN_PORT) (bogus)\
             \n\t  max_entries 10, active_count 2, lookup_count 3, matched_count 4"
        );
        let mut port = vec![0, 1, 0, 0, 0, 0, 0, 0];
        for counter in 1..=12_u64 {
            port.extend(counter.to_be_bytes());
        }
        let body = [&port[..], &port, &[0; 4]].concat();
        let invalid = "\n\t  [remaining length 4 < 104] (invalid)";
        assert_eq!(
            reply_with(4, &body, 1),
            format!("\n\t  port_no 1\n\t  port_no 1{invalid}")
        );
        let counters = "\n\t  port_no 1, rx_packets 1, tx_packets 2, rx_bytes 3, tx_bytes 4, \
            rx_dropped 5, tx_dropped 6, rx_errors 7, tx_errors 8, rx_frame_err 9, \
            rx_over_err 10, rx_crc_err 11, collisions 12";
        assert_eq!(
            reply_with(4, &body, 2),
            format!("{counters}{counters}{invalid}")
        );
        let mut queue = vec![0xff, 0xfd, 0, 0, 0, 0, 0, 7];
        for counter in 1..=3_u64 {
            queue.extend(counter.to_be_bytes());
        }
        assert_eq!(
            reply_with(5, &queue, 1),
            "\n\t  port_no CONTROLLER, queue_id 7, tx_bytes 1, tx_packets 2, tx_errors 3"
        );
        assert_eq!(
            reply_with(5, &queue[..8], 1),
            "\n\t  [remaining length 8 < 32] (invalid)"
        );
    }

    #[test]
    fn damaged_stats_do_not_panic() {
        let flow = [match_of(0, 0x0800), vec![0xff, 0, 0xff, 0xff]].concat();
        let mut table = vec![0xfe, 0, 0, 0];
        table.extend(field("t0", 32));
        table.extend([0; 28]);
        let requests = [
            stats(1, 0, &flow),
            stats(4, 0, &[0xff, 0xfe, 0, 0, 0, 0, 0, 0]),
            stats(5, 0, &[0, 1, 0, 0, 0, 0, 0, 7]),
            stats(0xffff, 0, &[0, 0xaa, 0xbb, 0xcc, 1, 2]),
        ];
        let replies = [
            stats(0, 0, &[field("mfr", 1024), field("42", 32)].concat()),
            stats(1, 0, &flow_entry(96)),
            stats(2, 0, &[0; 24]),
            stats(3, 0, &table),
            stats(4, 0, &[0; 104]),
            stats(5, 0, &[0; 32]),
        ];
        let messages = requests
            .iter()
            .map(|body| message_of(1, &OF10_MSGTYPEINFO, "STATS_REQUEST", body))
            .chain(
                replies
                    .iter()
                    .map(|body| message_of(1, &OF10_MSGTYPEINFO, "STATS_REPLY", body)),
            )
            .collect::<Vec<_>>();
        print_damaged(&messages);
    }
}
