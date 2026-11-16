// This module implements decoding of OpenFlow protocol version 1.3 (wire
// protocol 0x04). It is based on the implementation conventions explained in
// print-openflow-1.0.c.
//
// [OF13] https://www.opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.3.5.pdf
//
// Copyright (c) 2020 The TCPDUMP project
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

//! OpenFlow 1.3 printer, after print-openflow-1.3.c. The original leaves
//! some message types to be done and prints only their header.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_be_u64, get_u8, tcheck_len};
use crate::netdissect::{Cmp, Invalid, Netdissect, PrintResult, nd_icheckmsg_u, nd_print};
use crate::print_openflow::{
    Decoder, MsgTypeInfo, Req, of_bitmap_print, of_data_print, of_vendor_name,
};
use crate::util_print::{nd_print_invalid, nd_printjnp, tok2str};

/// print-openflow-1.3.c, the last message type.
const OFPT_MAX: u8 = 29;
const OFPC_FLOW_STATS: u32 = 1;
const OFPC_TABLE_STATS: u32 = 1 << 1;
const OFPC_PORT_STATS: u32 = 1 << 2;
const OFPC_GROUP_STATS: u32 = 1 << 3;
const OFPC_IP_REASM: u32 = 1 << 5;
const OFPC_QUEUE_STATS: u32 = 1 << 6;
const OFPC_PORT_BLOCKED: u32 = 1 << 8;
const OFPC_FRAG_NORMAL: u32 = 0;
const OFPC_FRAG_DROP: u32 = 1;
const OFPC_FRAG_REASM: u32 = 2;
const OFPTT_MAX: u32 = 0xfe;
const OFPTT_ALL: u32 = 0xff;
const OFPCML_MAX: u32 = 0xffe5;
const OFPCML_NO_BUFFER: u32 = 0xffff;
const OFPPC_PORT_DOWN: u32 = 1;
const OFPPC_NO_RECV: u32 = 1 << 2;
const OFPPC_NO_FWD: u32 = 1 << 5;
const OFPPC_NO_PACKET_IN: u32 = 1 << 6;
const OFPPS_LINK_DOWN: u32 = 1;
const OFPPS_BLOCKED: u32 = 1 << 1;
const OFPPS_LIVE: u32 = 1 << 2;
const OFPPF_10MB_HD: u32 = 1;
const OFPPF_10MB_FD: u32 = 1 << 1;
const OFPPF_100MB_HD: u32 = 1 << 2;
const OFPPF_100MB_FD: u32 = 1 << 3;
const OFPPF_1GB_HD: u32 = 1 << 4;
const OFPPF_1GB_FD: u32 = 1 << 5;
const OFPPF_10GB_FD: u32 = 1 << 6;
const OFPPF_40GB_FD: u32 = 1 << 7;
const OFPPF_100GB_FD: u32 = 1 << 8;
const OFPPF_1TB_FD: u32 = 1 << 9;
const OFPPF_OTHER: u32 = 1 << 10;
const OFPPF_COPPER: u32 = 1 << 11;
const OFPPF_FIBER: u32 = 1 << 12;
const OFPPF_AUTONEG: u32 = 1 << 13;
const OFPPF_PAUSE: u32 = 1 << 14;
const OFPPF_PAUSE_ASYM: u32 = 1 << 15;
const OFPHET_VERSIONBITMAP: u32 = 1;
const OFPP_MAX: u32 = 0xffffff00;
const OFPP_IN_PORT: u32 = 0xfffffff8;
const OFPP_TABLE: u32 = 0xfffffff9;
const OFPP_NORMAL: u32 = 0xfffffffa;
const OFPP_FLOOD: u32 = 0xfffffffb;
const OFPP_ALL: u32 = 0xfffffffc;
const OFPP_CONTROLLER: u32 = 0xfffffffd;
const OFPP_LOCAL: u32 = 0xfffffffe;
const OFPP_ANY: u32 = 0xffffffff;
const OFPCR_ROLE_NOCHANGE: u32 = 0;
const OFPCR_ROLE_EQUAL: u32 = 1;
const OFPCR_ROLE_MASTER: u32 = 2;
const OFPCR_ROLE_SLAVE: u32 = 3;
const OF_BIT_VER_1_0: u32 = 1;
const OF_BIT_VER_1_1: u32 = 2;
const OF_BIT_VER_1_2: u32 = 4;
const OF_BIT_VER_1_3: u32 = 8;
const OF_BIT_VER_1_4: u32 = 16;
const OF_BIT_VER_1_5: u32 = 32;
const ASYNC_OFPR_NO_MATCH: u32 = 1;
const ASYNC_OFPR_ACTION: u32 = 2;
const ASYNC_OFPR_INVALID_TTL: u32 = 4;
const OFPPR_ADD: u32 = 0;
const OFPPR_DELETE: u32 = 1;
const OFPPR_MODIFY: u32 = 2;
const ASYNC_OFPPR_ADD: u32 = 1;
const ASYNC_OFPPR_DELETE: u32 = 2;
const ASYNC_OFPPR_MODIFY: u32 = 4;
const OFPET_HELLO_FAILED: u32 = 0;
const OFPET_BAD_REQUEST: u32 = 1;
const OFPET_BAD_ACTION: u32 = 2;
const OFPET_BAD_INSTRUCTION: u32 = 3;
const OFPET_BAD_MATCH: u32 = 4;
const OFPET_FLOW_MOD_FAILED: u32 = 5;
const OFPET_GROUP_MOD_FAILED: u32 = 6;
const OFPET_PORT_MOD_FAILED: u32 = 7;
const OFPET_TABLE_MOD_FAILED: u32 = 8;
const OFPET_QUEUE_OP_FAILED: u32 = 9;
const OFPET_SWITCH_CONFIG_FAILED: u32 = 10;
const OFPET_ROLE_REQUEST_FAILED: u32 = 11;
const OFPET_METER_MOD_FAILED: u32 = 12;
const OFPET_TABLE_FEATURES_FAILED: u32 = 13;
const OFPET_EXPERIMENTER: u32 = 0xffff;
const OFPHFC_INCOMPATIBLE: u32 = 0;
const OFPHFC_EPERM: u32 = 1;
const OFPBRC_BAD_VERSION: u32 = 0;
const OFPBRC_BAD_TYPE: u32 = 1;
const OFPBRC_BAD_MULTIPART: u32 = 2;
const OFPBRC_BAD_EXPERIMENTER: u32 = 3;
const OFPBRC_BAD_EXP_TYPE: u32 = 4;
const OFPBRC_EPERM: u32 = 5;
const OFPBRC_BAD_LEN: u32 = 6;
const OFPBRC_BUFFER_EMPTY: u32 = 7;
const OFPBRC_BUFFER_UNKNOWN: u32 = 8;
const OFPBRC_BAD_TABLE_ID: u32 = 9;
const OFPBRC_IS_SLAVE: u32 = 10;
const OFPBRC_BAD_PORT: u32 = 11;
const OFPBRC_BAD_PACKET: u32 = 12;
const OFPBRC_MULTIPART_BUFFER_OVERFLOW: u32 = 13;
const OFPBAC_BAD_TYPE: u32 = 0;
const OFPBAC_BAD_LEN: u32 = 1;
const OFPBAC_BAD_EXPERIMENTER: u32 = 2;
const OFPBAC_BAD_EXP_TYPE: u32 = 3;
const OFPBAC_BAD_OUT_PORT: u32 = 4;
const OFPBAC_BAD_ARGUMENT: u32 = 5;
const OFPBAC_EPERM: u32 = 6;
const OFPBAC_TOO_MANY: u32 = 7;
const OFPBAC_BAD_QUEUE: u32 = 8;
const OFPBAC_BAD_OUT_GROUP: u32 = 9;
const OFPBAC_MATCH_INCONSISTENT: u32 = 10;
const OFPBAC_UNSUPPORTED_ORDER: u32 = 11;
const OFPBAC_BAD_TAG: u32 = 12;
const OFPBAC_BAD_SET_TYPE: u32 = 13;
const OFPBAC_BAD_SET_LEN: u32 = 14;
const OFPBAC_BAD_SET_ARGUMENT: u32 = 15;
const OFPBIC_UNKNOWN_INST: u32 = 0;
const OFPBIC_UNSUP_INST: u32 = 1;
const OFPBIC_BAD_TABLE_ID: u32 = 2;
const OFPBIC_UNSUP_METADATA: u32 = 3;
const OFPBIC_UNSUP_METADATA_MASK: u32 = 4;
const OFPBIC_BAD_EXPERIMENTER: u32 = 5;
const OFPBIC_BAD_EXP_TYPE: u32 = 6;
const OFPBIC_BAD_LEN: u32 = 7;
const OFPBIC_EPERM: u32 = 8;
const OFPBMC_BAD_TYPE: u32 = 0;
const OFPBMC_BAD_LEN: u32 = 1;
const OFPBMC_BAD_TAG: u32 = 2;
const OFPBMC_BAD_DL_ADDR_MASK: u32 = 3;
const OFPBMC_BAD_NW_ADDR_MASK: u32 = 4;
const OFPBMC_BAD_WILDCARDS: u32 = 5;
const OFPBMC_BAD_FIELD: u32 = 6;
const OFPBMC_BAD_VALUE: u32 = 7;
const OFPBMC_BAD_MASK: u32 = 8;
const OFPBMC_BAD_PREREQ: u32 = 9;
const OFPBMC_DUP_FIELD: u32 = 10;
const OFPBMC_EPERM: u32 = 11;
const OFPFMFC_UNKNOWN: u32 = 0;
const OFPFMFC_TABLE_FULL: u32 = 1;
const OFPFMFC_BAD_TABLE_ID: u32 = 2;
const OFPFMFC_OVERLAP: u32 = 3;
const OFPFMFC_EPERM: u32 = 4;
const OFPFMFC_BAD_TIMEOUT: u32 = 5;
const OFPFMFC_BAD_COMMAND: u32 = 6;
const OFPFMFC_BAD_FLAGS: u32 = 7;
const OFPGMFC_GROUP_EXISTS: u32 = 0;
const OFPGMFC_INVALID_GROUP: u32 = 1;
const OFPGMFC_WEIGHT_UNSUPPORTED: u32 = 2;
const OFPGMFC_OUT_OF_GROUPS: u32 = 3;
const OFPGMFC_OUT_OF_BUCKETS: u32 = 4;
const OFPGMFC_CHAINING_UNSUPPORTED: u32 = 5;
const OFPGMFC_WATCH_UNSUPPORTED: u32 = 6;
const OFPGMFC_LOOP: u32 = 7;
const OFPGMFC_UNKNOWN_GROUP: u32 = 8;
const OFPGMFC_CHAINED_GROUP: u32 = 9;
const OFPGMFC_BAD_TYPE: u32 = 10;
const OFPGMFC_BAD_COMMAND: u32 = 11;
const OFPGMFC_BAD_BUCKET: u32 = 12;
const OFPGMFC_BAD_MATCH: u32 = 13;
const OFPGMFC_EPERM: u32 = 14;
const OFPPMFC_BAD_PORT: u32 = 0;
const OFPPMFC_BAD_HW_ADDR: u32 = 1;
const OFPPMFC_BAD_CONFIG: u32 = 2;
const OFPPMFC_BAD_ADVERTISE: u32 = 3;
const OFPPMFC_EPERM: u32 = 4;
const OFPTMFC_BAD_TABLE: u32 = 0;
const OFPTMFC_BAD_CONFIG: u32 = 1;
const OFPTMFC_EPERM: u32 = 2;
const OFPQOFC_BAD_PORT: u32 = 0;
const OFPQOFC_BAD_QUEUE: u32 = 1;
const OFPQOFC_EPERM: u32 = 2;
const OFPSCFC_BAD_FLAGS: u32 = 0;
const OFPSCFC_BAD_LEN: u32 = 1;
const OFPSCFC_EPERM: u32 = 2;
const OFPRRFC_STALE: u32 = 0;
const OFPRRFC_UNSUP: u32 = 1;
const OFPRRFC_BAD_ROLE: u32 = 2;
const OFPMMFC_UNKNOWN: u32 = 0;
const OFPMMFC_METER_EXISTS: u32 = 1;
const OFPMMFC_INVALID_METER: u32 = 2;
const OFPMMFC_UNKNOWN_METER: u32 = 3;
const OFPMMFC_BAD_COMMAND: u32 = 4;
const OFPMMFC_BAD_FLAGS: u32 = 5;
const OFPMMFC_BAD_RATE: u32 = 6;
const OFPMMFC_BAD_BURST: u32 = 7;
const OFPMMFC_BAD_BAND: u32 = 8;
const OFPMMFC_BAD_BAND_VALUE: u32 = 9;
const OFPMMFC_OUT_OF_METERS: u32 = 10;
const OFPMMFC_OUT_OF_BANDS: u32 = 11;
const OFPTFFC_BAD_TABLE: u32 = 0;
const OFPTFFC_BAD_METADATA: u32 = 1;
const OFPTFFC_BAD_TYPE: u32 = 2;
const OFPTFFC_BAD_LEN: u32 = 3;
const OFPTFFC_BAD_ARGUMENT: u32 = 4;
const OFPTFFC_EPERM: u32 = 5;
const OF_ERROR_MSG_MINLEN: u32 = 4;
const OF_FEATURES_REPLY_FIXLEN: u32 = 24;
const OF_PORT_MOD_FIXLEN: u32 = 32;
const OF_SWITCH_CONFIG_MSG_FIXLEN: u32 = 4;
const OF_TABLE_MOD_FIXLEN: u32 = 8;
const OF_QUEUE_GET_CONFIG_REQUEST_FIXLEN: u32 = 8;
const OF_ROLE_MSG_FIXLEN: u32 = 16;
const OF_ASYNC_MSG_FIXLEN: u32 = 24;
const OF_PORT_STATUS_FIXLEN: u32 = 72;
const OF_EXPERIMENTER_MSG_MINLEN: u32 = 8;
const OF_HELLO_ELEM_MINSIZE: u32 = 4;
const OFP_MAX_PORT_NAME_LEN: u32 = 16;
/// The bits that print-openflow-1.3.c leaves unassigned.
const OFPCAP_U: u32 = 0xfffffe90;
/// The bits that print-openflow-1.3.c leaves unassigned.
const OFPPC_U: u32 = 0xffffff9a;
/// The bits that print-openflow-1.3.c leaves unassigned.
const OFPPS_U: u32 = 0xfffffff8;
/// The bits that print-openflow-1.3.c leaves unassigned.
const OFPPF_U: u32 = 0xffff0000;
/// The bits that print-openflow-1.3.c leaves unassigned.
const OF_BIT_VER_U: u32 = 0xffffffc0;
/// The bits that print-openflow-1.3.c leaves unassigned.
const ASYNC_OFPR_U: u32 = 0xfffffff8;
/// The bits that print-openflow-1.3.c leaves unassigned.
const ASYNC_OFPPR_U: u32 = 0xfffffff8;

/// print-openflow-1.3.c, ofp_capabilities_bm.
const OFP_CAPABILITIES_BM: &[(u32, &str)] = &[
    (OFPC_FLOW_STATS, "FLOW_STATS"),
    (OFPC_TABLE_STATS, "TABLE_STATS"),
    (OFPC_PORT_STATS, "PORT_STATS"),
    (OFPC_GROUP_STATS, "GROUP_STATS"),
    (OFPC_IP_REASM, "IP_REASM"),
    (OFPC_QUEUE_STATS, "QUEUE_STATS"),
    (OFPC_PORT_BLOCKED, "PORT_BLOCKED"),
];

/// print-openflow-1.3.c, ofp_config_str.
const OFP_CONFIG_STR: &[(u32, &str)] = &[
    (OFPC_FRAG_NORMAL, "FRAG_NORMAL"),
    (OFPC_FRAG_DROP, "FRAG_DROP"),
    (OFPC_FRAG_REASM, "FRAG_REASM"),
];

/// print-openflow-1.3.c, ofptt_str.
const OFPTT_STR: &[(u32, &str)] = &[(OFPTT_MAX, "MAX"), (OFPTT_ALL, "ALL")];

/// print-openflow-1.3.c, ofpcml_str.
const OFPCML_STR: &[(u32, &str)] = &[(OFPCML_MAX, "MAX"), (OFPCML_NO_BUFFER, "NO_BUFFER")];

/// print-openflow-1.3.c, ofppc_bm.
const OFPPC_BM: &[(u32, &str)] = &[
    (OFPPC_PORT_DOWN, "PORT_DOWN"),
    (OFPPC_NO_RECV, "NO_RECV"),
    (OFPPC_NO_FWD, "NO_FWD"),
    (OFPPC_NO_PACKET_IN, "NO_PACKET_IN"),
];

/// print-openflow-1.3.c, ofpps_bm.
const OFPPS_BM: &[(u32, &str)] = &[
    (OFPPS_LINK_DOWN, "LINK_DOWN"),
    (OFPPS_BLOCKED, "BLOCKED"),
    (OFPPS_LIVE, "LIVE"),
];

/// print-openflow-1.3.c, ofppf_bm.
const OFPPF_BM: &[(u32, &str)] = &[
    (OFPPF_10MB_HD, "10MB_HD"),
    (OFPPF_10MB_FD, "10MB_FD"),
    (OFPPF_100MB_HD, "100MB_HD"),
    (OFPPF_100MB_FD, "100MB_FD"),
    (OFPPF_1GB_HD, "1GB_HD"),
    (OFPPF_1GB_FD, "1GB_FD"),
    (OFPPF_10GB_FD, "10GB_FD"),
    (OFPPF_40GB_FD, "40GB_FD"),
    (OFPPF_100GB_FD, "100GB_FD"),
    (OFPPF_1TB_FD, "1TB_FD"),
    (OFPPF_OTHER, "OTHER"),
    (OFPPF_COPPER, "COPPER"),
    (OFPPF_FIBER, "FIBER"),
    (OFPPF_AUTONEG, "AUTONEG"),
    (OFPPF_PAUSE, "PAUSE"),
    (OFPPF_PAUSE_ASYM, "PAUSE_ASYM"),
];

/// print-openflow-1.3.c, ofphet_str.
const OFPHET_STR: &[(u32, &str)] = &[(OFPHET_VERSIONBITMAP, "VERSIONBITMAP")];

/// print-openflow-1.3.c, ofpp_str.
const OFPP_STR: &[(u32, &str)] = &[
    (OFPP_MAX, "MAX"),
    (OFPP_IN_PORT, "IN_PORT"),
    (OFPP_TABLE, "TABLE"),
    (OFPP_NORMAL, "NORMAL"),
    (OFPP_FLOOD, "FLOOD"),
    (OFPP_ALL, "ALL"),
    (OFPP_CONTROLLER, "CONTROLLER"),
    (OFPP_LOCAL, "LOCAL"),
    (OFPP_ANY, "ANY"),
];

/// print-openflow-1.3.c, ofpcr_str.
const OFPCR_STR: &[(u32, &str)] = &[
    (OFPCR_ROLE_NOCHANGE, "NOCHANGE"),
    (OFPCR_ROLE_EQUAL, "EQUAL"),
    (OFPCR_ROLE_MASTER, "MASTER"),
    (OFPCR_ROLE_SLAVE, "SLAVE"),
];

/// print-openflow-1.3.c, ofverbm_str.
const OFVERBM_STR: &[(u32, &str)] = &[
    (OF_BIT_VER_1_0, "1.0"),
    (OF_BIT_VER_1_1, "1.1"),
    (OF_BIT_VER_1_2, "1.2"),
    (OF_BIT_VER_1_3, "1.3"),
    (OF_BIT_VER_1_4, "1.4"),
    (OF_BIT_VER_1_5, "1.5"),
];

/// print-openflow-1.3.c, async_ofpr_bm.
const ASYNC_OFPR_BM: &[(u32, &str)] = &[
    (ASYNC_OFPR_NO_MATCH, "NO_MATCH"),
    (ASYNC_OFPR_ACTION, "ACTION"),
    (ASYNC_OFPR_INVALID_TTL, "INVALID_TTL"),
];

/// print-openflow-1.3.c, ofppr_str.
const OFPPR_STR: &[(u32, &str)] = &[
    (OFPPR_ADD, "ADD"),
    (OFPPR_DELETE, "DELETE"),
    (OFPPR_MODIFY, "MODIFY"),
];

/// print-openflow-1.3.c, async_ofppr_bm.
const ASYNC_OFPPR_BM: &[(u32, &str)] = &[
    (ASYNC_OFPPR_ADD, "ADD"),
    (ASYNC_OFPPR_DELETE, "DELETE"),
    (ASYNC_OFPPR_MODIFY, "MODIFY"),
];

/// print-openflow-1.3.c, ofpet_str.
const OFPET_STR: &[(u32, &str)] = &[
    (OFPET_HELLO_FAILED, "HELLO_FAILED"),
    (OFPET_BAD_REQUEST, "BAD_REQUEST"),
    (OFPET_BAD_ACTION, "BAD_ACTION"),
    (OFPET_BAD_INSTRUCTION, "BAD_INSTRUCTION"),
    (OFPET_BAD_MATCH, "BAD_MATCH"),
    (OFPET_FLOW_MOD_FAILED, "FLOW_MOD_FAILED"),
    (OFPET_GROUP_MOD_FAILED, "GROUP_MOD_FAILED"),
    (OFPET_PORT_MOD_FAILED, "PORT_MOD_FAILED"),
    (OFPET_TABLE_MOD_FAILED, "TABLE_MOD_FAILED"),
    (OFPET_QUEUE_OP_FAILED, "QUEUE_OP_FAILED"),
    (OFPET_SWITCH_CONFIG_FAILED, "SWITCH_CONFIG_FAILED"),
    (OFPET_ROLE_REQUEST_FAILED, "ROLE_REQUEST_FAILED"),
    (OFPET_METER_MOD_FAILED, "METER_MOD_FAILED"),
    (OFPET_TABLE_FEATURES_FAILED, "TABLE_FEATURES_FAILED"),
    (OFPET_EXPERIMENTER, "EXPERIMENTER"),
];

/// print-openflow-1.3.c, ofphfc_str.
const OFPHFC_STR: &[(u32, &str)] = &[
    (OFPHFC_INCOMPATIBLE, "INCOMPATIBLE"),
    (OFPHFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofpbrc_str.
const OFPBRC_STR: &[(u32, &str)] = &[
    (OFPBRC_BAD_VERSION, "BAD_VERSION"),
    (OFPBRC_BAD_TYPE, "BAD_TYPE"),
    (OFPBRC_BAD_MULTIPART, "BAD_MULTIPART"),
    (OFPBRC_BAD_EXPERIMENTER, "BAD_EXPERIMENTER"),
    (OFPBRC_BAD_EXP_TYPE, "BAD_EXP_TYPE"),
    (OFPBRC_EPERM, "EPERM"),
    (OFPBRC_BAD_LEN, "BAD_LEN"),
    (OFPBRC_BUFFER_EMPTY, "BUFFER_EMPTY"),
    (OFPBRC_BUFFER_UNKNOWN, "BUFFER_UNKNOWN"),
    (OFPBRC_BAD_TABLE_ID, "BAD_TABLE_ID"),
    (OFPBRC_IS_SLAVE, "IS_SLAVE"),
    (OFPBRC_BAD_PORT, "BAD_PORT"),
    (OFPBRC_BAD_PACKET, "BAD_PACKET"),
    (
        OFPBRC_MULTIPART_BUFFER_OVERFLOW,
        "MULTIPART_BUFFER_OVERFLOW",
    ),
];

/// print-openflow-1.3.c, ofpbac_str.
const OFPBAC_STR: &[(u32, &str)] = &[
    (OFPBAC_BAD_TYPE, "BAD_TYPE"),
    (OFPBAC_BAD_LEN, "BAD_LEN"),
    (OFPBAC_BAD_EXPERIMENTER, "BAD_EXPERIMENTER"),
    (OFPBAC_BAD_EXP_TYPE, "BAD_EXP_TYPE"),
    (OFPBAC_BAD_OUT_PORT, "BAD_OUT_PORT"),
    (OFPBAC_BAD_ARGUMENT, "BAD_ARGUMENT"),
    (OFPBAC_EPERM, "EPERM"),
    (OFPBAC_TOO_MANY, "TOO_MANY"),
    (OFPBAC_BAD_QUEUE, "BAD_QUEUE"),
    (OFPBAC_BAD_OUT_GROUP, "BAD_OUT_GROUP"),
    (OFPBAC_MATCH_INCONSISTENT, "MATCH_INCONSISTENT"),
    (OFPBAC_UNSUPPORTED_ORDER, "UNSUPPORTED_ORDER"),
    (OFPBAC_BAD_TAG, "BAD_TAG"),
    (OFPBAC_BAD_SET_TYPE, "BAD_SET_TYPE"),
    (OFPBAC_BAD_SET_LEN, "BAD_SET_LEN"),
    (OFPBAC_BAD_SET_ARGUMENT, "BAD_SET_ARGUMENT"),
];

/// print-openflow-1.3.c, ofpbic_str.
const OFPBIC_STR: &[(u32, &str)] = &[
    (OFPBIC_UNKNOWN_INST, "UNKNOWN_INST"),
    (OFPBIC_UNSUP_INST, "UNSUP_INST"),
    (OFPBIC_BAD_TABLE_ID, "BAD_TABLE_ID"),
    (OFPBIC_UNSUP_METADATA, "UNSUP_METADATA"),
    (OFPBIC_UNSUP_METADATA_MASK, "UNSUP_METADATA_MASK"),
    (OFPBIC_BAD_EXPERIMENTER, "BAD_EXPERIMENTER"),
    (OFPBIC_BAD_EXP_TYPE, "BAD_EXP_TYPE"),
    (OFPBIC_BAD_LEN, "BAD_LEN"),
    (OFPBIC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofpbmc_str.
const OFPBMC_STR: &[(u32, &str)] = &[
    (OFPBMC_BAD_TYPE, "BAD_TYPE"),
    (OFPBMC_BAD_LEN, "BAD_LEN"),
    (OFPBMC_BAD_TAG, "BAD_TAG"),
    (OFPBMC_BAD_DL_ADDR_MASK, "BAD_DL_ADDR_MASK"),
    (OFPBMC_BAD_NW_ADDR_MASK, "BAD_NW_ADDR_MASK"),
    (OFPBMC_BAD_WILDCARDS, "BAD_WILDCARDS"),
    (OFPBMC_BAD_FIELD, "BAD_FIELD"),
    (OFPBMC_BAD_VALUE, "BAD_VALUE"),
    (OFPBMC_BAD_MASK, "BAD_MASK"),
    (OFPBMC_BAD_PREREQ, "BAD_PREREQ"),
    (OFPBMC_DUP_FIELD, "DUP_FIELD"),
    (OFPBMC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofpfmfc_str.
const OFPFMFC_STR: &[(u32, &str)] = &[
    (OFPFMFC_UNKNOWN, "UNKNOWN"),
    (OFPFMFC_TABLE_FULL, "TABLE_FULL"),
    (OFPFMFC_BAD_TABLE_ID, "BAD_TABLE_ID"),
    (OFPFMFC_OVERLAP, "OVERLAP"),
    (OFPFMFC_EPERM, "EPERM"),
    (OFPFMFC_BAD_TIMEOUT, "BAD_TIMEOUT"),
    (OFPFMFC_BAD_COMMAND, "BAD_COMMAND"),
    (OFPFMFC_BAD_FLAGS, "BAD_FLAGS"),
];

/// print-openflow-1.3.c, ofpgmfc_str.
const OFPGMFC_STR: &[(u32, &str)] = &[
    (OFPGMFC_GROUP_EXISTS, "GROUP_EXISTS"),
    (OFPGMFC_INVALID_GROUP, "INVALID_GROUP"),
    (OFPGMFC_WEIGHT_UNSUPPORTED, "WEIGHT_UNSUPPORTED"),
    (OFPGMFC_OUT_OF_GROUPS, "OUT_OF_GROUPS"),
    (OFPGMFC_OUT_OF_BUCKETS, "OUT_OF_BUCKETS"),
    (OFPGMFC_CHAINING_UNSUPPORTED, "CHAINING_UNSUPPORTED"),
    (OFPGMFC_WATCH_UNSUPPORTED, "WATCH_UNSUPPORTED"),
    (OFPGMFC_LOOP, "LOOP"),
    (OFPGMFC_UNKNOWN_GROUP, "UNKNOWN_GROUP"),
    (OFPGMFC_CHAINED_GROUP, "CHAINED_GROUP"),
    (OFPGMFC_BAD_TYPE, "BAD_TYPE"),
    (OFPGMFC_BAD_COMMAND, "BAD_COMMAND"),
    (OFPGMFC_BAD_BUCKET, "BAD_BUCKET"),
    (OFPGMFC_BAD_MATCH, "BAD_MATCH"),
    (OFPGMFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofppmfc_str.
const OFPPMFC_STR: &[(u32, &str)] = &[
    (OFPPMFC_BAD_PORT, "BAD_PORT"),
    (OFPPMFC_BAD_HW_ADDR, "BAD_HW_ADDR"),
    (OFPPMFC_BAD_CONFIG, "BAD_CONFIG"),
    (OFPPMFC_BAD_ADVERTISE, "BAD_ADVERTISE"),
    (OFPPMFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofptmfc_str.
const OFPTMFC_STR: &[(u32, &str)] = &[
    (OFPTMFC_BAD_TABLE, "BAD_TABLE"),
    (OFPTMFC_BAD_CONFIG, "BAD_CONFIG"),
    (OFPTMFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofpqofc_str.
const OFPQOFC_STR: &[(u32, &str)] = &[
    (OFPQOFC_BAD_PORT, "BAD_PORT"),
    (OFPQOFC_BAD_QUEUE, "BAD_QUEUE"),
    (OFPQOFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofpscfc_str.
const OFPSCFC_STR: &[(u32, &str)] = &[
    (OFPSCFC_BAD_FLAGS, "BAD_FLAGS"),
    (OFPSCFC_BAD_LEN, "BAD_LEN"),
    (OFPSCFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, ofprrfc_str.
const OFPRRFC_STR: &[(u32, &str)] = &[
    (OFPRRFC_STALE, "STALE"),
    (OFPRRFC_UNSUP, "UNSUP"),
    (OFPRRFC_BAD_ROLE, "BAD_ROLE"),
];

/// print-openflow-1.3.c, ofpmmfc_str.
const OFPMMFC_STR: &[(u32, &str)] = &[
    (OFPMMFC_UNKNOWN, "UNKNOWN"),
    (OFPMMFC_METER_EXISTS, "METER_EXISTS"),
    (OFPMMFC_INVALID_METER, "INVALID_METER"),
    (OFPMMFC_UNKNOWN_METER, "UNKNOWN_METER"),
    (OFPMMFC_BAD_COMMAND, "BAD_COMMAND"),
    (OFPMMFC_BAD_FLAGS, "BAD_FLAGS"),
    (OFPMMFC_BAD_RATE, "BAD_RATE"),
    (OFPMMFC_BAD_BURST, "BAD_BURST"),
    (OFPMMFC_BAD_BAND, "BAD_BAND"),
    (OFPMMFC_BAD_BAND_VALUE, "BAD_BAND_VALUE"),
    (OFPMMFC_OUT_OF_METERS, "OUT_OF_METERS"),
    (OFPMMFC_OUT_OF_BANDS, "OUT_OF_BANDS"),
];

/// print-openflow-1.3.c, ofptffc_str.
const OFPTFFC_STR: &[(u32, &str)] = &[
    (OFPTFFC_BAD_TABLE, "BAD_TABLE"),
    (OFPTFFC_BAD_METADATA, "BAD_METADATA"),
    (OFPTFFC_BAD_TYPE, "BAD_TYPE"),
    (OFPTFFC_BAD_LEN, "BAD_LEN"),
    (OFPTFFC_BAD_ARGUMENT, "BAD_ARGUMENT"),
    (OFPTFFC_EPERM, "EPERM"),
];

/// print-openflow-1.3.c, of13_ofpet2tokary. The codes of an error type.
fn ofpet_codes(error_type: u32) -> Option<&'static [(u32, &'static str)]> {
    Some(match error_type {
        OFPET_HELLO_FAILED => OFPHFC_STR,
        OFPET_BAD_REQUEST => OFPBRC_STR,
        OFPET_BAD_ACTION => OFPBAC_STR,
        OFPET_BAD_INSTRUCTION => OFPBIC_STR,
        OFPET_BAD_MATCH => OFPBMC_STR,
        OFPET_FLOW_MOD_FAILED => OFPFMFC_STR,
        OFPET_GROUP_MOD_FAILED => OFPGMFC_STR,
        OFPET_PORT_MOD_FAILED => OFPPMFC_STR,
        OFPET_TABLE_MOD_FAILED => OFPTMFC_STR,
        OFPET_QUEUE_OP_FAILED => OFPQOFC_STR,
        OFPET_SWITCH_CONFIG_FAILED => OFPSCFC_STR,
        OFPET_ROLE_REQUEST_FAILED => OFPRRFC_STR,
        OFPET_METER_MOD_FAILED => OFPMMFC_STR,
        OFPET_TABLE_FEATURES_FAILED => OFPTFFC_STR,
        // OFPET_EXPERIMENTER defines no codes.
        _ => return None,
    })
}

/// The name of `value` in `table`, or the value formatted by `fallback`.
fn name_or(table: &[(u32, &'static str)], value: u32, fallback: fn(u32) -> String) -> String {
    tok2str(table, value).map_or_else(|| fallback(value), str::to_owned)
}

/// The name of a port number, or the number.
fn port_name(port: u32) -> String {
    name_or(OFPP_STR, port, |v| v.to_string())
}

/// Prints the configuration and features of a port from -vv on.
/// [OF13] Section 7.2.1. print-openflow-1.3.c, of13_port_print.
fn of13_port_print(ndo: &mut Netdissect, cp: &[u8]) -> PrintResult {
    nd_print!(ndo, "\n\t  port_no {}", port_name(get_be_u32(cp, 0)?))?;
    // pad
    nd_print!(ndo, ", hw_addr {}", get_etheraddr_string(ndo, cp, 8)?)?;
    // pad2
    nd_print!(ndo, ", name '")?;
    nd_printjnp(ndo, cp, 16, OFP_MAX_PORT_NAME_LEN)?;
    nd_print!(ndo, "'")?;
    let at = 16 + OFP_MAX_PORT_NAME_LEN as usize;
    if ndo.vflag < 2 {
        return Ok(tcheck_len(cp, at, 32)?);
    }
    for (i, (name, table, unassigned)) in [
        ("config", OFPPC_BM, OFPPC_U),
        ("state", OFPPS_BM, OFPPS_U),
        ("curr", OFPPF_BM, OFPPF_U),
        ("advertised", OFPPF_BM, OFPPF_U),
        ("supported", OFPPF_BM, OFPPF_U),
        ("peer", OFPPF_BM, OFPPF_U),
    ]
    .into_iter()
    .enumerate()
    {
        let value = get_be_u32(cp, at + 4 * i)?;
        nd_print!(ndo, "\n\t   {name} 0x{value:08x}")?;
        of_bitmap_print(ndo, table, value, unassigned)?;
    }
    nd_print!(ndo, "\n\t   curr_speed {}kbps", get_be_u32(cp, at + 24)?)?;
    nd_print!(ndo, "\n\t   max_speed {}kbps", get_be_u32(cp, at + 28)?)
}

/// [OF13] Section 7.3.1. print-openflow-1.3.c, of13_features_reply_print.
fn of13_features_reply_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t dpid 0x{:016x}", get_be_u64(cp, 0)?)?;
    nd_print!(ndo, ", n_buffers {}", get_be_u32(cp, 8)?)?;
    nd_print!(ndo, ", n_tables {}", get_u8(cp, 12)?)?;
    nd_print!(ndo, ", auxiliary_id {}", get_u8(cp, 13)?)?;
    // pad
    let capabilities = get_be_u32(cp, 16)?;
    nd_print!(ndo, "\n\t capabilities 0x{capabilities:08x}")?;
    of_bitmap_print(ndo, OFP_CAPABILITIES_BM, capabilities, OFPCAP_U)?;
    // reserved
    Ok(tcheck_len(cp, 20, 4)?)
}

/// [OF13] Section 7.3.2. print-openflow-1.3.c, of13_switch_config_msg_print.
fn of13_switch_config_msg_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let flags = name_or(OFP_CONFIG_STR, get_be_u16(cp, 0)?.into(), |v| {
        format!("invalid (0x{v:04x})")
    });
    nd_print!(ndo, "\n\t flags {flags}")?;
    let miss_send_len = name_or(OFPCML_STR, get_be_u16(cp, 2)?.into(), |v| v.to_string());
    nd_print!(ndo, ", miss_send_len {miss_send_len}")
}

/// [OF13] Section 7.3.3. print-openflow-1.3.c, of13_table_mod_print.
fn of13_table_mod_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let table_id = name_or(OFPTT_STR, get_u8(cp, 0)?.into(), |v| v.to_string());
    nd_print!(ndo, "\n\t table_id {table_id}")?;
    // pad
    nd_print!(ndo, ", config 0x{:08x}", get_be_u32(cp, 4)?)
}

/// [OF13] Section 7.3.9. print-openflow-1.3.c, of13_role_msg_print.
fn of13_role_msg_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let role = name_or(OFPCR_STR, get_be_u32(cp, 0)?, |v| {
        format!("invalid (0x{v:08x})")
    });
    nd_print!(ndo, "\n\t role {role}")?;
    // pad
    nd_print!(ndo, ", generation_id 0x{:016x}", get_be_u64(cp, 8)?)
}

/// [OF13] Section 7.3.10. print-openflow-1.3.c, of13_async_msg_print.
fn of13_async_msg_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    for (i, (name, table, unassigned)) in [
        ("packet_in_mask[EM]", ASYNC_OFPR_BM, ASYNC_OFPR_U),
        ("packet_in_mask[S]", ASYNC_OFPR_BM, ASYNC_OFPR_U),
        ("port_status_mask[EM]", ASYNC_OFPPR_BM, ASYNC_OFPPR_U),
        ("port_status_mask[S]", ASYNC_OFPPR_BM, ASYNC_OFPPR_U),
        // The original names the flow removed masks with the bits of
        // the port status.
        ("flow_removed_mask[EM]", ASYNC_OFPPR_BM, ASYNC_OFPPR_U),
        ("flow_removed_mask[S]", ASYNC_OFPPR_BM, ASYNC_OFPPR_U),
    ]
    .into_iter()
    .enumerate()
    {
        let value = get_be_u32(cp, 4 * i)?;
        nd_print!(ndo, "\n\t {name} 0x{value:08x}")?;
        of_bitmap_print(ndo, table, value, unassigned)?;
    }
    Ok(())
}

/// [OF13] Section 7.3.4.3. print-openflow-1.3.c, of13_port_mod_print.
fn of13_port_mod_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t port_no {}", port_name(get_be_u32(cp, 0)?))?;
    // pad
    nd_print!(ndo, ", hw_addr {}", get_etheraddr_string(ndo, cp, 8)?)?;
    // pad2
    for (i, (name, table, unassigned)) in [
        ("config", OFPPC_BM, OFPPC_U),
        ("mask", OFPPC_BM, OFPPC_U),
        ("advertise", OFPPF_BM, OFPPF_U),
    ]
    .into_iter()
    .enumerate()
    {
        let value = get_be_u32(cp, 16 + 4 * i)?;
        nd_print!(ndo, "\n\t  {name} 0x{value:08x}")?;
        of_bitmap_print(ndo, table, value, unassigned)?;
    }
    // pad3, the last field
    Ok(tcheck_len(cp, 28, 4)?)
}

/// [OF13] Section 7.4.3. print-openflow-1.3.c, of13_port_status_print.
fn of13_port_status_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    // The original misses the % of the format, so the text of an unknown
    // reason is the same for every value.
    let reason = name_or(OFPPR_STR, get_u8(cp, 0)?.into(), |_| {
        "invalid (0x02x)".to_owned()
    });
    nd_print!(ndo, "\n\t reason {reason}")?;
    // pad
    of13_port_print(ndo, after(cp, 8))
}

/// Prints the elements of a HELLO message. [OF13] Section 7.5.1.
/// print-openflow-1.3.c, of13_hello_elements_print.
fn of13_hello_elements_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let mut at = 0;
    let mut len = len;
    match hello_elements(ndo, cp, &mut at, &mut len) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => {
            nd_print_invalid(ndo)?;
            Ok(tcheck_len(cp, at, len as usize)?)
        }
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// The loop of of13_hello_elements_print up to its label `invalid`.
fn hello_elements(
    ndo: &mut Netdissect,
    cp: &[u8],
    at: &mut usize,
    len: &mut u32,
) -> Result<(), Invalid> {
    while *len != 0 {
        nd_print!(ndo, "\n\t")?;
        nd_icheckmsg_u(
            ndo,
            "remaining length",
            *len,
            Cmp::Lt,
            OF_HELLO_ELEM_MINSIZE,
        )?;
        let elem_type = u32::from(get_be_u16(cp, *at)?);
        *at += 2;
        *len -= 2;
        let name = name_or(OFPHET_STR, elem_type, |v| format!("unknown (0x{v:04x})"));
        nd_print!(ndo, " type {name}")?;
        let bmlen = u32::from(get_be_u16(cp, *at)?);
        *at += 2;
        *len -= 2;
        nd_print!(ndo, ", length {bmlen}")?;
        nd_icheckmsg_u(ndo, "bitmap length", bmlen, Cmp::Lt, OF_HELLO_ELEM_MINSIZE)?;
        nd_icheckmsg_u(
            ndo,
            "bitmap length",
            bmlen,
            Cmp::Gt,
            OF_HELLO_ELEM_MINSIZE + *len,
        )?;
        let data_len = bmlen - OF_HELLO_ELEM_MINSIZE;
        // The original reads one version bitmap without padding only.
        if elem_type == OFPHET_VERSIONBITMAP && data_len == 4 {
            let bitmap = get_be_u32(cp, *at)?;
            nd_print!(ndo, ", bitmap 0x{bitmap:08x}")?;
            of_bitmap_print(ndo, OFVERBM_STR, bitmap, OF_BIT_VER_U)?;
        } else {
            if elem_type == OFPHET_VERSIONBITMAP {
                nd_print!(ndo, " (bogus)")?;
            }
            tcheck_len(cp, *at, data_len as usize)?;
        }
        *at += data_len as usize;
        *len -= data_len;
    }
    Ok(())
}

/// [OF13] Section 7.5.4. print-openflow-1.3.c,
/// of13_experimenter_message_print.
fn of13_experimenter_message_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let experimenter = get_be_u32(cp, 0)?;
    nd_print!(
        ndo,
        "\n\t experimenter 0x{experimenter:08x} ({})",
        of_vendor_name(experimenter)
    )?;
    nd_print!(ndo, ", exp_type 0x{:08x}", get_be_u32(cp, 4)?)?;
    of_data_print(ndo, after(cp, 8), len - 8)
}

/// [OF13] Section 7.3.6. print-openflow-1.3.c,
/// of13_queue_get_config_request_print.
fn of13_queue_get_config_request_print(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t port {}", port_name(get_be_u32(cp, 0)?))?;
    // pad, the last field
    Ok(tcheck_len(cp, 4, 4)?)
}

/// [OF13] Section 7.4.4. print-openflow-1.3.c, of13_error_print.
fn of13_error_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let error_type = u32::from(get_be_u16(cp, 0)?);
    let name = name_or(OFPET_STR, error_type, |v| format!("invalid (0x{v:04x})"));
    nd_print!(ndo, "\n\t type {name}")?;
    let code = u32::from(get_be_u16(cp, 2)?);
    let code_name = match ofpet_codes(error_type) {
        Some(table) => name_or(table, code, |v| format!("invalid (0x{v:04x})")),
        None => format!("invalid (0x{code:04x})"),
    };
    nd_print!(ndo, ", code {code_name}")?;
    of_data_print(ndo, after(cp, 4), len - 4)
}

/// A row of the table of message types.
const fn msg(name: &'static str, decoder: Option<Decoder>, req: Req) -> MsgTypeInfo {
    MsgTypeInfo { name, decoder, req }
}

/// print-openflow-1.3.c, of13_msgtypeinfo, indexed by the message type.
/// The comments name the sections of [OF13].
const OF13_MSGTYPEINFO: [MsgTypeInfo; OFPT_MAX as usize + 1] = [
    // 7.5.1, variable-size data units.
    msg("HELLO", Some(of13_hello_elements_print), Req::MinLen(0)),
    // 7.4.4, a fixed-size body and variable-size data.
    msg(
        "ERROR",
        Some(of13_error_print),
        Req::MinLen(OF_ERROR_MSG_MINLEN),
    ),
    // 7.5.2 and 7.5.3, variable-size data.
    msg("ECHO_REQUEST", Some(of_data_print), Req::MinLen(0)),
    msg("ECHO_REPLY", Some(of_data_print), Req::MinLen(0)),
    // 7.5.4, a fixed-size body and variable-size data.
    msg(
        "EXPERIMENTER",
        Some(of13_experimenter_message_print),
        Req::MinLen(OF_EXPERIMENTER_MSG_MINLEN),
    ),
    // 7.3.1
    msg("FEATURES_REQUEST", None, Req::FixLen(0)),
    msg(
        "FEATURES_REPLY",
        Some(of13_features_reply_print),
        Req::FixLen(OF_FEATURES_REPLY_FIXLEN),
    ),
    // 7.3.2
    msg("GET_CONFIG_REQUEST", None, Req::FixLen(0)),
    msg(
        "GET_CONFIG_REPLY",
        Some(of13_switch_config_msg_print),
        Req::FixLen(OF_SWITCH_CONFIG_MSG_FIXLEN),
    ),
    msg(
        "SET_CONFIG",
        Some(of13_switch_config_msg_print),
        Req::FixLen(OF_SWITCH_CONFIG_MSG_FIXLEN),
    ),
    // 7.4.1 and 7.4.2, to be done in the original.
    msg("PACKET_IN", None, Req::Any),
    msg("FLOW_REMOVED", None, Req::Any),
    // 7.4.3
    msg(
        "PORT_STATUS",
        Some(of13_port_status_print),
        Req::FixLen(OF_PORT_STATUS_FIXLEN),
    ),
    // 7.3.7, 7.3.4.1 and 7.3.4.2, to be done in the original.
    msg("PACKET_OUT", None, Req::Any),
    msg("FLOW_MOD", None, Req::Any),
    msg("GROUP_MOD", None, Req::Any),
    // 7.3.4.3
    msg(
        "PORT_MOD",
        Some(of13_port_mod_print),
        Req::FixLen(OF_PORT_MOD_FIXLEN),
    ),
    // 7.3.3
    msg(
        "TABLE_MOD",
        Some(of13_table_mod_print),
        Req::FixLen(OF_TABLE_MOD_FIXLEN),
    ),
    // 7.3.5, to be done in the original.
    msg("MULTIPART_REQUEST", None, Req::Any),
    msg("MULTIPART_REPLY", None, Req::Any),
    // 7.3.8
    msg("BARRIER_REQUEST", None, Req::FixLen(0)),
    msg("BARRIER_REPLY", None, Req::FixLen(0)),
    // 7.3.6, the reply is to be done in the original.
    msg(
        "QUEUE_GET_CONFIG_REQUEST",
        Some(of13_queue_get_config_request_print),
        Req::FixLen(OF_QUEUE_GET_CONFIG_REQUEST_FIXLEN),
    ),
    msg("QUEUE_GET_CONFIG_REPLY", None, Req::Any),
    // 7.3.9
    msg(
        "ROLE_REQUEST",
        Some(of13_role_msg_print),
        Req::FixLen(OF_ROLE_MSG_FIXLEN),
    ),
    msg(
        "ROLE_REPLY",
        Some(of13_role_msg_print),
        Req::FixLen(OF_ROLE_MSG_FIXLEN),
    ),
    // 7.3.10
    msg("GET_ASYNC_REQUEST", None, Req::FixLen(0)),
    msg(
        "GET_ASYNC_REPLY",
        Some(of13_async_msg_print),
        Req::FixLen(OF_ASYNC_MSG_FIXLEN),
    ),
    msg(
        "SET_ASYNC",
        Some(of13_async_msg_print),
        Req::FixLen(OF_ASYNC_MSG_FIXLEN),
    ),
    // 7.3.4.4, to be done in the original.
    msg("METER_MOD", None, Req::Any),
];

/// The message type `msg_type` of version 1.3. print-openflow-1.3.c,
/// of13_identify_msgtype.
pub(crate) fn of13_identify_msgtype(msg_type: u8) -> Option<MsgTypeInfo> {
    OF13_MSGTYPEINFO.get(usize::from(msg_type)).copied()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::print_openflow::tests::{check_msgtypeinfo, print_with};
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let header = read("openflow.h");
        let source = read("print-openflow-1.3.c");
        let defines = c_constants(&[&header, &source]);
        let constants = module_constants(include_str!("print_openflow_1_3.rs"));
        assert!(constants.len() > 200);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (name, table) in [
            ("ofp_capabilities_bm", OFP_CAPABILITIES_BM),
            ("ofp_config_str", OFP_CONFIG_STR),
            ("ofptt_str", OFPTT_STR),
            ("ofpcml_str", OFPCML_STR),
            ("ofppc_bm", OFPPC_BM),
            ("ofpps_bm", OFPPS_BM),
            ("ofppf_bm", OFPPF_BM),
            ("ofphet_str", OFPHET_STR),
            ("ofpp_str", OFPP_STR),
            ("ofpcr_str", OFPCR_STR),
            ("ofverbm_str", OFVERBM_STR),
            ("async_ofpr_bm", ASYNC_OFPR_BM),
            ("ofppr_str", OFPPR_STR),
            ("async_ofppr_bm", ASYNC_OFPPR_BM),
            ("ofpet_str", OFPET_STR),
            ("ofphfc_str", OFPHFC_STR),
            ("ofpbrc_str", OFPBRC_STR),
            ("ofpbac_str", OFPBAC_STR),
            ("ofpbic_str", OFPBIC_STR),
            ("ofpbmc_str", OFPBMC_STR),
            ("ofpfmfc_str", OFPFMFC_STR),
            ("ofpgmfc_str", OFPGMFC_STR),
            ("ofppmfc_str", OFPPMFC_STR),
            ("ofptmfc_str", OFPTMFC_STR),
            ("ofpqofc_str", OFPQOFC_STR),
            ("ofpscfc_str", OFPSCFC_STR),
            ("ofprrfc_str", OFPRRFC_STR),
            ("ofpmmfc_str", OFPMMFC_STR),
            ("ofptffc_str", OFPTFFC_STR),
        ] {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
        // Each mask of unassigned bits leaves out the bits of its table.
        for (mask, table) in [
            (OFPCAP_U, OFP_CAPABILITIES_BM),
            (OFPPC_U, OFPPC_BM),
            (OFPPS_U, OFPPS_BM),
            (OFPPF_U, OFPPF_BM),
            (OF_BIT_VER_U, OFVERBM_STR),
            (ASYNC_OFPR_U, ASYNC_OFPR_BM),
            (ASYNC_OFPPR_U, ASYNC_OFPPR_BM),
        ] {
            assert_eq!(!mask, table.iter().fold(0, |all, &(bit, _)| all | bit));
        }
    }

    #[test]
    fn message_types_match_the_original() {
        check_msgtypeinfo(
            "print-openflow-1.3.c",
            "of13_msgtypeinfo",
            &OF13_MSGTYPEINFO,
        );
    }

    /// The number of the message type `name`.
    fn msg_type(name: &str) -> u8 {
        let at = OF13_MSGTYPEINFO.iter().position(|m| m.name == name);
        u8::try_from(at.expect(name)).expect(name)
    }

    /// One message of version 1.3 of the type `name` with `body`.
    fn message(name: &str, body: &[u8]) -> Vec<u8> {
        let length = u16::try_from(8 + body.len()).expect("short");
        let mut data = vec![4, msg_type(name)];
        data.extend(length.to_be_bytes());
        data.extend([0, 0, 0, 7]);
        data.extend(body);
        data
    }

    /// The output of a message after its header.
    fn body_with(name: &str, body: &[u8], vflag: u32) -> String {
        let data = message(name, body);
        let out = print_with(&data, u32::try_from(data.len()).expect("short"), vflag);
        let (_, rest) = out.split_once(", xid 0x00000007").expect("header");
        rest.to_string()
    }

    #[test]
    fn hello() {
        let elements = [0, 1, 0, 8, 0, 0, 0, 0x12, 0, 9, 0, 6, 1, 2];
        assert_eq!(
            body_with("HELLO", &elements, 1),
            "\n\t type VERSIONBITMAP, length 8, bitmap 0x00000012 (1.1, 1.4)\
             \n\t type unknown (0x0009), length 6"
        );
        assert_eq!(
            body_with("HELLO", &[0, 1, 0, 6, 0, 0x40], 1),
            "\n\t type VERSIONBITMAP, length 6 (bogus)"
        );
        assert_eq!(
            body_with("HELLO", &[0, 1, 0, 8, 0, 0, 0, 0xc1], 1),
            "\n\t type VERSIONBITMAP, length 8, bitmap 0x000000c1 (1.0) (bogus)"
        );
        assert_eq!(
            body_with("HELLO", &[0, 1, 0], 1),
            "\n\t [remaining length 3 < 4] (invalid)"
        );
        assert_eq!(
            body_with("HELLO", &[0, 1, 0, 3, 9], 1),
            "\n\t type VERSIONBITMAP, length 3 [bitmap length 3 < 4] (invalid)"
        );
        assert_eq!(
            body_with("HELLO", &[0, 1, 0, 9, 9], 1),
            "\n\t type VERSIONBITMAP, length 9 [bitmap length 9 > 5] (invalid)"
        );
        // Without -v the body is not printed.
        assert_eq!(body_with("HELLO", &[0, 1, 0, 9, 9], 0), "");
    }

    #[test]
    fn errors_and_experimenters() {
        assert_eq!(
            body_with("ERROR", &[0, 2, 0, 3, 0xaa], 1),
            "\n\t type BAD_ACTION, code BAD_EXP_TYPE\n\t data (1 octets)"
        );
        assert_eq!(
            body_with("ERROR", &[0, 2, 0, 3, 0xaa], 2),
            "\n\t type BAD_ACTION, code BAD_EXP_TYPE\n\t data (1 octets)\
             \n\t  0x0000:  aa                                       ."
        );
        assert_eq!(
            body_with("ERROR", &[0, 2, 0, 0x30], 1),
            "\n\t type BAD_ACTION, code invalid (0x0030)"
        );
        assert_eq!(
            body_with("ERROR", &[0xff, 0xff, 0, 1], 1),
            "\n\t type EXPERIMENTER, code invalid (0x0001)"
        );
        assert_eq!(
            body_with("ERROR", &[0, 0x20, 0, 1], 1),
            "\n\t type invalid (0x0020), code invalid (0x0001)"
        );
        assert_eq!(body_with("ERROR", &[0, 1, 0], 1), " (invalid)");
        assert_eq!(
            body_with("EXPERIMENTER", &[0xff, 0, 0, 2, 0, 0, 0, 5], 1),
            "\n\t experimenter 0xff000002 (NoviFlow), exp_type 0x00000005"
        );
    }

    #[test]
    fn switch_messages() {
        let mut features = vec![0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 1, 0, 0xfe, 1, 0, 0];
        features.extend([0, 0, 0x01, 0xef, 0, 0, 0, 0]);
        assert_eq!(
            body_with("FEATURES_REPLY", &features, 1),
            "\n\t dpid 0x000000000000002a, n_buffers 256, n_tables 254, auxiliary_id 1\
             \n\t capabilities 0x000001ef (FLOW_STATS, TABLE_STATS, PORT_STATS, GROUP_STATS, \
             IP_REASM, QUEUE_STATS, PORT_BLOCKED) (bogus)"
        );
        assert_eq!(
            body_with("SET_CONFIG", &[0, 2, 0xff, 0xe5], 1),
            "\n\t flags FRAG_REASM, miss_send_len MAX"
        );
        assert_eq!(
            body_with("GET_CONFIG_REPLY", &[0, 3, 0, 0x80], 1),
            "\n\t flags invalid (0x0003), miss_send_len 128"
        );
        assert_eq!(
            body_with("TABLE_MOD", &[0xff, 0, 0, 0, 0, 0, 0, 3], 1),
            "\n\t table_id ALL, config 0x00000003"
        );
        let role = [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        assert_eq!(
            body_with("ROLE_REQUEST", &role, 1),
            "\n\t role MASTER, generation_id 0x0000000000000009"
        );
        assert_eq!(
            body_with(
                "ROLE_REPLY",
                &[[0, 0, 0, 4].as_slice(), &role[4..]].concat(),
                1
            ),
            "\n\t role invalid (0x00000004), generation_id 0x0000000000000009"
        );
        let mut masks = Vec::new();
        for value in [0u32, 7, 1, 8, 4, 2] {
            masks.extend(value.to_be_bytes());
        }
        assert_eq!(
            body_with("SET_ASYNC", &masks, 1),
            "\n\t packet_in_mask[EM] 0x00000000\
             \n\t packet_in_mask[S] 0x00000007 (NO_MATCH, ACTION, INVALID_TTL)\
             \n\t port_status_mask[EM] 0x00000001 (ADD)\
             \n\t port_status_mask[S] 0x00000008 (bogus)\
             \n\t flow_removed_mask[EM] 0x00000004 (MODIFY)\
             \n\t flow_removed_mask[S] 0x00000002 (DELETE)"
        );
        assert_eq!(
            body_with(
                "QUEUE_GET_CONFIG_REQUEST",
                &[0xff, 0xff, 0xff, 0xfd, 0, 0, 0, 0],
                1
            ),
            "\n\t port CONTROLLER"
        );
    }

    #[test]
    fn ports() {
        let mut port = vec![0, 0, 0, 3, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0];
        port.extend(b"eth0\0\0\0\0\0\0\0\0\0\0\0\0");
        for value in [0x65u32, 4, 0x2840, 0, 0x1_0000, 0, 1_000_000, 10_000_000] {
            port.extend(value.to_be_bytes());
        }
        let status = [[1, 0, 0, 0, 0, 0, 0, 0].as_slice(), &port].concat();
        assert_eq!(
            body_with("PORT_STATUS", &status, 1),
            "\n\t reason DELETE\n\t  port_no 3, hw_addr 00:01:02:03:04:05, name 'eth0'"
        );
        assert_eq!(
            body_with("PORT_STATUS", &status, 2),
            "\n\t reason DELETE\n\t  port_no 3, hw_addr 00:01:02:03:04:05, name 'eth0'\
             \n\t   config 0x00000065 (PORT_DOWN, NO_RECV, NO_FWD, NO_PACKET_IN)\
             \n\t   state 0x00000004 (LIVE)\
             \n\t   curr 0x00002840 (10GB_FD, COPPER, AUTONEG)\
             \n\t   advertised 0x00000000\
             \n\t   supported 0x00010000 (bogus)\
             \n\t   peer 0x00000000\
             \n\t   curr_speed 1000000kbps\
             \n\t   max_speed 10000000kbps"
        );
        let unknown = [[9, 0, 0, 0, 0, 0, 0, 0].as_slice(), &port].concat();
        assert!(body_with("PORT_STATUS", &unknown, 1).starts_with("\n\t reason invalid (0x02x)\n"));
        let mut port_mod = vec![0xff, 0xff, 0xff, 0x00, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0];
        for value in [1u32, 0x10, 0x8000, 0] {
            port_mod.extend(value.to_be_bytes());
        }
        assert_eq!(
            body_with("PORT_MOD", &port_mod, 1),
            "\n\t port_no MAX, hw_addr 00:01:02:03:04:05\
             \n\t  config 0x00000001 (PORT_DOWN)\
             \n\t  mask 0x00000010 (bogus)\
             \n\t  advertise 0x00008000 (PAUSE_ASYM)"
        );
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let mut port = vec![1; 72];
        port[0] = 0;
        let bodies: [(&str, Vec<u8>); 12] = [
            ("HELLO", vec![0, 1, 0, 8, 0, 0, 0, 0x12, 0, 9, 0, 6, 1, 2]),
            ("ERROR", vec![0, 1, 0, 3, 0xaa, 0xbb]),
            ("ECHO_REQUEST", vec![1, 2, 3]),
            ("EXPERIMENTER", vec![0, 0, 0x23, 0x20, 0, 0, 0, 1, 2]),
            ("FEATURES_REPLY", vec![1; 24]),
            ("SET_CONFIG", vec![0, 1, 0, 2]),
            ("PORT_STATUS", port),
            ("PORT_MOD", vec![1; 32]),
            ("TABLE_MOD", vec![1; 8]),
            ("QUEUE_GET_CONFIG_REQUEST", vec![1; 8]),
            ("ROLE_REQUEST", vec![1; 16]),
            ("SET_ASYNC", vec![0xff; 24]),
        ];
        for (name, body) in bodies {
            let data = message(name, &body);
            let full = u32::try_from(data.len()).expect("short");
            for vflag in 0..3 {
                for cut in 0..=data.len() {
                    print_with(&data[..cut], full, vflag);
                    print_with(&data, u32::try_from(cut).expect("short"), vflag);
                }
                let mut damaged = data.clone();
                for at in 0..damaged.len() {
                    for byte in [0, 3, 0x7f, 0xff] {
                        damaged[at] = byte;
                        print_with(&damaged, full, vflag);
                        damaged[at] = data[at];
                    }
                }
            }
        }
    }
}
