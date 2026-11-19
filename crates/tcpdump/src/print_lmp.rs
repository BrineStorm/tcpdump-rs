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
// Support for LMP service discovery extensions (defined by OIF UNI 1.0)
// added by Manu Pathak (mapathak@cisco.com), May 2005
//
// specification: RFC 4204
//
// OIF UNI 1.0: https://web.archive.org/web/20160401194747/http://www.oiforum.com/public/documents/OIF-UNI-01.0.pdf

//! Link Management Protocol (RFC 4204) with the service discovery of OIF
//! UNI 1.0. print-lmp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::gmpls::{GMPLS_ENCODING_VALUES, GMPLS_SWITCH_CAP_VALUES};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{
    bittok2str_or, nd_print_invalid, print_unknown_data, printf_fixed, tok2str, tok2str_or_else,
};

/// The sizes of the structures of print-lmp.c.
struct Size;

impl Size {
    /// struct lmp_common_header.
    const COMMON_HEADER: u32 = 8;
    /// struct lmp_object_header.
    const OBJECT_HEADER: u32 = 4;
}

const LMP_VERSION: u16 = 1;

/// print-lmp.c, LMP_EXTRACT_VERSION.
fn lmp_extract_version(x: u16) -> u16 {
    (x & 0xf000) >> 12
}

/// print-lmp.c, lmp_header_flag_values.
const LMP_HEADER_FLAG_VALUES: &[(u8, &str)] =
    &[(0x01, "Control Channel Down"), (0x02, "LMP restart")];

/// print-lmp.c, lmp_obj_te_link_flag_values.
const LMP_OBJ_TE_LINK_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Fault Management Supported"),
    (0x02, "Link Verification Supported"),
];

/// print-lmp.c, lmp_obj_data_link_flag_values.
const LMP_OBJ_DATA_LINK_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Data Link Port"),
    (0x02, "Allocated for user traffic"),
    (0x04, "Failed link"),
];

/// print-lmp.c, lmp_obj_channel_status_values.
const LMP_OBJ_CHANNEL_STATUS_VALUES: &[(u32, &str)] = &[
    (1, "Signal Okay"),
    (2, "Signal Degraded"),
    (3, "Signal Fail"),
];

/// print-lmp.c, lmp_obj_begin_verify_flag_values.
const LMP_OBJ_BEGIN_VERIFY_FLAG_VALUES: &[(u16, &str)] =
    &[(0x0001, "Verify all links"), (0x0002, "Data link type")];

/// print-lmp.c, lmp_obj_begin_verify_error_values.
const LMP_OBJ_BEGIN_VERIFY_ERROR_VALUES: &[(u32, &str)] = &[
    (0x01, "Link Verification Procedure Not supported"),
    (0x02, "Unwilling to verify"),
    (0x04, "Unsupported verification transport mechanism"),
    (0x08, "Link-Id configuration error"),
    (0x10, "Unknown object c-type"),
];

/// print-lmp.c, lmp_obj_link_summary_error_values.
const LMP_OBJ_LINK_SUMMARY_ERROR_VALUES: &[(u32, &str)] = &[
    (0x01, "Unacceptable non-negotiable LINK-SUMMARY parameters"),
    (0x02, "Renegotiate LINK-SUMMARY parameters"),
    (0x04, "Invalid TE-LINK Object"),
    (0x08, "Invalid DATA-LINK Object"),
    (0x10, "Unknown TE-LINK Object c-type"),
    (0x20, "Unknown DATA-LINK Object c-type"),
];

/// print-lmp.c, lmp_obj_service_config_sp_flag_values.
const LMP_OBJ_SERVICE_CONFIG_SP_FLAG_VALUES: &[(u8, &str)] =
    &[(0x01, "RSVP Supported"), (0x02, "LDP Supported")];

/// print-lmp.c, lmp_obj_service_config_cpsa_tp_flag_values.
const LMP_OBJ_SERVICE_CONFIG_CPSA_TP_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Path/VC Overhead Transparency Supported"),
    (0x02, "Line/MS Overhead Transparency Supported"),
    (0x04, "Section/RS Overhead Transparency Supported"),
];

/// print-lmp.c, lmp_obj_service_config_cpsa_cct_flag_values.
const LMP_OBJ_SERVICE_CONFIG_CPSA_CCT_FLAG_VALUES: &[(u8, &str)] =
    &[(0x01, "Contiguous Concatenation Types Supported")];

/// print-lmp.c, lmp_obj_service_config_nsa_transparency_flag_values.
const LMP_OBJ_SERVICE_CONFIG_NSA_TRANSPARENCY_FLAG_VALUES: &[(u32, &str)] = &[
    (0x01, "Standard SOH/RSOH Transparency Supported"),
    (0x02, "Standard LOH/MSOH Transparency Supported"),
];

/// print-lmp.c, lmp_obj_service_config_nsa_tcm_flag_values.
const LMP_OBJ_SERVICE_CONFIG_NSA_TCM_FLAG_VALUES: &[(u8, &str)] =
    &[(0x01, "Transparent Tandem Connection Monitoring Supported")];

/// print-lmp.c, lmp_obj_service_config_nsa_network_diversity_flag_values.
const LMP_OBJ_SERVICE_CONFIG_NSA_NETWORK_DIVERSITY_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Node Diversity Supported"),
    (0x02, "Link Diversity Supported"),
    (0x04, "SRLG Diversity Supported"),
];

const LMP_MSGTYPE_CONFIG: u8 = 1;
const LMP_MSGTYPE_CONFIG_ACK: u8 = 2;
const LMP_MSGTYPE_CONFIG_NACK: u8 = 3;
const LMP_MSGTYPE_HELLO: u8 = 4;
const LMP_MSGTYPE_VERIFY_BEGIN: u8 = 5;
const LMP_MSGTYPE_VERIFY_BEGIN_ACK: u8 = 6;
const LMP_MSGTYPE_VERIFY_BEGIN_NACK: u8 = 7;
const LMP_MSGTYPE_VERIFY_END: u8 = 8;
const LMP_MSGTYPE_VERIFY_END_ACK: u8 = 9;
const LMP_MSGTYPE_TEST: u8 = 10;
const LMP_MSGTYPE_TEST_STATUS_SUCCESS: u8 = 11;
const LMP_MSGTYPE_TEST_STATUS_FAILURE: u8 = 12;
const LMP_MSGTYPE_TEST_STATUS_ACK: u8 = 13;
const LMP_MSGTYPE_LINK_SUMMARY: u8 = 14;
const LMP_MSGTYPE_LINK_SUMMARY_ACK: u8 = 15;
const LMP_MSGTYPE_LINK_SUMMARY_NACK: u8 = 16;
const LMP_MSGTYPE_CHANNEL_STATUS: u8 = 17;
const LMP_MSGTYPE_CHANNEL_STATUS_ACK: u8 = 18;
const LMP_MSGTYPE_CHANNEL_STATUS_REQ: u8 = 19;
const LMP_MSGTYPE_CHANNEL_STATUS_RESP: u8 = 20;
// The service discovery message types of UNI 1.0.
const LMP_MSGTYPE_SERVICE_CONFIG: u8 = 50;
const LMP_MSGTYPE_SERVICE_CONFIG_ACK: u8 = 51;
const LMP_MSGTYPE_SERVICE_CONFIG_NACK: u8 = 52;

/// print-lmp.c, lmp_msg_type_values.
const LMP_MSG_TYPE_VALUES: &[(u8, &str)] = &[
    (LMP_MSGTYPE_CONFIG, "Config"),
    (LMP_MSGTYPE_CONFIG_ACK, "Config ACK"),
    (LMP_MSGTYPE_CONFIG_NACK, "Config NACK"),
    (LMP_MSGTYPE_HELLO, "Hello"),
    (LMP_MSGTYPE_VERIFY_BEGIN, "Begin Verify"),
    (LMP_MSGTYPE_VERIFY_BEGIN_ACK, "Begin Verify ACK"),
    (LMP_MSGTYPE_VERIFY_BEGIN_NACK, "Begin Verify NACK"),
    (LMP_MSGTYPE_VERIFY_END, "End Verify"),
    (LMP_MSGTYPE_VERIFY_END_ACK, "End Verify ACK"),
    (LMP_MSGTYPE_TEST, "Test"),
    (LMP_MSGTYPE_TEST_STATUS_SUCCESS, "Test Status Success"),
    (LMP_MSGTYPE_TEST_STATUS_FAILURE, "Test Status Failure"),
    (LMP_MSGTYPE_TEST_STATUS_ACK, "Test Status ACK"),
    (LMP_MSGTYPE_LINK_SUMMARY, "Link Summary"),
    (LMP_MSGTYPE_LINK_SUMMARY_ACK, "Link Summary ACK"),
    (LMP_MSGTYPE_LINK_SUMMARY_NACK, "Link Summary NACK"),
    (LMP_MSGTYPE_CHANNEL_STATUS, "Channel Status"),
    (LMP_MSGTYPE_CHANNEL_STATUS_ACK, "Channel Status ACK"),
    (LMP_MSGTYPE_CHANNEL_STATUS_REQ, "Channel Status Request"),
    (LMP_MSGTYPE_CHANNEL_STATUS_RESP, "Channel Status Response"),
    (LMP_MSGTYPE_SERVICE_CONFIG, "Service Config"),
    (LMP_MSGTYPE_SERVICE_CONFIG_ACK, "Service Config ACK"),
    (LMP_MSGTYPE_SERVICE_CONFIG_NACK, "Service Config NACK"),
];

const LMP_OBJ_CC_ID: u8 = 1;
const LMP_OBJ_NODE_ID: u8 = 2;
const LMP_OBJ_LINK_ID: u8 = 3;
const LMP_OBJ_INTERFACE_ID: u8 = 4;
const LMP_OBJ_MESSAGE_ID: u8 = 5;
const LMP_OBJ_CONFIG: u8 = 6;
const LMP_OBJ_HELLO: u8 = 7;
const LMP_OBJ_VERIFY_BEGIN: u8 = 8;
const LMP_OBJ_VERIFY_BEGIN_ACK: u8 = 9;
const LMP_OBJ_VERIFY_ID: u8 = 10;
const LMP_OBJ_TE_LINK: u8 = 11;
const LMP_OBJ_DATA_LINK: u8 = 12;
const LMP_OBJ_CHANNEL_STATUS: u8 = 13;
const LMP_OBJ_CHANNEL_STATUS_REQ: u8 = 14;
const LMP_OBJ_ERROR_CODE: u8 = 20;
// Defined in UNI 1.0.
const LMP_OBJ_SERVICE_CONFIG: u8 = 51;

/// print-lmp.c, lmp_obj_values.
const LMP_OBJ_VALUES: &[(u8, &str)] = &[
    (LMP_OBJ_CC_ID, "Control Channel ID"),
    (LMP_OBJ_NODE_ID, "Node ID"),
    (LMP_OBJ_LINK_ID, "Link ID"),
    (LMP_OBJ_INTERFACE_ID, "Interface ID"),
    (LMP_OBJ_MESSAGE_ID, "Message ID"),
    (LMP_OBJ_CONFIG, "Configuration"),
    (LMP_OBJ_HELLO, "Hello"),
    (LMP_OBJ_VERIFY_BEGIN, "Verify Begin"),
    (LMP_OBJ_VERIFY_BEGIN_ACK, "Verify Begin ACK"),
    (LMP_OBJ_VERIFY_ID, "Verify ID"),
    (LMP_OBJ_TE_LINK, "TE Link"),
    (LMP_OBJ_DATA_LINK, "Data Link"),
    (LMP_OBJ_CHANNEL_STATUS, "Channel Status"),
    (LMP_OBJ_CHANNEL_STATUS_REQ, "Channel Status Request"),
    (LMP_OBJ_ERROR_CODE, "Error Code"),
    (LMP_OBJ_SERVICE_CONFIG, "Service Config"),
];

const INT_SWITCHING_TYPE_SUBOBJ: u8 = 1;
const WAVELENGTH_SUBOBJ: u8 = 2;

/// print-lmp.c, lmp_data_link_subobj.
const LMP_DATA_LINK_SUBOBJ: &[(u8, &str)] = &[
    (INT_SWITCHING_TYPE_SUBOBJ, "Interface Switching Type"),
    (WAVELENGTH_SUBOBJ, "Wavelength"),
];

const LMP_CTYPE_IPV4: u8 = 1;
const LMP_CTYPE_IPV6: u8 = 2;

const LMP_CTYPE_LOC: u8 = 1;
const LMP_CTYPE_RMT: u8 = 2;
const LMP_CTYPE_UNMD: u8 = 3;

const LMP_CTYPE_IPV4_LOC: u8 = 1;
const LMP_CTYPE_IPV4_RMT: u8 = 2;
const LMP_CTYPE_IPV6_LOC: u8 = 3;
const LMP_CTYPE_IPV6_RMT: u8 = 4;
const LMP_CTYPE_UNMD_LOC: u8 = 5;
const LMP_CTYPE_UNMD_RMT: u8 = 6;

const LMP_CTYPE_1: u8 = 1;
const LMP_CTYPE_2: u8 = 2;

const LMP_CTYPE_HELLO_CONFIG: u8 = 1;
const LMP_CTYPE_HELLO: u8 = 1;

const LMP_CTYPE_BEGIN_VERIFY_ERROR: u8 = 1;
const LMP_CTYPE_LINK_SUMMARY_ERROR: u8 = 2;

// The C-types of the service config object.
const LMP_CTYPE_SERVICE_CONFIG_SP: u8 = 1;
const LMP_CTYPE_SERVICE_CONFIG_CPSA: u8 = 2;
const LMP_CTYPE_SERVICE_CONFIG_TRANSPARENCY_TCM: u8 = 3;
const LMP_CTYPE_SERVICE_CONFIG_NETWORK_DIVERSITY: u8 = 4;

// The link types of the client port service attributes, UNI 1.0 section
// 9.4.2.
const LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_SDH: u8 = 5;
const LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_SONET: u8 = 6;

/// The key of a C-type in `LMP_CTYPE_VALUES`. C-types are unique only
/// within their object class.
const fn ctype_key(class: u8, ctype: u8) -> u16 {
    256 * class as u16 + ctype as u16
}

/// print-lmp.c, lmp_ctype_values.
const LMP_CTYPE_VALUES: &[(u16, &str)] = &[
    (ctype_key(LMP_OBJ_CC_ID, LMP_CTYPE_LOC), "Local"),
    (ctype_key(LMP_OBJ_CC_ID, LMP_CTYPE_RMT), "Remote"),
    (ctype_key(LMP_OBJ_NODE_ID, LMP_CTYPE_LOC), "Local"),
    (ctype_key(LMP_OBJ_NODE_ID, LMP_CTYPE_RMT), "Remote"),
    (ctype_key(LMP_OBJ_LINK_ID, LMP_CTYPE_IPV4_LOC), "IPv4 Local"),
    (
        ctype_key(LMP_OBJ_LINK_ID, LMP_CTYPE_IPV4_RMT),
        "IPv4 Remote",
    ),
    (ctype_key(LMP_OBJ_LINK_ID, LMP_CTYPE_IPV6_LOC), "IPv6 Local"),
    (
        ctype_key(LMP_OBJ_LINK_ID, LMP_CTYPE_IPV6_RMT),
        "IPv6 Remote",
    ),
    (
        ctype_key(LMP_OBJ_LINK_ID, LMP_CTYPE_UNMD_LOC),
        "Unnumbered Local",
    ),
    (
        ctype_key(LMP_OBJ_LINK_ID, LMP_CTYPE_UNMD_RMT),
        "Unnumbered Remote",
    ),
    (
        ctype_key(LMP_OBJ_INTERFACE_ID, LMP_CTYPE_IPV4_LOC),
        "IPv4 Local",
    ),
    (
        ctype_key(LMP_OBJ_INTERFACE_ID, LMP_CTYPE_IPV4_RMT),
        "IPv4 Remote",
    ),
    (
        ctype_key(LMP_OBJ_INTERFACE_ID, LMP_CTYPE_IPV6_LOC),
        "IPv6 Local",
    ),
    (
        ctype_key(LMP_OBJ_INTERFACE_ID, LMP_CTYPE_IPV6_RMT),
        "IPv6 Remote",
    ),
    (
        ctype_key(LMP_OBJ_INTERFACE_ID, LMP_CTYPE_UNMD_LOC),
        "Unnumbered Local",
    ),
    (
        ctype_key(LMP_OBJ_INTERFACE_ID, LMP_CTYPE_UNMD_RMT),
        "Unnumbered Remote",
    ),
    (ctype_key(LMP_OBJ_MESSAGE_ID, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_MESSAGE_ID, LMP_CTYPE_2), "2"),
    (ctype_key(LMP_OBJ_CONFIG, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_HELLO, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_VERIFY_BEGIN, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_VERIFY_BEGIN_ACK, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_VERIFY_ID, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_TE_LINK, LMP_CTYPE_IPV4), "IPv4"),
    (ctype_key(LMP_OBJ_TE_LINK, LMP_CTYPE_IPV6), "IPv6"),
    (ctype_key(LMP_OBJ_TE_LINK, LMP_CTYPE_UNMD), "Unnumbered"),
    (ctype_key(LMP_OBJ_DATA_LINK, LMP_CTYPE_IPV4), "IPv4"),
    (ctype_key(LMP_OBJ_DATA_LINK, LMP_CTYPE_IPV6), "IPv6"),
    (ctype_key(LMP_OBJ_DATA_LINK, LMP_CTYPE_UNMD), "Unnumbered"),
    (ctype_key(LMP_OBJ_CHANNEL_STATUS, LMP_CTYPE_IPV4), "IPv4"),
    (ctype_key(LMP_OBJ_CHANNEL_STATUS, LMP_CTYPE_IPV6), "IPv6"),
    (
        ctype_key(LMP_OBJ_CHANNEL_STATUS, LMP_CTYPE_UNMD),
        "Unnumbered",
    ),
    (
        ctype_key(LMP_OBJ_CHANNEL_STATUS_REQ, LMP_CTYPE_IPV4),
        "IPv4",
    ),
    (
        ctype_key(LMP_OBJ_CHANNEL_STATUS_REQ, LMP_CTYPE_IPV6),
        "IPv6",
    ),
    (
        ctype_key(LMP_OBJ_CHANNEL_STATUS_REQ, LMP_CTYPE_UNMD),
        "Unnumbered",
    ),
    (ctype_key(LMP_OBJ_ERROR_CODE, LMP_CTYPE_1), "1"),
    (ctype_key(LMP_OBJ_ERROR_CODE, LMP_CTYPE_2), "2"),
    (
        ctype_key(LMP_OBJ_SERVICE_CONFIG, LMP_CTYPE_SERVICE_CONFIG_SP),
        "1",
    ),
    (
        ctype_key(LMP_OBJ_SERVICE_CONFIG, LMP_CTYPE_SERVICE_CONFIG_CPSA),
        "2",
    ),
    (
        ctype_key(
            LMP_OBJ_SERVICE_CONFIG,
            LMP_CTYPE_SERVICE_CONFIG_TRANSPARENCY_TCM,
        ),
        "3",
    ),
    (
        ctype_key(
            LMP_OBJ_SERVICE_CONFIG,
            LMP_CTYPE_SERVICE_CONFIG_NETWORK_DIVERSITY,
        ),
        "4",
    ),
];

/// gmpls.c, lmp_sd_service_config_cpsa_link_type_values.
const LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_VALUES: &[(u8, &str)] =
    &[(5, "SDH ITU-T G.707"), (6, "SONET ANSI T1.105")];

/// gmpls.c, lmp_sd_service_config_cpsa_signal_type_sdh_values.
const LMP_SD_SERVICE_CONFIG_CPSA_SIGNAL_TYPE_SDH_VALUES: &[(u8, &str)] = &[
    (5, "VC-3"),
    (6, "VC-4"),
    (7, "STM-0"),
    (8, "STM-1"),
    (9, "STM-4"),
    (10, "STM-16"),
    (11, "STM-64"),
    (12, "STM-256"),
];

/// gmpls.c, lmp_sd_service_config_cpsa_signal_type_sonet_values.
const LMP_SD_SERVICE_CONFIG_CPSA_SIGNAL_TYPE_SONET_VALUES: &[(u8, &str)] = &[
    (5, "STS-1 SPE"),
    (6, "STS-3c SPE"),
    (7, "STS-1"),
    (8, "STM-3"),
    (9, "STM-12"),
    (10, "STM-48"),
    (11, "STM-192"),
    (12, "STM-768"),
];

/// A bandwidth in bytes per second, an IEEE single precision field, as
/// megabits per second. `bw.f*8/1000000` in print-lmp.c computes in single
/// precision, and the result depends on it.
fn mbps(bits: u32) -> String {
    printf_fixed(f64::from(f32::from_bits(bits) * 8.0 / 1_000_000.0), 3)
}

/// Prints " (not correct for object)" when the length of an object is
/// wrong, and tells whether it is right.
fn length_ok(ndo: &mut Netdissect, ok: bool) -> Result<bool, Stop> {
    if !ok {
        nd_print!(ndo, " (not correct for object)")?;
    }
    Ok(ok)
}

/// Prints the subobjects of a data link object after the fixed part at
/// `offset`. Returns true for an unknown subobject, which ends the loop
/// and asks for a hex dump. print-lmp.c, lmp_print_data_link_subobjs.
fn lmp_print_data_link_subobjs(
    ndo: &mut Netdissect,
    p: &[u8],
    obj_tptr: usize,
    mut total_subobj_len: u32,
    offset: usize,
) -> Result<bool, Stop> {
    let mut hexdump = false;
    let mut at = obj_tptr + offset;
    while total_subobj_len > 0 && !hexdump {
        let subobj_type = get_u8(p, at)?;
        let subobj_len = get_u8(p, at + 1)?;
        nd_print!(
            ndo,
            "\n\t    Subobject, Type: {} ({subobj_type}), Length: {subobj_len}",
            tok2str(LMP_DATA_LINK_SUBOBJ, subobj_type).unwrap_or("Unknown")
        )?;
        if subobj_len < 4 {
            nd_print!(ndo, " (too short)")?;
            break;
        }
        if subobj_len % 4 != 0 {
            nd_print!(ndo, " (not a multiple of 4)")?;
            break;
        }
        if total_subobj_len < u32::from(subobj_len) {
            nd_print!(ndo, " (goes past the end of the object)")?;
            break;
        }
        match subobj_type {
            INT_SWITCHING_TYPE_SUBOBJ => {
                let switching = get_u8(p, at + 2)?;
                nd_print!(
                    ndo,
                    "\n\t      Switching Type: {} ({switching})",
                    tok2str(GMPLS_SWITCH_CAP_VALUES, switching).unwrap_or("Unknown")
                )?;
                let encoding = get_u8(p, at + 3)?;
                nd_print!(
                    ndo,
                    "\n\t      Encoding Type: {} ({encoding})",
                    tok2str(GMPLS_ENCODING_VALUES, encoding).unwrap_or("Unknown")
                )?;
                let min = get_be_u32(p, at + 4)?;
                nd_print!(
                    ndo,
                    "\n\t      Min Reservable Bandwidth: {} Mbps",
                    mbps(min)
                )?;
                let max = get_be_u32(p, at + 8)?;
                nd_print!(
                    ndo,
                    "\n\t      Max Reservable Bandwidth: {} Mbps",
                    mbps(max)
                )?;
            }
            WAVELENGTH_SUBOBJ => {
                nd_print!(ndo, "\n\t      Wavelength: {}", get_be_u32(p, at + 4)?)?;
            }
            // An unknown subobject ends the loop.
            _ => hexdump = true,
        }
        total_subobj_len -= u32::from(subobj_len);
        at += usize::from(subobj_len);
    }
    Ok(hexdump)
}

/// Prints `label` with the IPv4 address at `at` and the address as a
/// number.
fn ipv4_id_print(ndo: &mut Netdissect, p: &[u8], at: usize, label: &str) -> PrintResult {
    let addr = get_ipaddr_string(ndo, p, at)?;
    nd_print!(ndo, "{label}{addr} (0x{:08x})", get_be_u32(p, at)?)
}

/// Prints `label` with the IPv6 address at `at` and its first four bytes
/// as a number.
fn ipv6_id_print(ndo: &mut Netdissect, p: &[u8], at: usize, label: &str) -> PrintResult {
    let addr = get_ip6addr_string(ndo, p, at)?;
    nd_print!(ndo, "{label}{addr} (0x{:08x})", get_be_u32(p, at)?)
}

/// Prints `label` with the number at `at` in decimal and in hexadecimal.
fn unnumbered_id_print(ndo: &mut Netdissect, p: &[u8], at: usize, label: &str) -> PrintResult {
    let id = get_be_u32(p, at)?;
    nd_print!(ndo, "{label}{id} (0x{id:08x})")
}

/// Prints the word of a channel status object after an interface ID.
fn channel_status_print(ndo: &mut Netdissect, p: &[u8], at: usize) -> PrintResult {
    let word = get_be_u32(p, at)?;
    let active = word >> 31;
    nd_print!(
        ndo,
        "\n\t\t    Active: {} ({active})",
        if active != 0 {
            "Allocated"
        } else {
            "Non-allocated"
        }
    )?;
    let direction = (word >> 30) & 0x1;
    nd_print!(
        ndo,
        "\n\t\t    Direction: {} ({direction})",
        if direction != 0 {
            "Transmit"
        } else {
            "Receive"
        }
    )?;
    let status = word & 0x3FF_FFFF;
    nd_print!(
        ndo,
        "\n\t\t    Channel Status: {} ({status})",
        tok2str(LMP_OBJ_CHANNEL_STATUS_VALUES, status).unwrap_or("Unknown")
    )
}

/// Prints the flags of a TE link or data link object.
fn link_flags_print(ndo: &mut Netdissect, table: &[(u8, &str)], flags: u8) -> PrintResult {
    nd_print!(
        ndo,
        "\n\t    Flags: [{}]",
        bittok2str_or(table, flags.into(), "none")
    )
}

/// Prints the content of an object of `class` with the C-type `ctype` at
/// `obj` in `p`, `obj_tlen` bytes long. Returns true where the original
/// asks for a hex dump. The switch in print-lmp.c, lmp_print.
fn object_print(
    ndo: &mut Netdissect,
    p: &[u8],
    obj: usize,
    obj_tlen: u32,
    class: u8,
    ctype: u8,
) -> Result<bool, Stop> {
    let mut hexdump = false;
    match class {
        LMP_OBJ_CC_ID => match ctype {
            LMP_CTYPE_LOC | LMP_CTYPE_RMT => {
                if length_ok(ndo, obj_tlen == 4)? {
                    unnumbered_id_print(ndo, p, obj, "\n\t    Control Channel ID: ")?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_LINK_ID | LMP_OBJ_INTERFACE_ID => match ctype {
            LMP_CTYPE_IPV4_LOC | LMP_CTYPE_IPV4_RMT => {
                if length_ok(ndo, obj_tlen == 4)? {
                    ipv4_id_print(ndo, p, obj, "\n\t    IPv4 Link ID: ")?;
                }
            }
            LMP_CTYPE_IPV6_LOC | LMP_CTYPE_IPV6_RMT => {
                if length_ok(ndo, obj_tlen == 16)? {
                    ipv6_id_print(ndo, p, obj, "\n\t    IPv6 Link ID: ")?;
                }
            }
            LMP_CTYPE_UNMD_LOC | LMP_CTYPE_UNMD_RMT => {
                if length_ok(ndo, obj_tlen == 4)? {
                    unnumbered_id_print(ndo, p, obj, "\n\t    Link ID: ")?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_MESSAGE_ID => match ctype {
            LMP_CTYPE_1 => {
                if length_ok(ndo, obj_tlen == 4)? {
                    unnumbered_id_print(ndo, p, obj, "\n\t    Message ID: ")?;
                }
            }
            LMP_CTYPE_2 => {
                if length_ok(ndo, obj_tlen == 4)? {
                    unnumbered_id_print(ndo, p, obj, "\n\t    Message ID Ack: ")?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_NODE_ID => match ctype {
            LMP_CTYPE_LOC | LMP_CTYPE_RMT => {
                if length_ok(ndo, obj_tlen == 4)? {
                    ipv4_id_print(ndo, p, obj, "\n\t    Node ID: ")?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_CONFIG => match ctype {
            LMP_CTYPE_HELLO_CONFIG => {
                if length_ok(ndo, obj_tlen == 4)? {
                    nd_print!(
                        ndo,
                        "\n\t    Hello Interval: {}\n\t    Hello Dead Interval: {}",
                        get_be_u16(p, obj)?,
                        get_be_u16(p, obj + 2)?
                    )?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_HELLO => match ctype {
            LMP_CTYPE_HELLO => {
                if length_ok(ndo, obj_tlen == 8)? {
                    nd_print!(
                        ndo,
                        "\n\t    Tx Seq: {}, Rx Seq: {}",
                        get_be_u32(p, obj)?,
                        get_be_u32(p, obj + 4)?
                    )?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_TE_LINK => {
            let (size, remote) = match ctype {
                LMP_CTYPE_IPV4 | LMP_CTYPE_UNMD => (12, 8),
                LMP_CTYPE_IPV6 => (36, 20),
                _ => return Ok(true),
            };
            if length_ok(ndo, obj_tlen == size)? {
                link_flags_print(ndo, LMP_OBJ_TE_LINK_FLAG_VALUES, get_u8(p, obj)?)?;
                id_pair_print(ndo, p, obj, remote, ctype, "Link-ID")?;
            }
        }
        LMP_OBJ_DATA_LINK => {
            let (size, remote) = match ctype {
                LMP_CTYPE_IPV4 | LMP_CTYPE_UNMD => (12, 8),
                LMP_CTYPE_IPV6 => (36, 20),
                _ => return Ok(true),
            };
            if length_ok(ndo, obj_tlen >= size)? {
                link_flags_print(ndo, LMP_OBJ_DATA_LINK_FLAG_VALUES, get_u8(p, obj)?)?;
                id_pair_print(ndo, p, obj, remote, ctype, "Interface ID")?;
                if lmp_print_data_link_subobjs(ndo, p, obj, obj_tlen - size, size as usize)? {
                    hexdump = true;
                }
            }
        }
        LMP_OBJ_VERIFY_BEGIN => match ctype {
            LMP_CTYPE_1 => {
                if length_ok(ndo, obj_tlen == 20)? {
                    verify_begin_print(ndo, p, obj)?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_VERIFY_BEGIN_ACK => match ctype {
            LMP_CTYPE_1 => {
                if length_ok(ndo, obj_tlen == 4)? {
                    nd_print!(
                        ndo,
                        "\n\t    Verify Dead Interval: {}\n\t    Verify Transport Response: {}",
                        get_be_u16(p, obj)?,
                        get_be_u16(p, obj + 2)?
                    )?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_VERIFY_ID => match ctype {
            LMP_CTYPE_1 => {
                if length_ok(ndo, obj_tlen == 4)? {
                    nd_print!(ndo, "\n\t    Verify ID: {}", get_be_u32(p, obj)?)?;
                }
            }
            _ => hexdump = true,
        },
        LMP_OBJ_CHANNEL_STATUS => {
            // Pairs of an interface ID and a channel status word.
            let id_len = match ctype {
                LMP_CTYPE_IPV4 | LMP_CTYPE_UNMD => 4,
                LMP_CTYPE_IPV6 => 16,
                _ => return Ok(true),
            };
            let mut offset = 0;
            while offset + id_len + 4 <= obj_tlen {
                let at = obj + offset as usize;
                interface_id_print(ndo, p, at, ctype)?;
                channel_status_print(ndo, p, at + id_len as usize)?;
                offset += id_len + 4;
            }
        }
        LMP_OBJ_CHANNEL_STATUS_REQ => {
            let id_len = match ctype {
                LMP_CTYPE_IPV4 | LMP_CTYPE_UNMD => 4,
                LMP_CTYPE_IPV6 => 16,
                _ => return Ok(true),
            };
            let mut offset = 0;
            while offset + id_len <= obj_tlen {
                interface_id_print(ndo, p, obj + offset as usize, ctype)?;
                offset += id_len;
            }
        }
        LMP_OBJ_ERROR_CODE => {
            let table = match ctype {
                LMP_CTYPE_BEGIN_VERIFY_ERROR => LMP_OBJ_BEGIN_VERIFY_ERROR_VALUES,
                LMP_CTYPE_LINK_SUMMARY_ERROR => LMP_OBJ_LINK_SUMMARY_ERROR_VALUES,
                _ => return Ok(true),
            };
            if length_ok(ndo, obj_tlen == 4)? {
                let code = get_be_u32(p, obj)?;
                nd_print!(
                    ndo,
                    "\n\t    Error Code: {}",
                    bittok2str_or(table, code, "none")
                )?;
            }
        }
        LMP_OBJ_SERVICE_CONFIG => hexdump = service_config_print(ndo, p, obj, obj_tlen, ctype)?,
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, p, obj, "\n\t    ", obj_tlen)?;
            }
        }
    }
    Ok(hexdump)
}

/// Prints the local and the remote ID of a TE link or data link object,
/// with the remote one at `remote`. `what` names the IDs.
fn id_pair_print(
    ndo: &mut Netdissect,
    p: &[u8],
    obj: usize,
    remote: usize,
    ctype: u8,
    what: &str,
) -> PrintResult {
    let local_label = format!("\n\t    Local {what}: ");
    let remote_label = format!("\n\t    Remote {what}: ");
    match ctype {
        LMP_CTYPE_IPV4 => {
            ipv4_id_print(ndo, p, obj + 4, &local_label)?;
            ipv4_id_print(ndo, p, obj + remote, &remote_label)
        }
        LMP_CTYPE_IPV6 => {
            ipv6_id_print(ndo, p, obj + 4, &local_label)?;
            ipv6_id_print(ndo, p, obj + remote, &remote_label)
        }
        _ => {
            unnumbered_id_print(ndo, p, obj + 4, &local_label)?;
            unnumbered_id_print(ndo, p, obj + remote, &remote_label)
        }
    }
}

/// Prints an interface ID of a channel status object of the C-type
/// `ctype`.
fn interface_id_print(ndo: &mut Netdissect, p: &[u8], at: usize, ctype: u8) -> PrintResult {
    const LABEL: &str = "\n\t    Interface ID: ";
    match ctype {
        LMP_CTYPE_IPV4 => ipv4_id_print(ndo, p, at, LABEL),
        LMP_CTYPE_IPV6 => ipv6_id_print(ndo, p, at, LABEL),
        _ => unnumbered_id_print(ndo, p, at, LABEL),
    }
}

/// Prints a verify begin object of 20 bytes.
fn verify_begin_print(ndo: &mut Netdissect, p: &[u8], obj: usize) -> PrintResult {
    let flags = get_be_u16(p, obj)?;
    nd_print!(
        ndo,
        "\n\t    Flags: {}",
        bittok2str_or(LMP_OBJ_BEGIN_VERIFY_FLAG_VALUES, flags.into(), "none")
    )?;
    nd_print!(ndo, "\n\t    Verify Interval: {}", get_be_u16(p, obj + 2)?)?;
    nd_print!(ndo, "\n\t    Data links: {}", get_be_u32(p, obj + 4)?)?;
    let encoding = get_u8(p, obj + 8)?;
    nd_print!(
        ndo,
        "\n\t    Encoding type: {}",
        tok2str(GMPLS_ENCODING_VALUES, encoding).unwrap_or("Unknown")
    )?;
    let mechanism = get_be_u16(p, obj + 10)?;
    // The original tests the bits of the decimal 8000, the RFC means the
    // top bit.
    nd_print!(
        ndo,
        "\n\t    Verify Transport Mechanism: {mechanism} (0x{mechanism:x}){}",
        if mechanism & 8000 != 0 {
            " (Payload test messages capable)"
        } else {
            ""
        }
    )?;
    nd_print!(
        ndo,
        "\n\t    Transmission Rate: {} Mbps",
        mbps(get_be_u32(p, obj + 12)?)
    )?;
    nd_print!(ndo, "\n\t    Wavelength: {}", get_be_u32(p, obj + 16)?)
}

/// Prints a service config object of UNI 1.0. Returns true for an unknown
/// C-type.
fn service_config_print(
    ndo: &mut Netdissect,
    p: &[u8],
    obj: usize,
    obj_tlen: u32,
    ctype: u8,
) -> Result<bool, Stop> {
    match ctype {
        LMP_CTYPE_SERVICE_CONFIG_SP => {
            if length_ok(ndo, obj_tlen == 4)? {
                let flags = get_u8(p, obj)?;
                nd_print!(
                    ndo,
                    "\n\t Flags: {}",
                    bittok2str_or(LMP_OBJ_SERVICE_CONFIG_SP_FLAG_VALUES, flags.into(), "none")
                )?;
                nd_print!(ndo, "\n\t  UNI Version: {}", get_u8(p, obj + 1)?)?;
            }
        }
        LMP_CTYPE_SERVICE_CONFIG_CPSA => {
            if length_ok(ndo, obj_tlen == 16)? {
                cpsa_print(ndo, p, obj)?;
            }
        }
        LMP_CTYPE_SERVICE_CONFIG_TRANSPARENCY_TCM => {
            if length_ok(ndo, obj_tlen == 8)? {
                let transparency = get_be_u32(p, obj)?;
                nd_print!(
                    ndo,
                    "\n\t Transparency Flags: {}",
                    bittok2str_or(
                        LMP_OBJ_SERVICE_CONFIG_NSA_TRANSPARENCY_FLAG_VALUES,
                        transparency,
                        "none"
                    )
                )?;
                let tcm = get_u8(p, obj + 7)?;
                nd_print!(
                    ndo,
                    "\n\t TCM Monitoring Flags: {}",
                    bittok2str_or(
                        LMP_OBJ_SERVICE_CONFIG_NSA_TCM_FLAG_VALUES,
                        tcm.into(),
                        "none"
                    )
                )?;
            }
        }
        LMP_CTYPE_SERVICE_CONFIG_NETWORK_DIVERSITY => {
            if length_ok(ndo, obj_tlen == 4)? {
                let flags = get_u8(p, obj + 3)?;
                nd_print!(
                    ndo,
                    "\n\t Diversity: Flags: {}",
                    bittok2str_or(
                        LMP_OBJ_SERVICE_CONFIG_NSA_NETWORK_DIVERSITY_FLAG_VALUES,
                        flags.into(),
                        "none"
                    )
                )?;
            }
        }
        _ => return Ok(true),
    }
    Ok(false)
}

/// Prints the client port service attributes, 16 bytes.
fn cpsa_print(ndo: &mut Netdissect, p: &[u8], obj: usize) -> PrintResult {
    let link_type = get_u8(p, obj)?;
    nd_print!(
        ndo,
        "\n\t Link Type: {} ({link_type})",
        tok2str(LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_VALUES, link_type).unwrap_or("Unknown")
    )?;
    let signals = match link_type {
        LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_SDH => {
            Some(LMP_SD_SERVICE_CONFIG_CPSA_SIGNAL_TYPE_SDH_VALUES)
        }
        LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_SONET => {
            Some(LMP_SD_SERVICE_CONFIG_CPSA_SIGNAL_TYPE_SONET_VALUES)
        }
        _ => None,
    };
    if let Some(table) = signals {
        let signal = get_u8(p, obj + 1)?;
        nd_print!(
            ndo,
            "\n\t Signal Type: {} ({signal})",
            tok2str(table, signal).unwrap_or("Unknown")
        )?;
    }
    let transparency = get_u8(p, obj + 2)?;
    nd_print!(
        ndo,
        "\n\t Transparency: {}",
        bittok2str_or(
            LMP_OBJ_SERVICE_CONFIG_CPSA_TP_FLAG_VALUES,
            transparency.into(),
            "none"
        )
    )?;
    let cct = get_u8(p, obj + 3)?;
    nd_print!(
        ndo,
        "\n\t Contiguous Concatenation Types: {}",
        bittok2str_or(
            LMP_OBJ_SERVICE_CONFIG_CPSA_CCT_FLAG_VALUES,
            cct.into(),
            "none"
        )
    )?;
    nd_print!(ndo, "\n\t Minimum NCC: {}", get_be_u16(p, obj + 4)?)?;
    nd_print!(ndo, "\n\t Maximum NCC: {}", get_be_u16(p, obj + 6)?)?;
    nd_print!(ndo, "\n\t Minimum NVC:{}", get_be_u16(p, obj + 8)?)?;
    nd_print!(ndo, "\n\t Maximum NVC:{}", get_be_u16(p, obj + 10)?)?;
    ipv4_id_print(ndo, p, obj + 12, "\n\t    Local Interface ID: ")
}

/// Prints an LMP message of `length` bytes. print-lmp.c, lmp_print.
pub fn lmp_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "lmp";
    tcheck_len(pptr, 0, Size::COMMON_HEADER as usize)?;
    let version_res = get_be_u16(pptr, 0)?;
    let version = lmp_extract_version(version_res);
    if version != LMP_VERSION {
        return nd_print!(ndo, "LMP version {version} packet not supported");
    }
    let msg_type = get_u8(pptr, 3)?;
    // Without -v only the message type.
    if ndo.vflag < 1 {
        return nd_print!(
            ndo,
            "LMPv{version} {} Message, length: {length}",
            tok2str_or_else(LMP_MSG_TYPE_VALUES, msg_type, |t| format!("unknown ({t})"))
        );
    }
    let mut tlen = u32::from(get_be_u16(pptr, 4)?);
    nd_print!(
        ndo,
        "\n\tLMPv{version}, msg-type: {}, Flags: [{}], length: {tlen}",
        tok2str_or_else(LMP_MSG_TYPE_VALUES, msg_type, |t| format!(
            "unknown, type: {t}"
        )),
        bittok2str_or(LMP_HEADER_FLAG_VALUES, get_u8(pptr, 2)?.into(), "none")
    )?;
    if tlen < Size::COMMON_HEADER {
        return nd_print!(ndo, " (too short)");
    }
    if tlen > length {
        nd_print!(ndo, " (too long)")?;
        tlen = length;
    }
    let mut tptr = Size::COMMON_HEADER as usize;
    tlen -= Size::COMMON_HEADER;
    while tlen > 0 {
        let lmp_obj_len = u32::from(get_be_u16(pptr, tptr + 2)?);
        let ctype_byte = get_u8(pptr, tptr)?;
        let lmp_obj_ctype = ctype_byte & 0x7f;
        let class_num = get_u8(pptr, tptr + 1)?;
        nd_print!(
            ndo,
            "\n\t  {} Object ({class_num}), Class-Type: {} ({lmp_obj_ctype}) \
             Flags: [{}negotiable], length: {lmp_obj_len}",
            tok2str(LMP_OBJ_VALUES, class_num).unwrap_or("Unknown"),
            tok2str(LMP_CTYPE_VALUES, ctype_key(class_num, lmp_obj_ctype)).unwrap_or("Unknown"),
            if ctype_byte & 0x80 != 0 { "" } else { "non-" }
        )?;
        if lmp_obj_len < 4 {
            return nd_print!(ndo, " (too short)");
        }
        if lmp_obj_len % 4 != 0 {
            return nd_print!(ndo, " (not a multiple of 4)");
        }
        let obj_tptr = tptr + Size::OBJECT_HEADER as usize;
        let obj_tlen = lmp_obj_len - Size::OBJECT_HEADER;
        // Did we capture enough for fully decoding the object?
        tcheck_len(pptr, tptr, lmp_obj_len as usize)?;
        let hexdump = object_print(ndo, pptr, obj_tptr, obj_tlen, class_num, lmp_obj_ctype)?;
        // An additional hex dump, also of the objects printed above.
        if ndo.vflag > 1 || hexdump {
            print_unknown_data(ndo, pptr, obj_tptr, "\n\t    ", obj_tlen)?;
        }
        if tlen < lmp_obj_len {
            nd_print!(ndo, " [remaining objects length {tlen} < {lmp_obj_len}]")?;
            nd_print_invalid(ndo)?;
            break;
        }
        tptr += lmp_obj_len as usize;
        tlen -= lmp_obj_len;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let _ = lmp_print(&mut ndo, data, len);
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-lmp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_lmp.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 65);
        assert_eq!(
            c_struct_size(&source, "lmp_common_header"),
            Size::COMMON_HEADER
        );
        assert_eq!(
            c_struct_size(&source, "lmp_object_header"),
            Size::OBJECT_HEADER
        );
        let tables = [
            (values(LMP_HEADER_FLAG_VALUES), "lmp_header_flag_values"),
            (
                values(LMP_OBJ_TE_LINK_FLAG_VALUES),
                "lmp_obj_te_link_flag_values",
            ),
            (
                values(LMP_OBJ_DATA_LINK_FLAG_VALUES),
                "lmp_obj_data_link_flag_values",
            ),
            (
                values(LMP_OBJ_CHANNEL_STATUS_VALUES),
                "lmp_obj_channel_status_values",
            ),
            (
                values(LMP_OBJ_BEGIN_VERIFY_FLAG_VALUES),
                "lmp_obj_begin_verify_flag_values",
            ),
            (
                values(LMP_OBJ_BEGIN_VERIFY_ERROR_VALUES),
                "lmp_obj_begin_verify_error_values",
            ),
            (
                values(LMP_OBJ_LINK_SUMMARY_ERROR_VALUES),
                "lmp_obj_link_summary_error_values",
            ),
            (
                values(LMP_OBJ_SERVICE_CONFIG_SP_FLAG_VALUES),
                "lmp_obj_service_config_sp_flag_values",
            ),
            (
                values(LMP_OBJ_SERVICE_CONFIG_CPSA_TP_FLAG_VALUES),
                "lmp_obj_service_config_cpsa_tp_flag_values",
            ),
            (
                values(LMP_OBJ_SERVICE_CONFIG_CPSA_CCT_FLAG_VALUES),
                "lmp_obj_service_config_cpsa_cct_flag_values",
            ),
            (
                values(LMP_OBJ_SERVICE_CONFIG_NSA_TRANSPARENCY_FLAG_VALUES),
                "lmp_obj_service_config_nsa_transparency_flag_values",
            ),
            (
                values(LMP_OBJ_SERVICE_CONFIG_NSA_TCM_FLAG_VALUES),
                "lmp_obj_service_config_nsa_tcm_flag_values",
            ),
            (
                values(LMP_OBJ_SERVICE_CONFIG_NSA_NETWORK_DIVERSITY_FLAG_VALUES),
                "lmp_obj_service_config_nsa_network_diversity_flag_values",
            ),
            (values(LMP_MSG_TYPE_VALUES), "lmp_msg_type_values"),
            (values(LMP_OBJ_VALUES), "lmp_obj_values"),
            (values(LMP_DATA_LINK_SUBOBJ), "lmp_data_link_subobj"),
            (values(LMP_CTYPE_VALUES), "lmp_ctype_values"),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }
        let gmpls = read("gmpls.c");
        let none = c_constants(&[&gmpls]);
        let tables = [
            (
                values(LMP_SD_SERVICE_CONFIG_CPSA_LINK_TYPE_VALUES),
                "lmp_sd_service_config_cpsa_link_type_values",
            ),
            (
                values(LMP_SD_SERVICE_CONFIG_CPSA_SIGNAL_TYPE_SDH_VALUES),
                "lmp_sd_service_config_cpsa_signal_type_sdh_values",
            ),
            (
                values(LMP_SD_SERVICE_CONFIG_CPSA_SIGNAL_TYPE_SONET_VALUES),
                "lmp_sd_service_config_cpsa_signal_type_sonet_values",
            ),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&gmpls, name, &none), "{name}");
        }
    }

    /// A message header of version 1 with `msg_type` and the length field
    /// `len`.
    fn header(msg_type: u8, len: u16) -> Vec<u8> {
        header_with(0x10, 0, msg_type, len)
    }

    /// A message header with the first byte `first` and the `flags`.
    fn header_with(first: u8, flags: u8, msg_type: u8, len: u16) -> Vec<u8> {
        let [hi, lo] = len.to_be_bytes();
        vec![first, 0, flags, msg_type, hi, lo, 0, 0]
    }

    #[test]
    fn short_output_names_the_message_type() {
        assert_eq!(print(&header(4, 8), 8, 0), "LMPv1 Hello Message, length: 8");
        assert_eq!(
            print(&header(99, 8), 8, 0),
            "LMPv1 unknown (99) Message, length: 8"
        );
    }

    #[test]
    fn other_versions_are_not_decoded() {
        let data = header_with(0x20, 0, 4, 8);
        assert_eq!(print(&data, 8, 1), "LMP version 2 packet not supported");
    }

    #[test]
    fn verbose_output_prints_the_objects() {
        let mut data = header_with(0x10, 0x03, 4, 20);
        // A negotiable hello object with the sequence numbers 5 and 6.
        data.extend([0x81, 7, 0, 12, 0, 0, 0, 5, 0, 0, 0, 6]);
        assert_eq!(
            print(&data, 20, 1),
            "\n\tLMPv1, msg-type: Hello, Flags: [Control Channel Down, LMP restart], length: 20\
             \n\t  Hello Object (7), Class-Type: 1 (1) Flags: [negotiable], length: 12\
             \n\t    Tx Seq: 5, Rx Seq: 6"
        );
    }

    #[test]
    fn a_wrong_object_length_is_reported() {
        let mut data = header(1, 16);
        data.extend([1, 1, 0, 8, 0, 0, 0, 9]);
        data.extend([0, 0, 0, 0]);
        // The control channel ID object needs 4 bytes of content and has 4.
        assert_eq!(
            print(&data, 16, 1),
            "\n\tLMPv1, msg-type: Config, Flags: [none], length: 16\
             \n\t  Control Channel ID Object (1), Class-Type: Local (1) Flags: [non-negotiable], length: 8\
             \n\t    Control Channel ID: 9 (0x00000009)"
        );
        let mut data = header(1, 20);
        data.extend([1, 1, 0, 12, 0, 0, 0, 9, 0, 0, 0, 0]);
        assert_eq!(
            print(&data, 20, 1),
            "\n\tLMPv1, msg-type: Config, Flags: [none], length: 20\
             \n\t  Control Channel ID Object (1), Class-Type: Local (1) Flags: [non-negotiable], length: 12 \
             (not correct for object)"
        );
    }

    #[test]
    fn an_object_past_the_message_is_invalid() {
        let mut data = header(4, 12);
        data.extend([0x01, 7, 0, 12, 0, 0, 0, 5, 0, 0, 0, 6]);
        assert_eq!(
            print(&data, 20, 1),
            "\n\tLMPv1, msg-type: Hello, Flags: [none], length: 12\
             \n\t  Hello Object (7), Class-Type: 1 (1) Flags: [non-negotiable], length: 12\
             \n\t    Tx Seq: 5, Rx Seq: 6 [remaining objects length 4 < 12] (invalid)"
        );
    }

    #[test]
    fn a_short_subobject_ends_the_data_link_object() {
        let mut data = header(14, 28);
        // An unnumbered data link object with a subobject of length 2.
        data.extend([3, 12, 0, 20, 1, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 8, 1, 2, 0, 0]);
        assert_eq!(
            print(&data, 28, 1),
            "\n\tLMPv1, msg-type: Link Summary, Flags: [none], length: 28\
             \n\t  Data Link Object (12), Class-Type: Unnumbered (3) Flags: [non-negotiable], length: 20\
             \n\t    Flags: [Data Link Port]\
             \n\t    Local Interface ID: 7 (0x00000007)\
             \n\t    Remote Interface ID: 8 (0x00000008)\
             \n\t    Subobject, Type: Interface Switching Type (1), Length: 2 (too short)"
        );
    }

    #[test]
    fn the_bandwidth_is_computed_in_single_precision() {
        // 1.25e6 bytes per second are 10 Mbps.
        assert_eq!(mbps(1.25e6_f32.to_bits()), "10.000");
    }
}
