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

//! MPLS LSP ping, RFC 4379. print-lspping.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::l2vpn::MPLS_PW_TYPES_VALUES;
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::ntp::p_ntp_time;
use crate::oui::SMI_VALUES;
use crate::print_bgp::bgp_vpn_rd_print;
use crate::util_print::{print_unknown_data, tok2str};

/// The sizes of the structs of the original.
const COMMON_HEADER_LEN: u32 = 32;
const TLV_HEADER_LEN: u32 = 4;
const DOWNSTREAM_MAP_LEN: u32 = 4;
const DOWNSTREAM_MAP_IPV4_LEN: u32 = 12;
const DOWNSTREAM_MAP_IPV4_UNMB_LEN: u32 = 12;
const DOWNSTREAM_MAP_IPV6_LEN: u32 = 36;
const DOWNSTREAM_MAP_IPV6_UNMB_LEN: u32 = 24;
const DOWNSTREAM_MAP_INFO_LEN: u32 = 4;

const LSPPING_VERSION: u16 = 1;

const LSPPING_MSG_TYPE_VALUES: &[(u8, &str)] = &[(1, "MPLS Echo Request"), (2, "MPLS Echo Reply")];

const LSPPING_REPLY_MODE_VALUES: &[(u8, &str)] = &[
    (1, "Do not reply"),
    (2, "Reply via an IPv4/IPv6 UDP packet"),
    (3, "Reply via an IPv4/IPv6 UDP packet with Router Alert"),
    (4, "Reply via application level control channel"),
];

const LSPPING_RETURN_CODE_VALUES: &[(u8, &str)] = &[
    (
        0,
        "No return code or return code contained in the Error Code TLV",
    ),
    (1, "Malformed echo request received"),
    (2, "One or more of the TLVs was not understood"),
    (3, "Replying router is an egress for the FEC at stack depth"),
    (
        4,
        "Replying router has no mapping for the FEC at stack depth",
    ),
    (5, "Reserved"),
    (6, "Reserved"),
    (7, "Reserved"),
    (8, "Label switched at stack-depth"),
    (9, "Label switched but no MPLS forwarding at stack-depth"),
    (
        10,
        "Mapping for this FEC is not the given label at stack depth",
    ),
    (11, "No label entry at stack-depth"),
    (
        12,
        "Protocol not associated with interface at FEC stack depth",
    ),
    (
        13,
        "Premature termination of ping due to label stack shrinking to a single label",
    ),
];

const LSPPING_TLV_TARGET_FEC_STACK: u16 = 1;
const LSPPING_TLV_DOWNSTREAM_MAPPING: u16 = 2;
const LSPPING_TLV_PAD: u16 = 3;
const LSPPING_TLV_VENDOR_ENTERPRISE: u16 = 5;
const LSPPING_TLV_VENDOR_ENTERPRISE_LEN: u32 = 4;
const LSPPING_TLV_INTERFACE_LABEL_STACK: u16 = 7;
const LSPPING_TLV_ERROR_CODE: u16 = 9;
const LSPPING_TLV_REPLY_TOS_BYTE: u16 = 10;
const LSPPING_TLV_BFD_DISCRIMINATOR: u16 = 15;
const LSPPING_TLV_BFD_DISCRIMINATOR_LEN: u32 = 4;
const LSPPING_TLV_VENDOR_PRIVATE: u16 = 0xfc00;

const LSPPING_TLV_VALUES: &[(u16, &str)] = &[
    (LSPPING_TLV_TARGET_FEC_STACK, "Target FEC Stack"),
    (LSPPING_TLV_DOWNSTREAM_MAPPING, "Downstream Mapping"),
    (LSPPING_TLV_PAD, "Pad"),
    (LSPPING_TLV_ERROR_CODE, "Error Code"),
    (LSPPING_TLV_VENDOR_ENTERPRISE, "Vendor Enterprise Code"),
    (LSPPING_TLV_INTERFACE_LABEL_STACK, "Interface Label Stack"),
    (LSPPING_TLV_REPLY_TOS_BYTE, "Reply TOS Byte"),
    (LSPPING_TLV_BFD_DISCRIMINATOR, "BFD Discriminator"),
    (LSPPING_TLV_VENDOR_PRIVATE, "Vendor Private Code"),
];

const LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV4: u16 = 1;
const LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV6: u16 = 2;
const LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV4: u16 = 3;
const LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV6: u16 = 4;
const LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV4: u16 = 6;
const LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV6: u16 = 7;
const LSPPING_TLV_TARGETFEC_SUBTLV_L2VPN_ENDPT: u16 = 8;
const LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW_OLD: u16 = 9;
const LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW: u16 = 10;
const LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV4: u16 = 12;
const LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV6: u16 = 13;

const LSPPING_TLVTARGETFEC_SUBTLV_VALUES: &[(u16, &str)] = &[
    (LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV4, "LDP IPv4 prefix"),
    (LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV6, "LDP IPv6 prefix"),
    (
        LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV4,
        "RSVP IPv4 Session Query",
    ),
    (
        LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV6,
        "RSVP IPv6 Session Query",
    ),
    (5, "Reserved"),
    (LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV4, "VPN IPv4 prefix"),
    (LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV6, "VPN IPv6 prefix"),
    (LSPPING_TLV_TARGETFEC_SUBTLV_L2VPN_ENDPT, "L2 VPN endpoint"),
    (
        LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW_OLD,
        "FEC 128 pseudowire (old)",
    ),
    (
        LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW,
        "FEC 128 pseudowire",
    ),
    (
        LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV4,
        "BGP labeled IPv4 prefix",
    ),
    (
        LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV6,
        "BGP labeled IPv6 prefix",
    ),
];

const LSPPING_AFI_IPV4: u8 = 1;
const LSPPING_AFI_IPV4_UNMB: u8 = 2;
const LSPPING_AFI_IPV6: u8 = 3;
const LSPPING_AFI_IPV6_UNMB: u8 = 4;

const LSPPING_TLV_DOWNSTREAM_ADDR_VALUES: &[(u8, &str)] = &[
    (LSPPING_AFI_IPV4, "IPv4"),
    (LSPPING_AFI_IPV4_UNMB, "Unnumbered IPv4"),
    (LSPPING_AFI_IPV6, "IPv6"),
    (LSPPING_AFI_IPV6_UNMB, "IPv6"),
];

/// An offset or a length of the packet as an index.
fn at(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Prints an LSP ping message. print-lspping.c, lspping_print.
pub fn lspping_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "lspping";
    if len < COMMON_HEADER_LEN {
        return packet_too_short(ndo);
    }
    tcheck_len_longjmp(pptr, 0, at(COMMON_HEADER_LEN))?;
    let version = get_be_u16(pptr, 0)?;
    if version != LSPPING_VERSION {
        nd_print!(ndo, "LSP-PING version {version} packet not supported")?;
        return Ok(());
    }
    let msg_type = get_u8(pptr, 4)?;
    let seq_number = get_be_u32(pptr, 12)?;
    if ndo.vflag < 1 {
        let name = tok2str(LSPPING_MSG_TYPE_VALUES, msg_type)
            .map_or_else(|| format!("unknown ({msg_type})"), str::to_string);
        nd_print!(
            ndo,
            "LSP-PINGv{version}, {name}, seq {seq_number}, length: {len}"
        )?;
        return Ok(());
    }

    let reply_mode = get_u8(pptr, 5)?;
    nd_print!(
        ndo,
        "\n\tLSP-PINGv{version}, msg-type: {} ({msg_type}), length: {len}\
         \n\t  reply-mode: {} ({reply_mode})",
        tok2str(LSPPING_MSG_TYPE_VALUES, msg_type).unwrap_or("unknown"),
        tok2str(LSPPING_REPLY_MODE_VALUES, reply_mode).unwrap_or("unknown")
    )?;
    let return_code = get_u8(pptr, 6)?;
    let return_subcode = get_u8(pptr, 7)?;
    let code = tok2str(LSPPING_RETURN_CODE_VALUES, return_code).unwrap_or("unknown");
    // These codes end with a stack depth, which is the subcode.
    if [3, 4, 8, 10, 11, 12].contains(&return_code) {
        nd_print!(
            ndo,
            "\n\t  Return Code: {code} {return_subcode} ({return_code})\
             \n\t  Return Subcode: ({return_subcode})"
        )?;
    } else {
        nd_print!(
            ndo,
            "\n\t  Return Code: {code} ({return_code})\n\t  Return Subcode: ({return_subcode})"
        )?;
    }
    nd_print!(
        ndo,
        "\n\t  Sender Handle: 0x{:08x}, Sequence: {seq_number}",
        get_be_u32(pptr, 8)?
    )?;
    nd_print!(ndo, "\n\t  TimeStamp Sent: ")?;
    p_ntp_time(ndo, pptr, 16)?;
    let int_part = get_be_u32(pptr, 24)?;
    let fraction = get_be_u32(pptr, 28)?;
    nd_print!(ndo, "\n\t  TimeStamp Received: ")?;
    if int_part == 0 && fraction == 0 {
        nd_print!(ndo, "no timestamp")?;
    } else {
        p_ntp_time(ndo, pptr, 24)?;
    }

    let mut tptr = at(COMMON_HEADER_LEN);
    let mut tlen = len - COMMON_HEADER_LEN;
    while tlen != 0 {
        if tlen < TLV_HEADER_LEN {
            return packet_too_short(ndo);
        }
        let tlv_type = get_be_u16(pptr, tptr)?;
        let mut tlv_len = u32::from(get_be_u16(pptr, tptr + 2)?);
        nd_print!(
            ndo,
            "\n\t  {} TLV ({tlv_type}), length: {tlv_len}",
            tok2str(LSPPING_TLV_VALUES, tlv_type).unwrap_or("Unknown")
        )?;
        if tlv_len == 0 {
            tptr += at(TLV_HEADER_LEN);
            tlen -= TLV_HEADER_LEN;
            continue;
        }
        let tlv_tptr = tptr + at(TLV_HEADER_LEN);
        if tlen < tlv_len + TLV_HEADER_LEN {
            return packet_too_short(ndo);
        }
        tcheck_len_longjmp(pptr, tlv_tptr, at(tlv_len))?;
        let Some(tlv_hexdump) = tlv_print(ndo, pptr, tlv_tptr, tlv_type, tlv_len)? else {
            return Ok(());
        };
        if ndo.vflag > 1 || tlv_hexdump {
            print_unknown_data(ndo, pptr, tlv_tptr, "\n\t    ", tlv_len)?;
        }
        // All TLVs are aligned to four bytes.
        if tlv_len % 4 != 0 {
            tlv_len += 4 - tlv_len % 4;
            if tlen < tlv_len + TLV_HEADER_LEN {
                return packet_too_short(ndo);
            }
        }
        tptr += at(tlv_len + TLV_HEADER_LEN);
        tlen -= tlv_len + TLV_HEADER_LEN;
    }
    Ok(())
}

/// print-lspping.c, lspping_print, the label tooshort.
fn packet_too_short(ndo: &mut Netdissect) -> PrintResult {
    nd_print!(ndo, "\n\t\t packet is too short")?;
    Ok(())
}

/// print-lspping.c, lspping_print, the jumps to tlv_tooshort, which ask
/// for a hex dump of the TLV.
fn tlv_too_short(ndo: &mut Netdissect) -> Result<Option<bool>, Stop> {
    nd_print!(ndo, "\n\t      TLV is too short")?;
    Ok(Some(true))
}

/// Prints the value of a TLV of `tlv_tlen` bytes at `tlv_tptr`. Returns
/// whether the TLV needs a hex dump, or `None` when the original stops
/// printing the packet. print-lspping.c, lspping_print.
fn tlv_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    tlv_tptr: usize,
    tlv_type: u16,
    tlv_tlen: u32,
) -> Result<Option<bool>, Stop> {
    match tlv_type {
        LSPPING_TLV_TARGET_FEC_STACK => target_fec_stack_print(ndo, pptr, tlv_tptr, tlv_tlen),
        LSPPING_TLV_DOWNSTREAM_MAPPING => downstream_mapping_print(ndo, pptr, tlv_tptr, tlv_tlen),
        LSPPING_TLV_BFD_DISCRIMINATOR => {
            if tlv_tlen < LSPPING_TLV_BFD_DISCRIMINATOR_LEN {
                return tlv_too_short(ndo);
            }
            let discriminator = get_be_u32(pptr, tlv_tptr)?;
            nd_print!(ndo, "\n\t    BFD Discriminator 0x{discriminator:08x}")?;
            Ok(Some(false))
        }
        LSPPING_TLV_VENDOR_ENTERPRISE => {
            if tlv_tlen < LSPPING_TLV_VENDOR_ENTERPRISE_LEN {
                return tlv_too_short(ndo);
            }
            let vendor_id = get_be_u32(pptr, tlv_tptr)?;
            nd_print!(
                ndo,
                "\n\t    Vendor: {} (0x{vendor_id:04x})",
                tok2str(SMI_VALUES, vendor_id).unwrap_or("Unknown")
            )?;
            Ok(Some(false))
        }
        // The original has no decoder for the other TLVs.
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, pptr, tlv_tptr, "\n\t    ", tlv_tlen)?;
            }
            Ok(Some(false))
        }
    }
}

/// Prints the subTLVs of a target FEC stack. print-lspping.c,
/// lspping_print, LSPPING_TLV_TARGET_FEC_STACK.
fn target_fec_stack_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut tlv_tptr: usize,
    mut tlv_tlen: u32,
) -> Result<Option<bool>, Stop> {
    while tlv_tlen != 0 {
        if tlv_tlen < TLV_HEADER_LEN {
            return tlv_too_short(ndo);
        }
        let subtlv_type = get_be_u16(pptr, tlv_tptr)?;
        let mut subtlv_len = u32::from(get_be_u16(pptr, tlv_tptr + 2)?);
        let subtlv_tptr = tlv_tptr + at(TLV_HEADER_LEN);
        if tlv_tlen < subtlv_len + TLV_HEADER_LEN {
            return tlv_too_short(ndo);
        }
        tcheck_len_longjmp(pptr, subtlv_tptr, at(subtlv_len))?;
        nd_print!(
            ndo,
            "\n\t    {} subTLV ({subtlv_type}), length: {subtlv_len}",
            tok2str(LSPPING_TLVTARGETFEC_SUBTLV_VALUES, subtlv_type).unwrap_or("Unknown")
        )?;
        let subtlv_hexdump = subtlv_print(ndo, pptr, subtlv_tptr, subtlv_type, subtlv_len)?;
        if ndo.vflag > 1 || subtlv_hexdump {
            print_unknown_data(ndo, pptr, subtlv_tptr, "\n\t      ", subtlv_len)?;
        }
        // All subTLVs are aligned to four bytes.
        if subtlv_len % 4 != 0 {
            subtlv_len += 4 - subtlv_len % 4;
            if tlv_tlen < subtlv_len + TLV_HEADER_LEN {
                nd_print!(ndo, "\n\t\t TLV is too short")?;
                return Ok(None);
            }
        }
        // The original steps over the value only, so the next subTLV is
        // read four bytes early, from the end of this one.
        tlv_tptr += at(subtlv_len);
        tlv_tlen -= subtlv_len + TLV_HEADER_LEN;
    }
    Ok(Some(false))
}

/// The length the original expects of a subTLV of a target FEC stack,
/// or `None` for the ones it dumps in hexadecimal.
fn subtlv_expected_len(subtlv_type: u16) -> Option<u32> {
    Some(match subtlv_type {
        LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV4 | LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV4 => 5,
        LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV6 | LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV6 => 17,
        LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV4 => 20,
        LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV6 => 56,
        LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV4 => 13,
        LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV6 => 25,
        LSPPING_TLV_TARGETFEC_SUBTLV_L2VPN_ENDPT | LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW => 14,
        LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW_OLD => 10,
        _ => return None,
    })
}

/// Prints the value of a subTLV at `at`. Returns whether it needs a hex
/// dump. print-lspping.c, lspping_print.
fn subtlv_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    at: usize,
    subtlv_type: u16,
    subtlv_len: u32,
) -> Result<bool, Stop> {
    let Some(expected) = subtlv_expected_len(subtlv_type) else {
        return Ok(true);
    };
    if subtlv_len != expected {
        nd_print!(ndo, "\n\t      invalid subTLV length, should be {expected}")?;
        return Ok(true);
    }
    let pw_type = |offset| -> Result<String, Stop> {
        let pw_type = get_be_u16(pptr, at + offset)?;
        let name = tok2str(MPLS_PW_TYPES_VALUES, pw_type).unwrap_or("unknown");
        Ok(format!("{name} ({pw_type})"))
    };
    match subtlv_type {
        LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV4 | LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV4 => {
            let prefix = get_ipaddr_string(ndo, pptr, at)?;
            let prefix_len = get_u8(pptr, at + 4)?;
            nd_print!(ndo, "\n\t      {prefix}/{prefix_len}")?;
        }
        LSPPING_TLV_TARGETFEC_SUBTLV_LDP_IPV6 | LSPPING_TLV_TARGETFEC_SUBTLV_BGP_IPV6 => {
            let prefix = get_ip6addr_string(ndo, pptr, at)?;
            let prefix_len = get_u8(pptr, at + 16)?;
            nd_print!(ndo, "\n\t      {prefix}/{prefix_len}")?;
        }
        LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV4 => {
            let endpoint = get_ipaddr_string(ndo, pptr, at)?;
            let sender = get_ipaddr_string(ndo, pptr, at + 12)?;
            let extended = get_ipaddr_string(ndo, pptr, at + 8)?;
            nd_print!(
                ndo,
                "\n\t      tunnel end-point {endpoint}, tunnel sender {sender}, lsp-id 0x{:04x}\
                 \n\t      tunnel-id 0x{:04x}, extended tunnel-id {extended}",
                get_be_u16(pptr, at + 18)?,
                get_be_u16(pptr, at + 6)?
            )?;
        }
        LSPPING_TLV_TARGETFEC_SUBTLV_RSVP_IPV6 => {
            let endpoint = get_ip6addr_string(ndo, pptr, at)?;
            let sender = get_ip6addr_string(ndo, pptr, at + 36)?;
            let extended = get_ip6addr_string(ndo, pptr, at + 20)?;
            nd_print!(
                ndo,
                "\n\t      tunnel end-point {endpoint}, tunnel sender {sender}, lsp-id 0x{:04x}\
                 \n\t      tunnel-id 0x{:04x}, extended tunnel-id {extended}",
                get_be_u16(pptr, at + 54)?,
                get_be_u16(pptr, at + 18)?
            )?;
        }
        LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV4 => {
            let rd = bgp_vpn_rd_print(ndo, after(pptr, at))?;
            let prefix = get_ipaddr_string(ndo, pptr, at + 8)?;
            let prefix_len = get_u8(pptr, at + 12)?;
            nd_print!(ndo, "\n\t      RD: {rd}, {prefix}/{prefix_len}")?;
        }
        LSPPING_TLV_TARGETFEC_SUBTLV_L3VPN_IPV6 => {
            let rd = bgp_vpn_rd_print(ndo, after(pptr, at))?;
            let prefix = get_ip6addr_string(ndo, pptr, at + 8)?;
            let prefix_len = get_u8(pptr, at + 24)?;
            nd_print!(ndo, "\n\t      RD: {rd}, {prefix}/{prefix_len}")?;
        }
        LSPPING_TLV_TARGETFEC_SUBTLV_L2VPN_ENDPT => {
            let rd = bgp_vpn_rd_print(ndo, after(pptr, at))?;
            nd_print!(
                ndo,
                "\n\t      RD: {rd}, Sender VE ID: {}, Receiver VE ID: {}\
                 \n\t      Encapsulation Type: {}",
                get_be_u16(pptr, at + 8)?,
                get_be_u16(pptr, at + 10)?,
                pw_type(12)?
            )?;
        }
        // The old subTLV has no sender.
        LSPPING_TLV_TARGETFEC_SUBTLV_FEC_128_PW_OLD => {
            let remote = get_ipaddr_string(ndo, pptr, at)?;
            nd_print!(
                ndo,
                "\n\t      Remote PE: {remote}\n\t      PW ID: 0x{:08x}, PW Type: {}",
                get_be_u32(pptr, at + 4)?,
                pw_type(8)?
            )?;
        }
        _ => {
            let sender = get_ipaddr_string(ndo, pptr, at)?;
            let remote = get_ipaddr_string(ndo, pptr, at + 4)?;
            nd_print!(
                ndo,
                "\n\t      Sender PE: {sender}, Remote PE: {remote}\
                 \n\t      PW ID: 0x{:08x}, PW Type: {}",
                get_be_u32(pptr, at + 8)?,
                pw_type(12)?
            )?;
        }
    }
    Ok(false)
}

/// Prints a downstream mapping, whose multipath information and labels
/// the original dumps in hexadecimal. print-lspping.c, lspping_print,
/// LSPPING_TLV_DOWNSTREAM_MAPPING.
fn downstream_mapping_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut tlv_tptr: usize,
    mut tlv_tlen: u32,
) -> Result<Option<bool>, Stop> {
    if tlv_tlen < DOWNSTREAM_MAP_LEN {
        return tlv_too_short(ndo);
    }
    tcheck_len_longjmp(pptr, tlv_tptr, at(DOWNSTREAM_MAP_LEN))?;
    let address_type = get_u8(pptr, tlv_tptr + 2)?;
    nd_print!(
        ndo,
        "\n\t    MTU: {}, Address-Type: {} ({address_type})",
        get_be_u16(pptr, tlv_tptr)?,
        tok2str(LSPPING_TLV_DOWNSTREAM_ADDR_VALUES, address_type).unwrap_or("unknown")
    )?;
    let size = match address_type {
        LSPPING_AFI_IPV4 => DOWNSTREAM_MAP_IPV4_LEN,
        LSPPING_AFI_IPV4_UNMB => DOWNSTREAM_MAP_IPV4_UNMB_LEN,
        LSPPING_AFI_IPV6 => DOWNSTREAM_MAP_IPV6_LEN,
        LSPPING_AFI_IPV6_UNMB => DOWNSTREAM_MAP_IPV6_UNMB_LEN,
        // The original prints nothing more for other types.
        _ => 0,
    };
    if size != 0 {
        if tlv_tlen < size {
            return tlv_too_short(ndo);
        }
        tcheck_len_longjmp(pptr, tlv_tptr, at(size))?;
        let ip = tlv_tptr + 4;
        let interface = match address_type {
            LSPPING_AFI_IPV4 | LSPPING_AFI_IPV4_UNMB => {
                let ip = get_ipaddr_string(ndo, pptr, ip)?;
                nd_print!(ndo, "\n\t    Downstream IP: {ip}")?;
                tlv_tptr + 8
            }
            _ => {
                let ip = get_ip6addr_string(ndo, pptr, ip)?;
                nd_print!(ndo, "\n\t    Downstream IP: {ip}")?;
                tlv_tptr + 20
            }
        };
        match address_type {
            LSPPING_AFI_IPV4 => {
                let interface = get_ipaddr_string(ndo, pptr, interface)?;
                nd_print!(ndo, "\n\t    Downstream Interface IP: {interface}")?;
            }
            LSPPING_AFI_IPV6 => {
                let interface = get_ip6addr_string(ndo, pptr, interface)?;
                nd_print!(ndo, "\n\t    Downstream Interface IP: {interface}")?;
            }
            _ => {
                let index = get_be_u32(pptr, interface)?;
                nd_print!(ndo, "\n\t    Downstream Interface Index: 0x{index:08x}")?;
            }
        }
        tlv_tptr += at(size);
        tlv_tlen -= size;
    }
    if tlv_tlen < DOWNSTREAM_MAP_INFO_LEN {
        return tlv_too_short(ndo);
    }
    tcheck_len_longjmp(pptr, tlv_tptr, at(DOWNSTREAM_MAP_INFO_LEN))?;
    Ok(Some(true))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-lspping.c");
        let defines = c_constants(&[&source]);
        let sizes = [
            "COMMON_HEADER_LEN",
            "TLV_HEADER_LEN",
            "DOWNSTREAM_MAP_LEN",
            "DOWNSTREAM_MAP_IPV4_LEN",
            "DOWNSTREAM_MAP_IPV4_UNMB_LEN",
            "DOWNSTREAM_MAP_IPV6_LEN",
            "DOWNSTREAM_MAP_IPV6_UNMB_LEN",
            "DOWNSTREAM_MAP_INFO_LEN",
        ];
        let constants = module_constants(include_str!("print_lspping.rs"));
        assert!(constants.len() > 30);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        for (table, name) in [
            (values(LSPPING_MSG_TYPE_VALUES), "lspping_msg_type_values"),
            (
                values(LSPPING_REPLY_MODE_VALUES),
                "lspping_reply_mode_values",
            ),
            (
                values(LSPPING_RETURN_CODE_VALUES),
                "lspping_return_code_values",
            ),
            (values(LSPPING_TLV_VALUES), "lspping_tlv_values"),
            (
                values(LSPPING_TLVTARGETFEC_SUBTLV_VALUES),
                "lspping_tlvtargetfec_subtlv_values",
            ),
            (
                values(LSPPING_TLV_DOWNSTREAM_ADDR_VALUES),
                "lspping_tlv_downstream_addr_values",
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
            if let Err(Stop::Truncated) = lspping_print(&mut ndo, data, len) {
                let protocol = ndo.protocol;
                nd_print!(ndo, " [|{protocol}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A common header with a zero time stamp of reception.
    fn header(msg_type: u8, return_code: u8, return_subcode: u8) -> Vec<u8> {
        let mut data = vec![0, 1, 0, 0, msg_type, 2, return_code, return_subcode];
        data.extend([0, 0, 0, 0x2a, 0, 0, 0, 7]);
        data.extend([0; 16]);
        data
    }

    /// A TLV or subTLV, padded to four bytes.
    fn tlv(tlv_type: u16, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len()).expect("small");
        let mut data = [tlv_type.to_be_bytes(), len.to_be_bytes()].concat();
        data.extend(value);
        while data.len() % 4 != 0 {
            data.push(0);
        }
        data
    }

    /// The output for the TLVs `tlvs` after the common header.
    fn tlvs(tlvs: &[u8], vflag: u32) -> String {
        let mut data = header(1, 0, 0);
        data.extend(tlvs);
        let out = print(&data, vflag);
        out.split_once("no timestamp")
            .expect("header")
            .1
            .to_string()
    }

    #[test]
    fn common_header() {
        let data = header(1, 0, 0);
        assert_eq!(
            print(&data, 0),
            "LSP-PINGv1, MPLS Echo Request, seq 7, length: 32"
        );
        assert_eq!(
            print(&header(9, 0, 0), 0),
            "LSP-PINGv1, unknown (9), seq 7, length: 32"
        );
        assert_eq!(print(&data[..31], 0), "\n\t\t packet is too short");
        assert_eq!(print_len(&data[..31], 32, 0), " [|lspping]");
        let mut v2 = data.clone();
        v2[1] = 2;
        assert_eq!(print(&v2, 1), "LSP-PING version 2 packet not supported");
        assert_eq!(
            print(&header(2, 3, 5), 1),
            "\n\tLSP-PINGv1, msg-type: MPLS Echo Reply (2), length: 32\
             \n\t  reply-mode: Reply via an IPv4/IPv6 UDP packet (2)\
             \n\t  Return Code: Replying router is an egress for the FEC at stack depth 5 (3)\
             \n\t  Return Subcode: (5)\
             \n\t  Sender Handle: 0x0000002a, Sequence: 7\
             \n\t  TimeStamp Sent: 0.000000000\
             \n\t  TimeStamp Received: no timestamp"
        );
        let mut data = header(9, 99, 5);
        data[5] = 9;
        data[28] = 0x80;
        let out = print(&data, 1);
        assert!(out.contains("msg-type: unknown (9)"), "{out}");
        assert!(out.contains("reply-mode: unknown (9)"), "{out}");
        assert!(
            out.contains("Return Code: unknown (99)\n\t  Return Subcode: (5)"),
            "{out}"
        );
        assert!(out.ends_with("TimeStamp Received: 0.500000000"), "{out}");
        let out = print(&header(1, 1, 5), 1);
        assert!(
            out.contains("Return Code: Malformed echo request received (1)\n"),
            "{out}"
        );
    }

    #[test]
    fn simple_tlvs() {
        let bfd = tlv(15, &[1, 2, 3, 4]);
        let bfd_text =
            "\n\t  BFD Discriminator TLV (15), length: 4\n\t    BFD Discriminator 0x01020304";
        assert_eq!(tlvs(&bfd, 1), bfd_text);
        assert_eq!(
            tlvs(&bfd, 2),
            format!("{bfd_text}\n\t    0x0000:  0102 0304")
        );
        assert_eq!(
            tlvs(&tlv(15, &[1, 2]), 1),
            "\n\t  BFD Discriminator TLV (15), length: 2\n\t      TLV is too short\
             \n\t    0x0000:  0102"
        );
        assert_eq!(
            tlvs(&tlv(5, &[0, 0, 0, 9]), 1),
            "\n\t  Vendor Enterprise Code TLV (5), length: 4\n\t    Vendor: Cisco (0x0009)"
        );
        assert_eq!(
            tlvs(&tlv(5, &[0, 1, 0x23, 0x45]), 1),
            "\n\t  Vendor Enterprise Code TLV (5), length: 4\n\t    Vendor: Unknown (0x12345)"
        );
        assert_eq!(
            tlvs(&tlv(5, &[0, 0, 9]), 1),
            "\n\t  Vendor Enterprise Code TLV (5), length: 3\n\t      TLV is too short\
             \n\t    0x0000:  0000 09"
        );
        // Undecoded TLVs are dumped once from -v on.
        let unknown = "\n\t  Unknown TLV (153), length: 4\n\t    0x0000:  0102 0304";
        assert_eq!(tlvs(&tlv(0x99, &[1, 2, 3, 4]), 1), unknown);
        assert_eq!(tlvs(&tlv(0x99, &[1, 2, 3, 4]), 2), unknown);
        assert_eq!(
            tlvs(&[&[0, 3, 0, 0][..], &bfd].concat(), 1),
            format!("\n\t  Pad TLV (3), length: 0{bfd_text}")
        );
    }

    #[test]
    fn tlvs_past_the_packet() {
        let too_short = "\n\t\t packet is too short";
        assert_eq!(tlvs(&[0, 1], 1), too_short);
        assert_eq!(
            tlvs(&[0, 15, 0, 8, 1, 2, 3, 4], 1),
            format!("\n\t  BFD Discriminator TLV (15), length: 8{too_short}")
        );
        // The padding of the last TLV is missing.
        assert_eq!(
            tlvs(&[0, 15, 0, 2, 1, 2], 1),
            format!(
                "\n\t  BFD Discriminator TLV (15), length: 2\n\t      TLV is too short\
                 \n\t    0x0000:  0102{too_short}"
            )
        );
        let mut data = header(1, 0, 0);
        data.extend(tlv(15, &[1, 2, 3, 4]));
        let out = print_len(&data[..38], 40, 1);
        assert!(out.ends_with("(15), length: 4 [|lspping]"), "{out}");
    }

    /// The output for a target FEC stack with the value `value`.
    fn fec(value: &[u8], vflag: u32) -> String {
        let out = tlvs(&tlv(1, value), vflag);
        let len = value.len();
        out.strip_prefix(&format!("\n\t  Target FEC Stack TLV (1), length: {len}"))
            .expect("fec")
            .to_string()
    }

    #[test]
    fn prefixes() {
        let ldp = tlv(1, &[10, 0, 0, 0, 8]);
        assert_eq!(
            fec(&ldp, 1),
            "\n\t    LDP IPv4 prefix subTLV (1), length: 5\n\t      10.0.0.0/8"
        );
        assert_eq!(
            fec(&ldp, 2),
            "\n\t    LDP IPv4 prefix subTLV (1), length: 5\n\t      10.0.0.0/8\
             \n\t      0x0000:  0a00 0000 08\
             \n\t    0x0000:  0001 0005 0a00 0000 0800 0000"
        );
        let mut v6 = [0; 17];
        v6[15] = 1;
        v6[16] = 64;
        assert_eq!(
            fec(&tlv(2, &v6), 1),
            "\n\t    LDP IPv6 prefix subTLV (2), length: 17\n\t      ::1/64"
        );
        assert_eq!(
            fec(&tlv(12, &[10, 0, 0, 0, 8]), 1),
            "\n\t    BGP labeled IPv4 prefix subTLV (12), length: 5\n\t      10.0.0.0/8"
        );
        assert_eq!(
            fec(&tlv(13, &v6), 1),
            "\n\t    BGP labeled IPv6 prefix subTLV (13), length: 17\n\t      ::1/64"
        );
        for (subtlv_type, name, expected) in [
            (1, "LDP IPv4 prefix", 5),
            (2, "LDP IPv6 prefix", 17),
            (3, "RSVP IPv4 Session Query", 20),
            (4, "RSVP IPv6 Session Query", 56),
            (6, "VPN IPv4 prefix", 13),
            (7, "VPN IPv6 prefix", 25),
            (8, "L2 VPN endpoint", 14),
            (9, "FEC 128 pseudowire (old)", 10),
            (10, "FEC 128 pseudowire", 14),
            (12, "BGP labeled IPv4 prefix", 5),
            (13, "BGP labeled IPv6 prefix", 17),
        ] {
            assert_eq!(
                fec(&tlv(subtlv_type, &[1, 2, 3, 4]), 1),
                format!(
                    "\n\t    {name} subTLV ({subtlv_type}), length: 4\
                     \n\t      invalid subTLV length, should be {expected}\
                     \n\t      0x0000:  0102 0304"
                )
            );
        }
        for (subtlv_type, name) in [(5, "Reserved"), (11, "Unknown"), (99, "Unknown")] {
            assert_eq!(
                fec(&tlv(subtlv_type, &[1, 2, 3, 4]), 1),
                format!(
                    "\n\t    {name} subTLV ({subtlv_type}), length: 4\
                     \n\t      0x0000:  0102 0304"
                )
            );
        }
    }

    #[test]
    fn sessions_and_pseudowires() {
        let rsvp = [1, 1, 1, 1, 0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 0, 0, 3, 4];
        assert_eq!(
            fec(&tlv(3, &rsvp), 1),
            "\n\t    RSVP IPv4 Session Query subTLV (3), length: 20\
             \n\t      tunnel end-point 1.1.1.1, tunnel sender 3.3.3.3, lsp-id 0x0304\
             \n\t      tunnel-id 0x0102, extended tunnel-id 2.2.2.2"
        );
        let mut rsvp6 = [0; 56];
        rsvp6[15] = 1;
        rsvp6[18..20].copy_from_slice(&[1, 2]);
        rsvp6[35] = 2;
        rsvp6[51] = 3;
        rsvp6[54..56].copy_from_slice(&[3, 4]);
        assert_eq!(
            fec(&tlv(4, &rsvp6), 1),
            "\n\t    RSVP IPv6 Session Query subTLV (4), length: 56\
             \n\t      tunnel end-point ::1, tunnel sender ::3, lsp-id 0x0304\
             \n\t      tunnel-id 0x0102, extended tunnel-id ::2"
        );
        let rd = [0, 0, 0, 1, 0, 0, 0, 2];
        let vpn4 = [&rd[..], &[10, 1, 0, 0, 16]].concat();
        assert_eq!(
            fec(&tlv(6, &vpn4), 1),
            "\n\t    VPN IPv4 prefix subTLV (6), length: 13\
             \n\t      RD: 1:2 (= 0.0.0.2), 10.1.0.0/16"
        );
        let mut vpn6 = vec![0, 1, 192, 0, 2, 1, 0, 7];
        vpn6.extend([0; 17]);
        assert_eq!(
            fec(&tlv(7, &vpn6), 1),
            "\n\t    VPN IPv6 prefix subTLV (7), length: 25\
             \n\t      RD: 192.0.2.1:7, ::/0"
        );
        let endpoint = [&rd[..], &[0, 1, 0, 2, 0, 5]].concat();
        assert_eq!(
            fec(&tlv(8, &endpoint), 1),
            "\n\t    L2 VPN endpoint subTLV (8), length: 14\
             \n\t      RD: 1:2 (= 0.0.0.2), Sender VE ID: 1, Receiver VE ID: 2\
             \n\t      Encapsulation Type: Ethernet (5)"
        );
        let old = [10, 0, 0, 9, 0, 0, 0, 0x10, 0, 0x40];
        assert_eq!(
            fec(&tlv(9, &old), 1),
            "\n\t    FEC 128 pseudowire (old) subTLV (9), length: 10\
             \n\t      Remote PE: 10.0.0.9\
             \n\t      PW ID: 0x00000010, PW Type: IP-interworking (64)"
        );
        let pw = [10, 0, 0, 8, 10, 0, 0, 9, 0, 0, 0, 0x10, 0, 0x99];
        assert_eq!(
            fec(&tlv(10, &pw), 1),
            "\n\t    FEC 128 pseudowire subTLV (10), length: 14\
             \n\t      Sender PE: 10.0.0.8, Remote PE: 10.0.0.9\
             \n\t      PW ID: 0x00000010, PW Type: unknown (153)"
        );
    }

    #[test]
    fn subtlvs_past_the_tlv() {
        // The original steps over the value of a subTLV and leaves its
        // header, so the next one starts in the padding of this one.
        let value = [&tlv(1, &[10, 0, 0, 0, 8])[..], &[0; 4]].concat();
        assert_eq!(
            fec(&value, 1),
            "\n\t    LDP IPv4 prefix subTLV (1), length: 5\n\t      10.0.0.0/8\
             \n\t    Unknown subTLV (2048), length: 0"
        );
        // The padding of the subTLV is missing, which ends the packet.
        let value = [0, 1, 0, 5, 10, 0, 0, 0, 8];
        let data = [tlv(1, &value), tlv(15, &[1, 2, 3, 4])].concat();
        assert_eq!(
            tlvs(&data, 1),
            "\n\t  Target FEC Stack TLV (1), length: 9\
             \n\t    LDP IPv4 prefix subTLV (1), length: 5\n\t      10.0.0.0/8\
             \n\t\t TLV is too short"
        );
        assert_eq!(
            fec(&[0, 1], 1),
            "\n\t      TLV is too short\n\t    0x0000:  0001"
        );
        assert_eq!(
            fec(&[0, 1, 0, 9, 1, 2, 3, 4], 1),
            "\n\t      TLV is too short\n\t    0x0000:  0001 0009 0102 0304"
        );
    }

    /// The output for a downstream mapping with the value `value`.
    fn downstream(value: &[u8]) -> String {
        let out = tlvs(&tlv(2, value), 1);
        let len = value.len();
        out.strip_prefix(&format!("\n\t  Downstream Mapping TLV (2), length: {len}"))
            .expect("mapping")
            .to_string()
    }

    /// The hex dump of `value` like print_unknown_data.
    fn dump(value: &[u8]) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let len = u32::try_from(value.len()).expect("small");
            print_unknown_data(&mut ndo, value, 0, "\n\t    ", len).expect("dumped");
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn downstream_mappings() {
        let info = [1, 2, 0, 0];
        let ip4 = [&[5, 0xdc, 1, 0, 10, 0, 0, 1, 10, 0, 0, 2][..], &info].concat();
        assert_eq!(
            downstream(&ip4),
            format!(
                "\n\t    MTU: 1500, Address-Type: IPv4 (1)\
                 \n\t    Downstream IP: 10.0.0.1\n\t    Downstream Interface IP: 10.0.0.2{}",
                dump(&ip4)
            )
        );
        let unnumbered = [&[5, 0xdc, 2, 0, 10, 0, 0, 1, 0, 0, 0, 7][..], &info].concat();
        assert_eq!(
            downstream(&unnumbered),
            format!(
                "\n\t    MTU: 1500, Address-Type: Unnumbered IPv4 (2)\
                 \n\t    Downstream IP: 10.0.0.1\n\t    Downstream Interface Index: 0x00000007{}",
                dump(&unnumbered)
            )
        );
        let mut ip6 = vec![5, 0xdc, 3, 0];
        ip6.extend([0; 32]);
        ip6[19] = 1;
        ip6[35] = 2;
        ip6.extend(info);
        assert_eq!(
            downstream(&ip6),
            format!(
                "\n\t    MTU: 1500, Address-Type: IPv6 (3)\
                 \n\t    Downstream IP: ::1\n\t    Downstream Interface IP: ::2{}",
                dump(&ip6)
            )
        );
        let mut ip6 = vec![5, 0xdc, 4, 0];
        ip6.extend([0; 15]);
        ip6.extend([1, 0, 0, 0, 7]);
        ip6.extend(info);
        assert_eq!(
            downstream(&ip6),
            format!(
                "\n\t    MTU: 1500, Address-Type: IPv6 (4)\
                 \n\t    Downstream IP: ::1\n\t    Downstream Interface Index: 0x00000007{}",
                dump(&ip6)
            )
        );
        let unknown = [5, 0xdc, 9, 0];
        assert_eq!(
            downstream(&unknown),
            format!(
                "\n\t    MTU: 1500, Address-Type: unknown (9){}",
                dump(&unknown)
            )
        );
        let too_short = "\n\t      TLV is too short";
        assert_eq!(
            downstream(&ip4[..8]),
            format!(
                "\n\t    MTU: 1500, Address-Type: IPv4 (1){too_short}{}",
                dump(&ip4[..8])
            )
        );
        assert_eq!(
            downstream(&ip4[..12]),
            format!(
                "\n\t    MTU: 1500, Address-Type: IPv4 (1)\
                 \n\t    Downstream IP: 10.0.0.1\n\t    Downstream Interface IP: 10.0.0.2\
                 {too_short}{}",
                dump(&ip4[..12])
            )
        );
        assert_eq!(
            downstream(&ip4[..2]),
            format!("{too_short}{}", dump(&ip4[..2]))
        );
    }

    #[test]
    fn damaged_packets_do_not_panic() {
        let mut v6 = [0; 56];
        v6[15] = 1;
        let mut fec_value = Vec::new();
        for subtlv_type in [1, 2, 3, 4, 6, 7, 8, 9, 10, 12, 13] {
            let len = subtlv_expected_len(subtlv_type).expect("known");
            fec_value.extend(tlv(subtlv_type, &v6[..at(len)]));
        }
        let mut map = vec![5, 0xdc, 3, 0];
        map.extend([0; 36]);
        let packet = [
            header(1, 3, 1),
            tlv(1, &fec_value),
            tlv(2, &map),
            tlv(5, &[0, 0, 0, 9]),
            tlv(15, &[1, 2, 3, 4]),
            tlv(3, &[0; 5]),
        ]
        .concat();
        for cut in 0..=packet.len() {
            let mut data = packet[..cut].to_vec();
            for index in 0..data.len() {
                for value in [0, 1, 3, 0xff] {
                    let old = data[index];
                    data[index] = value;
                    print(&data, 2);
                    print_len(&data, 0xffff, 1);
                    data[index] = old;
                }
            }
            for vflag in 0..3 {
                print(&data, vflag);
                print_len(&data, u32::MAX, vflag);
            }
        }
    }
}
