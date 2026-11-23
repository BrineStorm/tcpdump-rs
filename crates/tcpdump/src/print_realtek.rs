// Copyright (c) 2007 - Andrey "nording" Chernyak <andrew@nording.ru>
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
// Format and print Realtek Remote Control Protocol (RRCP), Realtek
// Loop Detection Protocol (RLDP), and Realtek Echo Protocol (REP) packets,
// as well as tag formats used by some Realtek switch chips to supply
// tag information to a host CPU for a switch.

//! The protocols of Realtek switches with their own Ethernet type, such
//! as RRCP and the loop detection. print-realtek.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{get_be_u16, get_be_u32, get_le_u16, get_le_u32, get_u8};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, nd_print};
use crate::util_print::tok2str;

/// The offset of the protocol, with possibly other data, in 1 byte.
const RTL_PROTOCOL_OFFSET: usize = 0;

const RTL_PROTOCOL_RRCP: u8 = 0x01;
const RTL_PROTOCOL_REP: u8 = 0x02;
const RTL_PROTOCOL_RLDP: u8 = 0x03;
const RTL_PROTOCOL_RLDP2: u8 = 0x23;
const RTL_PROTOCOL_XXX_DSA: u8 = 0x04;
const RTL_PROTOCOL_8306_DSA: u8 = 0x90;
const RTL_PROTOCOL_8366RB_DSA: u8 = 0xA0;

const RRCP_OPCODE_ISREPLY_OFFSET: usize = 1;
const RRCP_OPCODE_MASK: u8 = 0x7F;
const RRCP_ISREPLY: u8 = 0x80;

const RRCP_OPCODE_HELLO: u8 = 0x00;
const RRCP_OPCODE_GET_CONFIGURATION: u8 = 0x01;
const RRCP_OPCODE_SET_CONFIGURATION: u8 = 0x02;

const RRCP_AUTHKEY_OFFSET: usize = 2;
const RRCP_REG_ADDR_OFFSET: usize = 4;
const RRCP_REG_DATA_OFFSET: usize = 6;
const RRCP_COOKIE1_OFFSET: usize = 10;
const RRCP_COOKIE2_OFFSET: usize = 14;
const RRCP_DOWNLINK_PORT_OFFSET: usize = 4;
const RRCP_UPLINK_PORT_OFFSET: usize = 5;
const RRCP_UPLINK_MAC_OFFSET: usize = 6;
const RRCP_CHIP_ID_OFFSET: usize = 12;
const RRCP_VENDOR_ID_OFFSET: usize = 14;

const OPCODE_VALUES: &[(u8, &str)] = &[
    (RRCP_OPCODE_HELLO, "hello"),
    (RRCP_OPCODE_GET_CONFIGURATION, "get"),
    (RRCP_OPCODE_SET_CONFIGURATION, "set"),
];

/// print-realtek.c, rrcp_print.
fn rrcp_print(ndo: &mut Netdissect, cp: &[u8]) -> PrintResult {
    ndo.protocol = "rrcp";
    let first = get_u8(cp, RRCP_OPCODE_ISREPLY_OFFSET)?;
    let rrcp_opcode = first & RRCP_OPCODE_MASK;
    let is_reply = first & RRCP_ISREPLY != 0;
    let kind = if is_reply { "reply" } else { "query" };
    match tok2str(OPCODE_VALUES, rrcp_opcode) {
        Some(name) => nd_print!(ndo, "RRCP {kind}: {name}")?,
        None => nd_print!(ndo, "RRCP {kind}: unknown opcode (0x{rrcp_opcode:02x})")?,
    }
    let configuration = matches!(
        rrcp_opcode,
        RRCP_OPCODE_GET_CONFIGURATION | RRCP_OPCODE_SET_CONFIGURATION
    );
    if configuration {
        let addr = get_le_u16(cp, RRCP_REG_ADDR_OFFSET)?;
        let data = get_le_u32(cp, RRCP_REG_DATA_OFFSET)?;
        nd_print!(ndo, " addr=0x{addr:04x}, data=0x{data:08x}")?;
    }
    nd_print!(ndo, ", auth=0x{:04x}", get_be_u16(cp, RRCP_AUTHKEY_OFFSET)?)?;
    if rrcp_opcode == RRCP_OPCODE_HELLO && is_reply {
        let downlink = get_u8(cp, RRCP_DOWNLINK_PORT_OFFSET)?;
        let uplink = get_u8(cp, RRCP_UPLINK_PORT_OFFSET)?;
        let mac = get_etheraddr_string(ndo, cp, RRCP_UPLINK_MAC_OFFSET)?;
        let vendor = get_be_u32(cp, RRCP_VENDOR_ID_OFFSET)?;
        let chip = get_be_u16(cp, RRCP_CHIP_ID_OFFSET)?;
        nd_print!(
            ndo,
            " downlink_port={downlink}, uplink_port={uplink}, uplink_mac={mac}, \
             vendor_id={vendor:08x} ,chip_id={chip:04x} "
        )?;
    } else if configuration {
        let cookie2 = get_be_u32(cp, RRCP_COOKIE2_OFFSET)?;
        let cookie1 = get_be_u32(cp, RRCP_COOKIE1_OFFSET)?;
        nd_print!(ndo, ", cookie=0x{cookie2:08x}{cookie1:08x} ")?;
    }
    Ok(())
}

/// Prints a frame of the Realtek Ethernet type. print-realtek.c,
/// rtl_print.
pub fn rtl_print(
    ndo: &mut Netdissect,
    cp: &[u8],
    src: Option<&LladdrInfo>,
    dst: Option<&LladdrInfo>,
) -> PrintResult {
    ndo.protocol = "rtl";
    if let (Some(src), Some(dst)) = (src, dst) {
        let (src, dst) = (src.string(ndo)?, dst.string(ndo)?);
        nd_print!(ndo, "{src} > {dst}, ")?;
    }
    let rtl_proto = get_u8(cp, RTL_PROTOCOL_OFFSET)?;
    match rtl_proto {
        RTL_PROTOCOL_RRCP => rrcp_print(ndo, cp),
        // REP and RLDP packets have no payload.
        RTL_PROTOCOL_REP => nd_print!(ndo, "REP"),
        RTL_PROTOCOL_RLDP | RTL_PROTOCOL_RLDP2 => nd_print!(ndo, "RLDP"),
        RTL_PROTOCOL_XXX_DSA => nd_print!(ndo, "Realtek 8-byte DSA tag"),
        _ if rtl_proto & 0xF0 == RTL_PROTOCOL_8306_DSA => {
            nd_print!(ndo, "Realtek RTL8306 4-byte DSA tag")
        }
        _ if rtl_proto & 0xF0 == RTL_PROTOCOL_8366RB_DSA => {
            nd_print!(ndo, "Realtek RTL8366RB 4-byte DSA tag")
        }
        _ => nd_print!(ndo, "Realtek unknown type 0x{rtl_proto:02x}"),
    }
}
