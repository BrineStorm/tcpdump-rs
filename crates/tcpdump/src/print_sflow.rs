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
// Original code by Carles Kishimoto <carles.kishimoto@gmail.com>
//
// Expansion and refactoring by Rick Jones <rick.jones2@hp.com>
//
// specification: https://sflow.org/developers/specifications.php

//! sFlow, RFC 3176 and sFlow version 5. print-sflow.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u24, get_be_u32, get_be_u64, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Cmp, Invalid, Netdissect, PrintResult, nd_icheckmsg_u, nd_print};
use crate::util_print::{nd_print_invalid, print_unknown_data, tok2str};

/// The sizes of the structures of the original.
struct Size;

impl Size {
    const DATAGRAM: u32 = 28;
    const V6_DATAGRAM: u32 = 40;
    const SAMPLE_HEADER: u32 = 8;
    const FLOW_SAMPLE: u32 = 32;
    const EXPANDED_FLOW_SAMPLE: u32 = 44;
    const EXPANDED_FLOW_RAW: u32 = 16;
    const ETHERNET_FRAME: u32 = 24;
    const EXTENDED_SWITCH_DATA: u32 = 16;
    const COUNTER_RECORD: u32 = 8;
    const FLOW_RECORD: u32 = 8;
    const COUNTER_SAMPLE: u32 = 12;
    const EXPANDED_COUNTER_SAMPLE: u32 = 16;
    const GENERIC_COUNTER: u32 = 88;
    const ETHERNET_COUNTER: u32 = 52;
    const BASEVG_COUNTER: u32 = 80;
    const VLAN_COUNTER: u32 = 28;
    const PROCESSOR_COUNTER: u32 = 28;
}

const SFLOW_FLOW_SAMPLE: u32 = 1;
const SFLOW_COUNTER_SAMPLE: u32 = 2;
const SFLOW_EXPANDED_FLOW_SAMPLE: u32 = 3;
const SFLOW_EXPANDED_COUNTER_SAMPLE: u32 = 4;

/// print-sflow.c, sflow_format_values.
const SFLOW_FORMAT_VALUES: &[(u32, &str)] = &[
    (SFLOW_FLOW_SAMPLE, "flow sample"),
    (SFLOW_COUNTER_SAMPLE, "counter sample"),
    (SFLOW_EXPANDED_FLOW_SAMPLE, "expanded flow sample"),
    (SFLOW_EXPANDED_COUNTER_SAMPLE, "expanded counter sample"),
];

const SFLOW_FLOW_RAW_PACKET: u32 = 1;
const SFLOW_FLOW_ETHERNET_FRAME: u32 = 2;
const SFLOW_FLOW_IPV4_DATA: u32 = 3;
const SFLOW_FLOW_IPV6_DATA: u32 = 4;
const SFLOW_FLOW_EXTENDED_SWITCH_DATA: u32 = 1001;
const SFLOW_FLOW_EXTENDED_ROUTER_DATA: u32 = 1002;
const SFLOW_FLOW_EXTENDED_GATEWAY_DATA: u32 = 1003;
const SFLOW_FLOW_EXTENDED_USER_DATA: u32 = 1004;
const SFLOW_FLOW_EXTENDED_URL_DATA: u32 = 1005;
const SFLOW_FLOW_EXTENDED_MPLS_DATA: u32 = 1006;
const SFLOW_FLOW_EXTENDED_NAT_DATA: u32 = 1007;
const SFLOW_FLOW_EXTENDED_MPLS_TUNNEL: u32 = 1008;
const SFLOW_FLOW_EXTENDED_MPLS_VC: u32 = 1009;
const SFLOW_FLOW_EXTENDED_MPLS_FEC: u32 = 1010;
const SFLOW_FLOW_EXTENDED_MPLS_LVP_FEC: u32 = 1011;
const SFLOW_FLOW_EXTENDED_VLAN_TUNNEL: u32 = 1012;

/// print-sflow.c, sflow_flow_type_values.
const SFLOW_FLOW_TYPE_VALUES: &[(u32, &str)] = &[
    (SFLOW_FLOW_RAW_PACKET, "Raw packet"),
    (SFLOW_FLOW_ETHERNET_FRAME, "Ethernet frame"),
    (SFLOW_FLOW_IPV4_DATA, "IPv4 Data"),
    (SFLOW_FLOW_IPV6_DATA, "IPv6 Data"),
    (SFLOW_FLOW_EXTENDED_SWITCH_DATA, "Extended Switch data"),
    (SFLOW_FLOW_EXTENDED_ROUTER_DATA, "Extended Router data"),
    (SFLOW_FLOW_EXTENDED_GATEWAY_DATA, "Extended Gateway data"),
    (SFLOW_FLOW_EXTENDED_USER_DATA, "Extended User data"),
    (SFLOW_FLOW_EXTENDED_URL_DATA, "Extended URL data"),
    (SFLOW_FLOW_EXTENDED_MPLS_DATA, "Extended MPLS data"),
    (SFLOW_FLOW_EXTENDED_NAT_DATA, "Extended NAT data"),
    (SFLOW_FLOW_EXTENDED_MPLS_TUNNEL, "Extended MPLS tunnel"),
    (SFLOW_FLOW_EXTENDED_MPLS_VC, "Extended MPLS VC"),
    (SFLOW_FLOW_EXTENDED_MPLS_FEC, "Extended MPLS FEC"),
    (SFLOW_FLOW_EXTENDED_MPLS_LVP_FEC, "Extended MPLS LVP FEC"),
    (SFLOW_FLOW_EXTENDED_VLAN_TUNNEL, "Extended VLAN Tunnel"),
];

const SFLOW_HEADER_PROTOCOL_ETHERNET: u32 = 1;
const SFLOW_HEADER_PROTOCOL_IPV4: u32 = 11;
const SFLOW_HEADER_PROTOCOL_IPV6: u32 = 12;

/// print-sflow.c, sflow_flow_raw_protocol_values.
const SFLOW_FLOW_RAW_PROTOCOL_VALUES: &[(u32, &str)] = &[
    (SFLOW_HEADER_PROTOCOL_ETHERNET, "Ethernet"),
    (SFLOW_HEADER_PROTOCOL_IPV4, "IPv4"),
    (SFLOW_HEADER_PROTOCOL_IPV6, "IPv6"),
];

const SFLOW_COUNTER_GENERIC: u32 = 1;
const SFLOW_COUNTER_ETHERNET: u32 = 2;
const SFLOW_COUNTER_TOKEN_RING: u32 = 3;
const SFLOW_COUNTER_BASEVG: u32 = 4;
const SFLOW_COUNTER_VLAN: u32 = 5;
const SFLOW_COUNTER_PROCESSOR: u32 = 1001;

/// print-sflow.c, sflow_counter_type_values.
const SFLOW_COUNTER_TYPE_VALUES: &[(u32, &str)] = &[
    (SFLOW_COUNTER_GENERIC, "Generic counter"),
    (SFLOW_COUNTER_ETHERNET, "Ethernet counter"),
    (SFLOW_COUNTER_TOKEN_RING, "Token ring counter"),
    (SFLOW_COUNTER_BASEVG, "100 BaseVG counter"),
    (SFLOW_COUNTER_VLAN, "Vlan counter"),
    (SFLOW_COUNTER_PROCESSOR, "Processor counter"),
];

const SFLOW_IFACE_DIRECTION_UNKNOWN: u32 = 0;
const SFLOW_IFACE_DIRECTION_FULLDUPLEX: u32 = 1;
const SFLOW_IFACE_DIRECTION_HALFDUPLEX: u32 = 2;
const SFLOW_IFACE_DIRECTION_IN: u32 = 3;
const SFLOW_IFACE_DIRECTION_OUT: u32 = 4;

/// print-sflow.c, sflow_iface_direction_values.
const SFLOW_IFACE_DIRECTION_VALUES: &[(u32, &str)] = &[
    (SFLOW_IFACE_DIRECTION_UNKNOWN, "unknown"),
    (SFLOW_IFACE_DIRECTION_FULLDUPLEX, "full-duplex"),
    (SFLOW_IFACE_DIRECTION_HALFDUPLEX, "half-duplex"),
    (SFLOW_IFACE_DIRECTION_IN, "in"),
    (SFLOW_IFACE_DIRECTION_OUT, "out"),
];

/// The printers below jump to the label `invalid` of sflow_print where the
/// original returns 1.
type SflowResult = Result<(), Invalid>;

/// Jumps to `invalid` when `len` is less than `size`.
fn need(len: u32, size: u32) -> SflowResult {
    if len < size {
        return Err(Invalid::Jump);
    }
    Ok(())
}

/// print-sflow.c, print_sflow_counter_generic.
fn print_sflow_counter_generic(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::GENERIC_COUNTER)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    let u64_at = |at: usize| get_be_u64(data, p + at);
    let direction = u32_at(16)?;
    let dir_name = tok2str(SFLOW_IFACE_DIRECTION_VALUES, direction).unwrap_or("Unknown");
    nd_print!(
        ndo,
        "\n\t      ifindex {}, iftype {}, ifspeed {}, ifdirection {direction} ({dir_name})",
        u32_at(0)?,
        u32_at(4)?,
        u64_at(8)?
    )?;
    let status = u32_at(20)?;
    let up = |bit: u32| if bit & 1 != 0 { "up" } else { "down" };
    nd_print!(
        ndo,
        "\n\t      ifstatus {status}, adminstatus: {}, operstatus: {}",
        up(status),
        up(status >> 1)
    )?;
    nd_print!(
        ndo,
        "\n\t      In octets {}, unicast pkts {}, multicast pkts {}, broadcast pkts {}, discards {}",
        u64_at(24)?,
        u32_at(32)?,
        u32_at(36)?,
        u32_at(40)?,
        u32_at(44)?
    )?;
    nd_print!(
        ndo,
        "\n\t      In errors {}, unknown protos {}",
        u32_at(48)?,
        u32_at(52)?
    )?;
    nd_print!(
        ndo,
        "\n\t      Out octets {}, unicast pkts {}, multicast pkts {}, broadcast pkts {}, discards {}",
        u64_at(56)?,
        u32_at(64)?,
        u32_at(68)?,
        u32_at(72)?,
        u32_at(76)?
    )?;
    nd_print!(
        ndo,
        "\n\t      Out errors {}, promisc mode {}",
        u32_at(80)?,
        u32_at(84)?
    )?;
    Ok(())
}

/// print-sflow.c, print_sflow_counter_ethernet.
fn print_sflow_counter_ethernet(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::ETHERNET_COUNTER)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    nd_print!(
        ndo,
        "\n\t      align errors {}, fcs errors {}, single collision {}, multiple collision {}, test error {}",
        u32_at(0)?,
        u32_at(4)?,
        u32_at(8)?,
        u32_at(12)?,
        u32_at(16)?
    )?;
    nd_print!(
        ndo,
        "\n\t      deferred {}, late collision {}, excessive collision {}, mac trans error {}",
        u32_at(20)?,
        u32_at(24)?,
        u32_at(28)?,
        u32_at(32)?
    )?;
    nd_print!(
        ndo,
        "\n\t      carrier error {}, frames too long {}, mac receive errors {}, symbol errors {}",
        u32_at(36)?,
        u32_at(40)?,
        u32_at(44)?,
        u32_at(48)?
    )?;
    Ok(())
}

/// print-sflow.c, print_sflow_counter_basevg.
fn print_sflow_counter_basevg(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::BASEVG_COUNTER)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    let u64_at = |at: usize| get_be_u64(data, p + at);
    nd_print!(
        ndo,
        "\n\t      in high prio frames {}, in high prio octets {}",
        u32_at(0)?,
        u64_at(4)?
    )?;
    nd_print!(
        ndo,
        "\n\t      in norm prio frames {}, in norm prio octets {}",
        u32_at(12)?,
        u64_at(16)?
    )?;
    nd_print!(
        ndo,
        "\n\t      in ipm errors {}, oversized {}, in data errors {}, null addressed frames {}",
        u32_at(24)?,
        u32_at(28)?,
        u32_at(32)?,
        u32_at(36)?
    )?;
    nd_print!(
        ndo,
        "\n\t      out high prio frames {}, out high prio octets {}, trans into frames {}",
        u32_at(40)?,
        u64_at(44)?,
        u32_at(52)?
    )?;
    nd_print!(
        ndo,
        "\n\t      in hc high prio octets {}, in hc norm prio octets {}, out hc high prio octets {}",
        u64_at(56)?,
        u64_at(64)?,
        u64_at(72)?
    )?;
    Ok(())
}

/// print-sflow.c, print_sflow_counter_vlan.
fn print_sflow_counter_vlan(ndo: &mut Netdissect, data: &[u8], p: usize, len: u32) -> SflowResult {
    need(len, Size::VLAN_COUNTER)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    nd_print!(
        ndo,
        "\n\t      vlan_id {}, octets {}, unicast_pkt {}, multicast_pkt {}, broadcast_pkt {}, discards {}",
        u32_at(0)?,
        get_be_u64(data, p + 4)?,
        u32_at(12)?,
        u32_at(16)?,
        u32_at(20)?,
        u32_at(24)?
    )?;
    Ok(())
}

/// print-sflow.c, print_sflow_counter_processor. The original prints
/// the free memory as a second "total_mem".
fn print_sflow_counter_processor(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::PROCESSOR_COUNTER)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    nd_print!(
        ndo,
        "\n\t      5sec {}, 1min {}, 5min {}, total_mem {}, total_mem {}",
        u32_at(0)?,
        u32_at(4)?,
        u32_at(8)?,
        get_be_u64(data, p + 12)?,
        get_be_u64(data, p + 20)?
    )?;
    Ok(())
}

/// Prints `records` counter records in the `len` bytes left from `p`.
/// print-sflow.c, sflow_print_counter_records.
fn sflow_print_counter_records(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
    records: u32,
) -> SflowResult {
    let mut tptr = p;
    let mut tlen = len;
    for _ in 0..records {
        need(tlen, Size::COUNTER_RECORD)?;
        let format = get_be_u32(data, tptr)?;
        let counter_type = format & 0x0fff;
        // The original shifts by 20 here and by 12 for the flow records.
        let enterprise = format >> 20;
        let counter_len = get_be_u32(data, tptr + 4)?;
        let name = if enterprise == 0 {
            tok2str(SFLOW_COUNTER_TYPE_VALUES, counter_type).unwrap_or("Unknown")
        } else {
            "Unknown"
        };
        nd_print!(
            ndo,
            "\n\t    enterprise {enterprise}, {name} ({counter_type}) length {counter_len}"
        )?;
        tptr += Size::COUNTER_RECORD as usize;
        tlen -= Size::COUNTER_RECORD;
        need(tlen, counter_len)?;
        if enterprise == 0 {
            match counter_type {
                SFLOW_COUNTER_GENERIC => print_sflow_counter_generic(ndo, data, tptr, tlen)?,
                SFLOW_COUNTER_ETHERNET => print_sflow_counter_ethernet(ndo, data, tptr, tlen)?,
                // print_sflow_counter_token_ring prints nothing.
                SFLOW_COUNTER_TOKEN_RING => {}
                SFLOW_COUNTER_BASEVG => print_sflow_counter_basevg(ndo, data, tptr, tlen)?,
                SFLOW_COUNTER_VLAN => print_sflow_counter_vlan(ndo, data, tptr, tlen)?,
                SFLOW_COUNTER_PROCESSOR => {
                    print_sflow_counter_processor(ndo, data, tptr, tlen)?;
                }
                _ => {
                    if ndo.vflag <= 1 {
                        print_unknown_data(ndo, data, tptr, "\n\t\t", counter_len)?;
                    }
                }
            }
        }
        tptr += counter_len as usize;
        tlen -= counter_len;
    }
    Ok(())
}

/// print-sflow.c, sflow_print_counter_sample.
fn sflow_print_counter_sample(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::COUNTER_SAMPLE)?;
    let nrecords = get_be_u32(data, p + 8)?;
    nd_print!(
        ndo,
        " seqnum {}, type {}, idx {}, records {nrecords}",
        get_be_u32(data, p)?,
        get_u8(data, p + 4)?,
        get_be_u24(data, p + 5)?
    )?;
    let size = Size::COUNTER_SAMPLE;
    sflow_print_counter_records(ndo, data, p + size as usize, len - size, nrecords)
}

/// print-sflow.c, sflow_print_expanded_counter_sample.
fn sflow_print_expanded_counter_sample(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::EXPANDED_COUNTER_SAMPLE)?;
    let nrecords = get_be_u32(data, p + 12)?;
    nd_print!(
        ndo,
        " seqnum {}, type {}, idx {}, records {nrecords}",
        get_be_u32(data, p)?,
        get_be_u32(data, p + 4)?,
        get_be_u32(data, p + 8)?
    )?;
    let size = Size::EXPANDED_COUNTER_SAMPLE;
    sflow_print_counter_records(ndo, data, p + size as usize, len - size, nrecords)
}

/// print-sflow.c, print_sflow_raw_packet.
fn print_sflow_raw_packet(ndo: &mut Netdissect, data: &[u8], p: usize, len: u32) -> SflowResult {
    need(len, Size::EXPANDED_FLOW_RAW)?;
    let protocol = get_be_u32(data, p)?;
    let name = tok2str(SFLOW_FLOW_RAW_PROTOCOL_VALUES, protocol).unwrap_or("Unknown");
    nd_print!(
        ndo,
        "\n\t      protocol {name} ({protocol}), length {}, stripped bytes {}, header_size {}",
        get_be_u32(data, p + 4)?,
        get_be_u32(data, p + 8)?,
        get_be_u32(data, p + 12)?
    )?;
    Ok(())
}

/// print-sflow.c, print_sflow_ethernet_frame.
fn print_sflow_ethernet_frame(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::ETHERNET_FRAME)?;
    nd_print!(
        ndo,
        "\n\t      frame len {}, type {}",
        get_be_u32(data, p)?,
        get_be_u32(data, p + 20)?
    )?;
    Ok(())
}

/// print-sflow.c, print_sflow_extended_switch_data.
fn print_sflow_extended_switch_data(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::EXTENDED_SWITCH_DATA)?;
    nd_print!(
        ndo,
        "\n\t      src vlan {}, src pri {}, dst vlan {}, dst pri {}",
        get_be_u32(data, p)?,
        get_be_u32(data, p + 4)?,
        get_be_u32(data, p + 8)?,
        get_be_u32(data, p + 12)?
    )?;
    Ok(())
}

/// Prints `records` flow records in the `len` bytes left from `p`.
/// print-sflow.c, sflow_print_flow_records.
fn sflow_print_flow_records(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
    records: u32,
) -> SflowResult {
    let mut tptr = p;
    let mut tlen = len;
    for _ in 0..records {
        need(tlen, Size::FLOW_RECORD)?;
        let format = get_be_u32(data, tptr)?;
        let flow_type = format & 0x0fff;
        let enterprise = format >> 12;
        let flow_len = get_be_u32(data, tptr + 4)?;
        let name = if enterprise == 0 {
            tok2str(SFLOW_FLOW_TYPE_VALUES, flow_type).unwrap_or("Unknown")
        } else {
            "Unknown"
        };
        nd_print!(
            ndo,
            "\n\t    enterprise {enterprise} {name} ({flow_type}) length {flow_len}"
        )?;
        tptr += Size::FLOW_RECORD as usize;
        tlen -= Size::FLOW_RECORD;
        need(tlen, flow_len)?;
        if enterprise == 0 {
            match flow_type {
                SFLOW_FLOW_RAW_PACKET => print_sflow_raw_packet(ndo, data, tptr, tlen)?,
                SFLOW_FLOW_EXTENDED_SWITCH_DATA => {
                    print_sflow_extended_switch_data(ndo, data, tptr, tlen)?;
                }
                SFLOW_FLOW_ETHERNET_FRAME => print_sflow_ethernet_frame(ndo, data, tptr, tlen)?,
                // The original has no decoder for these.
                SFLOW_FLOW_IPV4_DATA
                | SFLOW_FLOW_IPV6_DATA
                | SFLOW_FLOW_EXTENDED_ROUTER_DATA..=SFLOW_FLOW_EXTENDED_VLAN_TUNNEL => {}
                _ => {
                    if ndo.vflag <= 1 {
                        print_unknown_data(ndo, data, tptr, "\n\t\t", flow_len)?;
                    }
                }
            }
        }
        tptr += flow_len as usize;
        tlen -= flow_len;
    }
    Ok(())
}

/// print-sflow.c, sflow_print_flow_sample.
fn sflow_print_flow_sample(ndo: &mut Netdissect, data: &[u8], p: usize, len: u32) -> SflowResult {
    need(len, Size::FLOW_SAMPLE)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    let nrecords = u32_at(28)?;
    nd_print!(
        ndo,
        " seqnum {}, type {}, idx {}, rate {}, pool {}, drops {}, input {} output {} records {nrecords}",
        u32_at(0)?,
        get_u8(data, p + 4)?,
        get_be_u24(data, p + 5)?,
        u32_at(8)?,
        u32_at(12)?,
        u32_at(16)?,
        u32_at(20)?,
        u32_at(24)?
    )?;
    let size = Size::FLOW_SAMPLE;
    sflow_print_flow_records(ndo, data, p + size as usize, len - size, nrecords)
}

/// print-sflow.c, sflow_print_expanded_flow_sample.
fn sflow_print_expanded_flow_sample(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
) -> SflowResult {
    need(len, Size::EXPANDED_FLOW_SAMPLE)?;
    let u32_at = |at: usize| get_be_u32(data, p + at);
    let nrecords = u32_at(40)?;
    nd_print!(
        ndo,
        " seqnum {}, type {}, idx {}, rate {}, pool {}, drops {}, records {nrecords}",
        u32_at(0)?,
        u32_at(4)?,
        u32_at(8)?,
        u32_at(12)?,
        u32_at(16)?,
        u32_at(20)?
    )?;
    let size = Size::EXPANDED_FLOW_SAMPLE;
    sflow_print_flow_records(ndo, data, p + size as usize, len - size, nrecords)
}

/// The printer for sFlow. print-sflow.c, sflow_print.
pub fn sflow_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "sflow";
    // Where the label `invalid` checks the rest of the datagram.
    let mut tptr = 0;
    let mut tlen = len;
    match datagram_print(ndo, pptr, len, &mut tptr, &mut tlen) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => {
            nd_print_invalid(ndo)?;
            tcheck_len_longjmp(pptr, tptr, tlen as usize)?;
            Ok(())
        }
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// sflow_print up to its label `invalid`.
fn datagram_print(
    ndo: &mut Netdissect,
    data: &[u8],
    len: u32,
    tptr: &mut usize,
    tlen: &mut u32,
) -> SflowResult {
    let version = get_be_u32(data, 0)?;
    let ip_version = get_be_u32(data, 4)?;
    if (len < Size::DATAGRAM && ip_version == 1) || (len < Size::V6_DATAGRAM && ip_version == 2) {
        nd_print!(ndo, "sFlowv{version}")?;
        nd_print!(ndo, " [length {len} < {}]", Size::DATAGRAM)?;
        nd_print_invalid(ndo)?;
        return Ok(());
    }
    tcheck_len_longjmp(data, 0, Size::DATAGRAM as usize)?;

    // Sanity checking of the header.
    if version != 5 {
        nd_print!(ndo, "sFlow version {version} packet not supported")?;
        return Ok(());
    }

    if ndo.vflag < 1 {
        let (family, agent, agent_id) = if ip_version == 1 {
            (
                "IPv4",
                get_ipaddr_string(ndo, data, 8)?,
                get_be_u32(data, 12)?,
            )
        } else {
            (
                "IPv6",
                get_ip6addr_string(ndo, data, 8)?,
                get_be_u32(data, 24)?,
            )
        };
        nd_print!(
            ndo,
            "sFlowv{version}, {family} agent {agent}, agent-id {agent_id}, length {len}"
        )?;
        return Ok(());
    }

    // Everything is decoded from here on.
    let (family, agent, fields, size) = if ip_version == 1 {
        ("IPv4", get_ipaddr_string(ndo, data, 8)?, 12, Size::DATAGRAM)
    } else {
        (
            "IPv6",
            get_ip6addr_string(ndo, data, 8)?,
            24,
            Size::V6_DATAGRAM,
        )
    };
    let mut nsamples = get_be_u32(data, fields + 12)?;
    nd_print!(
        ndo,
        "sFlowv{version}, {family} agent {agent}, agent-id {}, seqnum {}, uptime {}, samples {nsamples}, length {len}",
        get_be_u32(data, fields)?,
        get_be_u32(data, fields + 4)?,
        get_be_u32(data, fields + 8)?
    )?;
    // Skips the common header.
    nd_icheckmsg_u(ndo, "tlen", *tlen, Cmp::Lt, size)?;
    *tptr += size as usize;
    *tlen -= size;

    while nsamples > 0 && *tlen > 0 {
        let sample_type = get_be_u32(data, *tptr)? & 0x0fff;
        let sample_len = get_be_u32(data, *tptr + 4)?;
        need(*tlen, Size::SAMPLE_HEADER)?;
        *tptr += Size::SAMPLE_HEADER as usize;
        *tlen -= Size::SAMPLE_HEADER;

        let name = tok2str(SFLOW_FORMAT_VALUES, sample_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t{name} ({sample_type}), length {sample_len},")?;

        // Basic sanity check.
        if sample_type == 0 || sample_len == 0 {
            return Ok(());
        }
        need(*tlen, sample_len)?;
        // Whether the sample is captured in full.
        tcheck_len_longjmp(data, *tptr, sample_len as usize)?;

        let (p, l) = (*tptr, *tlen);
        match sample_type {
            SFLOW_FLOW_SAMPLE => sflow_print_flow_sample(ndo, data, p, l)?,
            SFLOW_COUNTER_SAMPLE => sflow_print_counter_sample(ndo, data, p, l)?,
            SFLOW_EXPANDED_FLOW_SAMPLE => sflow_print_expanded_flow_sample(ndo, data, p, l)?,
            SFLOW_EXPANDED_COUNTER_SAMPLE => {
                sflow_print_expanded_counter_sample(ndo, data, p, l)?;
            }
            _ => {
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, data, p, "\n\t    ", sample_len)?;
                }
            }
        }
        *tptr += sample_len as usize;
        *tlen -= sample_len;
        nsamples -= 1;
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
            let _ = sflow_print(&mut ndo, data, len);
        }
        String::from_utf8(out).expect("text")
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    /// An IPv4 datagram header with agent 192.0.2.1 and `samples`.
    fn header(samples: u32) -> Vec<u8> {
        words(&[5, 1, 0xc000_0201, 7, 8, 9, samples])
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-sflow.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_sflow.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 34);
        for (rust, table) in [
            (SFLOW_FORMAT_VALUES, "sflow_format_values"),
            (SFLOW_FLOW_TYPE_VALUES, "sflow_flow_type_values"),
            (
                SFLOW_FLOW_RAW_PROTOCOL_VALUES,
                "sflow_flow_raw_protocol_values",
            ),
            (SFLOW_COUNTER_TYPE_VALUES, "sflow_counter_type_values"),
            (SFLOW_IFACE_DIRECTION_VALUES, "sflow_iface_direction_values"),
        ] {
            assert_eq!(
                values(rust),
                c_table_values(&source, table, &defines),
                "{table}"
            );
        }
        for (name, size) in [
            ("sflow_datagram_t", Size::DATAGRAM),
            ("sflow_v6_datagram_t", Size::V6_DATAGRAM),
            ("sflow_sample_header", Size::SAMPLE_HEADER),
            ("sflow_flow_sample_t", Size::FLOW_SAMPLE),
            ("sflow_expanded_flow_sample_t", Size::EXPANDED_FLOW_SAMPLE),
            ("sflow_expanded_flow_raw_t", Size::EXPANDED_FLOW_RAW),
            ("sflow_ethernet_frame_t", Size::ETHERNET_FRAME),
            ("sflow_extended_switch_data_t", Size::EXTENDED_SWITCH_DATA),
            ("sflow_counter_record_t", Size::COUNTER_RECORD),
            ("sflow_flow_record_t", Size::FLOW_RECORD),
            ("sflow_counter_sample_t", Size::COUNTER_SAMPLE),
            (
                "sflow_expanded_counter_sample_t",
                Size::EXPANDED_COUNTER_SAMPLE,
            ),
            ("sflow_generic_counter_t", Size::GENERIC_COUNTER),
            ("sflow_ethernet_counter_t", Size::ETHERNET_COUNTER),
            ("sflow_100basevg_counter_t", Size::BASEVG_COUNTER),
            ("sflow_vlan_counter_t", Size::VLAN_COUNTER),
            ("sflow_processor_counter_t", Size::PROCESSOR_COUNTER),
        ] {
            assert_eq!(c_struct_size(&source, name), size, "{name}");
        }
    }

    #[test]
    fn a_short_or_old_datagram_is_not_decoded() {
        assert_eq!(
            print(&header(0), 20, 1),
            "sFlowv5 [length 20 < 28] (invalid)"
        );
        let old = words(&[4, 1, 0, 0, 0, 0, 0]);
        assert_eq!(print(&old, 28, 1), "sFlow version 4 packet not supported");
        assert_eq!(
            print(&header(0), 28, 0),
            "sFlowv5, IPv4 agent 192.0.2.1, agent-id 7, length 28"
        );
    }

    #[test]
    fn an_unknown_ip_version_is_read_as_ipv6() {
        let mut data = words(&[5, 3]);
        data.resize(40, 0);
        assert_eq!(
            print(&data, 28, 1),
            "sFlowv5, IPv6 agent ::, agent-id 0, seqnum 0, uptime 0, samples 0, length 28 \
             [tlen 28 < 40] (invalid)"
        );
    }

    #[test]
    fn counter_records_are_decoded() {
        let mut data = header(1);
        data.extend(words(&[2, 48, 1, 2, 1, 1001, 28, 1, 2, 3, 0, 4, 0, 5]));
        assert_eq!(
            print(&data, 84, 1),
            "sFlowv5, IPv4 agent 192.0.2.1, agent-id 7, seqnum 8, uptime 9, samples 1, length 84\
             \n\tcounter sample (2), length 48, seqnum 1, type 0, idx 2, records 1\
             \n\t    enterprise 0, Processor counter (1001) length 28\
             \n\t      5sec 1, 1min 2, 5min 3, total_mem 4, total_mem 5"
        );
    }

    #[test]
    fn a_record_past_the_datagram_is_invalid() {
        let mut data = header(1);
        data.extend(words(&[1, 40, 1, 0, 0, 0, 0, 0, 0, 1, 3, 9]));
        assert_eq!(
            print(&data, 76, 1),
            "sFlowv5, IPv4 agent 192.0.2.1, agent-id 7, seqnum 8, uptime 9, samples 1, length 76\
             \n\tflow sample (1), length 40, seqnum 1, type 0, idx 0, rate 0, pool 0, drops 0, \
             input 0 output 0 records 1\
             \n\t    enterprise 0 IPv4 Data (3) length 9 (invalid)"
        );
    }
}
