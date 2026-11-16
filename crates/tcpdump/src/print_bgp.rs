// Copyright (C) 1999 WIDE Project.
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
// 3. Neither the name of the project nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
// Extensively modified by Hannes Gredler (hannes@gredler.at) for more
// complete BGP support.
//
// specification: RFC 4271

//! Border Gateway Protocol (BGP), after print-bgp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::af::AF_VALUES;
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck, trunc_here};
use crate::print::not_implemented;
use crate::print_ascii::hex_print;
use crate::util_print::{nd_print_invalid, nd_print_trunc, nd_printn, print_unknown_data, tok2str};

/// The common header of the messages, struct bgp.
pub const BGP_SIZE: usize = 19;
const BGP_LEN: usize = 16;
const BGP_TYPE: usize = 18;
const BGP_MARKER: [u8; 16] = [0xff; 16];

pub const BGP_OPEN: u8 = 1;
pub const BGP_UPDATE: u8 = 2;
pub const BGP_NOTIFICATION: u8 = 3;
pub const BGP_KEEPALIVE: u8 = 4;
pub const BGP_ROUTE_REFRESH: u8 = 5;

const BGP_MSG_VALUES: &[(u8, &str)] = &[
    (BGP_OPEN, "Open"),
    (BGP_UPDATE, "Update"),
    (BGP_NOTIFICATION, "Notification"),
    (BGP_KEEPALIVE, "Keepalive"),
    (BGP_ROUTE_REFRESH, "Route Refresh"),
];

/// struct bgp_open after the common header.
pub const BGP_OPEN_SIZE: usize = 29;
const BGPO_VERSION: usize = 19;
const BGPO_MYAS: usize = 20;
const BGPO_HOLDTIME: usize = 22;
const BGPO_ID: usize = 24;
const BGPO_OPTLEN: usize = 28;

pub const BGP_OPT_SIZE: usize = 2;
pub const BGP_CAP_HEADER_SIZE: usize = 2;

/// struct bgp_notification after the common header.
pub const BGP_NOTIFICATION_SIZE: usize = 21;
const BGPN_MAJOR: usize = 19;
const BGPN_MINOR: usize = 20;

/// struct bgp_route_refresh after the common header.
pub const BGP_ROUTE_REFRESH_SIZE: usize = 23;
const BGP_ROUTE_REFRESH_AFI: usize = 19;
const BGP_ROUTE_REFRESH_SAFI: usize = 22;

pub const BGPTYPE_ORIGIN: u8 = 1;
pub const BGPTYPE_AS_PATH: u8 = 2;
pub const BGPTYPE_NEXT_HOP: u8 = 3;
pub const BGPTYPE_MULTI_EXIT_DISC: u8 = 4;
pub const BGPTYPE_LOCAL_PREF: u8 = 5;
pub const BGPTYPE_ATOMIC_AGGREGATE: u8 = 6;
pub const BGPTYPE_AGGREGATOR: u8 = 7;
pub const BGPTYPE_COMMUNITIES: u8 = 8;
pub const BGPTYPE_ORIGINATOR_ID: u8 = 9;
pub const BGPTYPE_CLUSTER_LIST: u8 = 10;
pub const BGPTYPE_DPA: u8 = 11;
pub const BGPTYPE_ADVERTISERS: u8 = 12;
pub const BGPTYPE_RCID_PATH: u8 = 13;
pub const BGPTYPE_MP_REACH_NLRI: u8 = 14;
pub const BGPTYPE_MP_UNREACH_NLRI: u8 = 15;
pub const BGPTYPE_EXTD_COMMUNITIES: u8 = 16;
pub const BGPTYPE_AS4_PATH: u8 = 17;
pub const BGPTYPE_AGGREGATOR4: u8 = 18;
pub const BGPTYPE_PMSI_TUNNEL: u8 = 22;
pub const BGPTYPE_TUNNEL_ENCAP: u8 = 23;
pub const BGPTYPE_TRAFFIC_ENG: u8 = 24;
pub const BGPTYPE_IPV6_EXTD_COMMUNITIES: u8 = 25;
pub const BGPTYPE_AIGP: u8 = 26;
pub const BGPTYPE_PE_DISTINGUISHER_LABEL: u8 = 27;
pub const BGPTYPE_ENTROPY_LABEL: u8 = 28;
pub const BGPTYPE_LARGE_COMMUNITY: u8 = 32;
pub const BGPTYPE_ATTR_SET: u8 = 128;

const BGP_ATTR_VALUES: &[(u8, &str)] = &[
    (BGPTYPE_ORIGIN, "Origin"),
    (BGPTYPE_AS_PATH, "AS Path"),
    (BGPTYPE_AS4_PATH, "AS4 Path"),
    (BGPTYPE_NEXT_HOP, "Next Hop"),
    (BGPTYPE_MULTI_EXIT_DISC, "Multi Exit Discriminator"),
    (BGPTYPE_LOCAL_PREF, "Local Preference"),
    (BGPTYPE_ATOMIC_AGGREGATE, "Atomic Aggregate"),
    (BGPTYPE_AGGREGATOR, "Aggregator"),
    (BGPTYPE_AGGREGATOR4, "Aggregator4"),
    (BGPTYPE_COMMUNITIES, "Community"),
    (BGPTYPE_ORIGINATOR_ID, "Originator ID"),
    (BGPTYPE_CLUSTER_LIST, "Cluster List"),
    (BGPTYPE_DPA, "DPA"),
    (BGPTYPE_ADVERTISERS, "Advertisers"),
    (BGPTYPE_RCID_PATH, "RCID Path / Cluster ID"),
    (BGPTYPE_MP_REACH_NLRI, "Multi-Protocol Reach NLRI"),
    (BGPTYPE_MP_UNREACH_NLRI, "Multi-Protocol Unreach NLRI"),
    (BGPTYPE_EXTD_COMMUNITIES, "Extended Community"),
    (BGPTYPE_PMSI_TUNNEL, "PMSI Tunnel"),
    (BGPTYPE_TUNNEL_ENCAP, "Tunnel Encapsulation"),
    (BGPTYPE_TRAFFIC_ENG, "Traffic Engineering"),
    (BGPTYPE_IPV6_EXTD_COMMUNITIES, "IPv6 Extended Community"),
    (BGPTYPE_AIGP, "Accumulated IGP Metric"),
    (BGPTYPE_PE_DISTINGUISHER_LABEL, "PE Distinguisher Label"),
    (BGPTYPE_ENTROPY_LABEL, "Entropy Label"),
    (BGPTYPE_LARGE_COMMUNITY, "Large Community"),
    (BGPTYPE_ATTR_SET, "Attribute Set"),
    (255, "Reserved for development"),
];

pub const BGP_AS_SET: u8 = 1;
pub const BGP_AS_SEQUENCE: u8 = 2;
pub const BGP_CONFED_AS_SEQUENCE: u8 = 3;
pub const BGP_CONFED_AS_SET: u8 = 4;

const BGP_AS_PATH_SEGMENT_OPEN_VALUES: &[(u8, &str)] = &[
    (BGP_AS_SEQUENCE, ""),
    (BGP_AS_SET, "{ "),
    (BGP_CONFED_AS_SEQUENCE, "( "),
    (BGP_CONFED_AS_SET, "({ "),
];

const BGP_AS_PATH_SEGMENT_CLOSE_VALUES: &[(u8, &str)] = &[
    (BGP_AS_SEQUENCE, ""),
    (BGP_AS_SET, "}"),
    (BGP_CONFED_AS_SEQUENCE, ")"),
    (BGP_CONFED_AS_SET, "})"),
];

pub const BGP_OPT_AUTH: u8 = 1;
pub const BGP_OPT_CAP: u8 = 2;

const BGP_OPT_VALUES: &[(u8, &str)] = &[
    (BGP_OPT_AUTH, "Authentication Information"),
    (BGP_OPT_CAP, "Capabilities Advertisement"),
];

pub const BGP_CAPCODE_MP: u8 = 1;
pub const BGP_CAPCODE_RR: u8 = 2;
pub const BGP_CAPCODE_ORF: u8 = 3;
pub const BGP_CAPCODE_MR: u8 = 4;
pub const BGP_CAPCODE_EXT_NH: u8 = 5;
pub const BGP_CAPCODE_ML: u8 = 8;
pub const BGP_CAPCODE_RESTART: u8 = 64;
pub const BGP_CAPCODE_AS_NEW: u8 = 65;
pub const BGP_CAPCODE_DYN_CAP: u8 = 67;
pub const BGP_CAPCODE_MULTISESS: u8 = 68;
pub const BGP_CAPCODE_ADD_PATH: u8 = 69;
pub const BGP_CAPCODE_ENH_RR: u8 = 70;
pub const BGP_CAPCODE_LLGR: u8 = 71;
pub const BGP_CAPCODE_RR_CISCO: u8 = 128;

const BGP_CAPCODE_VALUES: &[(u8, &str)] = &[
    (BGP_CAPCODE_MP, "Multiprotocol Extensions"),
    (BGP_CAPCODE_RR, "Route Refresh"),
    (BGP_CAPCODE_ORF, "Cooperative Route Filtering"),
    (BGP_CAPCODE_MR, "Multiple Routes to a Destination"),
    (BGP_CAPCODE_EXT_NH, "Extended Next Hop Encoding"),
    (BGP_CAPCODE_ML, "Multiple Labels"),
    (BGP_CAPCODE_RESTART, "Graceful Restart"),
    (BGP_CAPCODE_AS_NEW, "32-Bit AS Number"),
    (BGP_CAPCODE_DYN_CAP, "Dynamic Capability"),
    (BGP_CAPCODE_MULTISESS, "Multisession BGP"),
    (BGP_CAPCODE_ADD_PATH, "Multiple Paths"),
    (BGP_CAPCODE_ENH_RR, "Enhanced Route Refresh"),
    (BGP_CAPCODE_LLGR, "Long-lived Graceful Restart"),
    (BGP_CAPCODE_RR_CISCO, "Route Refresh (Cisco)"),
];

pub const BGP_NOTIFY_MAJOR_MSG: u8 = 1;
pub const BGP_NOTIFY_MAJOR_OPEN: u8 = 2;
pub const BGP_NOTIFY_MAJOR_UPDATE: u8 = 3;
pub const BGP_NOTIFY_MAJOR_HOLDTIME: u8 = 4;
pub const BGP_NOTIFY_MAJOR_FSM: u8 = 5;
pub const BGP_NOTIFY_MAJOR_CEASE: u8 = 6;
pub const BGP_NOTIFY_MAJOR_CAP: u8 = 7;

const BGP_NOTIFY_MAJOR_VALUES: &[(u8, &str)] = &[
    (BGP_NOTIFY_MAJOR_MSG, "Message Header Error"),
    (BGP_NOTIFY_MAJOR_OPEN, "OPEN Message Error"),
    (BGP_NOTIFY_MAJOR_UPDATE, "UPDATE Message Error"),
    (BGP_NOTIFY_MAJOR_HOLDTIME, "Hold Timer Expired"),
    (BGP_NOTIFY_MAJOR_FSM, "Finite State Machine Error"),
    (BGP_NOTIFY_MAJOR_CEASE, "Cease"),
    (BGP_NOTIFY_MAJOR_CAP, "Capability Message Error"),
];

pub const BGP_NOTIFY_MINOR_CEASE_MAXPRFX: u8 = 1;
pub const BGP_NOTIFY_MINOR_CEASE_SHUT: u8 = 2;
pub const BGP_NOTIFY_MINOR_CEASE_RESET: u8 = 4;

const BGP_NOTIFY_MINOR_CEASE_VALUES: &[(u8, &str)] = &[
    (
        BGP_NOTIFY_MINOR_CEASE_MAXPRFX,
        "Maximum Number of Prefixes Reached",
    ),
    (BGP_NOTIFY_MINOR_CEASE_SHUT, "Administrative Shutdown"),
    (3, "Peer Unconfigured"),
    (BGP_NOTIFY_MINOR_CEASE_RESET, "Administrative Reset"),
    (5, "Connection Rejected"),
    (6, "Other Configuration Change"),
    (7, "Connection Collision Resolution"),
];

const BGP_NOTIFY_MINOR_MSG_VALUES: &[(u8, &str)] = &[
    (1, "Connection Not Synchronized"),
    (2, "Bad Message Length"),
    (3, "Bad Message Type"),
];

const BGP_NOTIFY_MINOR_OPEN_VALUES: &[(u8, &str)] = &[
    (1, "Unsupported Version Number"),
    (2, "Bad Peer AS"),
    (3, "Bad BGP Identifier"),
    (4, "Unsupported Optional Parameter"),
    (5, "Authentication Failure"),
    (6, "Unacceptable Hold Time"),
    (7, "Capability Message Error"),
];

const BGP_NOTIFY_MINOR_UPDATE_VALUES: &[(u8, &str)] = &[
    (1, "Malformed Attribute List"),
    (2, "Unrecognized Well-known Attribute"),
    (3, "Missing Well-known Attribute"),
    (4, "Attribute Flags Error"),
    (5, "Attribute Length Error"),
    (6, "Invalid ORIGIN Attribute"),
    (7, "AS Routing Loop"),
    (8, "Invalid NEXT_HOP Attribute"),
    (9, "Optional Attribute Error"),
    (10, "Invalid Network Field"),
    (11, "Malformed AS_PATH"),
];

const BGP_NOTIFY_MINOR_FSM_VALUES: &[(u8, &str)] = &[
    (0, "Unspecified Error"),
    (1, "In OpenSent State"),
    (2, "In OpenConfirm State"),
    (3, "In Established State"),
];

const BGP_NOTIFY_MINOR_CAP_VALUES: &[(u8, &str)] = &[
    (1, "Invalid Action Value"),
    (2, "Invalid Capability Length"),
    (3, "Malformed Capability Value"),
    (4, "Unsupported Capability Code"),
];

const BGP_ORIGIN_VALUES: &[(u8, &str)] = &[(0, "IGP"), (1, "EGP"), (2, "Incomplete")];

pub const SAFNUM_RES: u8 = 0;
pub const SAFNUM_UNICAST: u8 = 1;
pub const SAFNUM_MULTICAST: u8 = 2;
pub const SAFNUM_UNIMULTICAST: u8 = 3;
pub const SAFNUM_LABUNICAST: u8 = 4;
pub const SAFNUM_MULTICAST_VPN: u8 = 5;
pub const SAFNUM_TUNNEL: u8 = 64;
pub const SAFNUM_VPLS: u8 = 65;
pub const SAFNUM_MDT: u8 = 66;
pub const SAFNUM_EVPN: u8 = 70;
pub const SAFNUM_VPNUNICAST: u8 = 128;
pub const SAFNUM_VPNMULTICAST: u8 = 129;
pub const SAFNUM_VPNUNIMULTICAST: u8 = 130;
pub const SAFNUM_RT_ROUTING_INFO: u8 = 132;

const BGP_SAFI_VALUES: &[(u8, &str)] = &[
    (SAFNUM_RES, "Reserved"),
    (SAFNUM_UNICAST, "Unicast"),
    (SAFNUM_MULTICAST, "Multicast"),
    (SAFNUM_UNIMULTICAST, "Unicast+Multicast"),
    (SAFNUM_LABUNICAST, "labeled Unicast"),
    (SAFNUM_TUNNEL, "Tunnel"),
    (SAFNUM_VPLS, "VPLS"),
    (SAFNUM_MDT, "MDT"),
    (SAFNUM_EVPN, "EVPN"),
    (SAFNUM_VPNUNICAST, "labeled VPN Unicast"),
    (SAFNUM_VPNMULTICAST, "labeled VPN Multicast"),
    (SAFNUM_VPNUNIMULTICAST, "labeled VPN Unicast+Multicast"),
    (SAFNUM_RT_ROUTING_INFO, "Route Target Routing Information"),
    (SAFNUM_MULTICAST_VPN, "Multicast VPN"),
];

pub const BGP_COMMUNITY_NO_EXPORT: u32 = 0xffffff01;
pub const BGP_COMMUNITY_NO_ADVERT: u32 = 0xffffff02;
pub const BGP_COMMUNITY_NO_EXPORT_SUBCONFED: u32 = 0xffffff03;

const BGP_ADD_PATH_RECVSEND: &[(u8, &str)] = &[(1, "Receive"), (2, "Send"), (3, "Both")];

/// The deepest attribute set that the printer goes into, from the check
/// in bgp_attr_print.
const ATTR_SET_MAX_LEVEL: u32 = 10;

/// An AS number as text, with -b in the dotted notation of RFC 5396 when it
/// does not fit 16 bits. print-bgp.c, as_printf.
fn as_printf(ndo: &Netdissect, asnum: u32) -> String {
    if ndo.bflag == 0 || asnum <= 0xffff {
        asnum.to_string()
    } else {
        format!("{}.{}", asnum >> 16, asnum & 0xffff)
    }
}

/// An address family and a subsequent one with their names, as all the
/// messages print them.
fn afi_safi(afi: u16, safi: u8) -> String {
    format!(
        "AFI {} ({afi}), SAFI {} ({safi})",
        tok2str(AF_VALUES, afi).unwrap_or("Unknown"),
        tok2str(BGP_SAFI_VALUES, safi).unwrap_or("Unknown"),
    )
}

/// The outcome of the decoders of prefixes, which the original gives as a
/// length or a negative number.
#[derive(Debug, PartialEq)]
enum Decoded {
    /// The prefix as text and the number of bytes it takes.
    Prefix(String, usize),
    /// -1, a prefix length out of range.
    Illegal,
    /// -2, the item ends before the prefix.
    Short,
}

/// An IPv4 prefix of at most `itemlen` bytes, its length in bits first.
/// The bits after the length are cleared. print-bgp.c, decode_prefix4.
fn decode_prefix4(ndo: &Netdissect, pptr: &[u8], itemlen: u32) -> Result<Decoded, Stop> {
    if itemlen < 1 {
        return Ok(Decoded::Short);
    }
    let plen = get_u8(pptr, 0)?;
    if plen > 32 {
        return Ok(Decoded::Illegal);
    }
    let plenbytes = usize::from(plen).div_ceil(8);
    if (itemlen - 1) < plenbytes as u32 {
        return Ok(Decoded::Short);
    }
    let mut addr = [0u8; 4];
    for (to, &from) in addr.iter_mut().zip(get_bytes(pptr, 1, plenbytes)?) {
        *to = from;
    }
    if plen % 8 != 0
        && let Some(last) = plenbytes.checked_sub(1).and_then(|i| addr.get_mut(i))
    {
        *last &= (0xff00u16 >> (plen % 8)) as u8;
    }
    let text = format!("{}/{plen}", get_ipaddr_string(ndo, &addr, 0)?);
    Ok(Decoded::Prefix(text, 1 + plenbytes))
}

/// Whether the routes of `length` bytes have a path identifier of RFC 7911
/// before each prefix. Only the capability in the OPEN message tells, so
/// the original guesses from prefixes that make sense with the identifiers
/// and not without. print-bgp.c, check_add_path.
fn check_add_path(pptr: &[u8], length: u32, max_prefix_length: u8) -> bool {
    if length < 5 {
        return false;
    }
    let length = length as usize;
    // The prefixes after identifiers of 4 bytes.
    let mut offset = 0;
    while offset < length {
        offset += 4;
        // Like the original, quit at the end of the captured data.
        let Some(&prefix_length) = pptr.get(offset) else {
            break;
        };
        if prefix_length > max_prefix_length {
            return false;
        }
        offset += 1 + usize::from(prefix_length).div_ceil(8);
    }
    if offset > length {
        return false;
    }
    // Plain prefixes, where a zero length after the first one makes no
    // sense.
    let mut offset = 0;
    while offset < length {
        let Some(&prefix_length) = pptr.get(offset) else {
            break;
        };
        if prefix_length < 1 || prefix_length > max_prefix_length {
            return true;
        }
        offset += 1 + usize::from(prefix_length).div_ceil(8);
    }
    offset > length
}

/// The size of the AS numbers of an AS path, 4 for an AS4 path, and 2 when
/// the segments add up to the length with numbers of 2 bytes. Speakers
/// with and without 4-byte AS numbers use the same type of attribute.
/// print-bgp.c, bgp_attr_get_as_size.
fn bgp_attr_get_as_size(atype: u8, pptr: &[u8], len: u32) -> Result<usize, Stop> {
    if atype == BGPTYPE_AS4_PATH {
        return Ok(4);
    }
    let len = len as usize;
    let mut tptr = 0;
    while tptr < len {
        let segment = get_u8(pptr, tptr)?;
        if !(BGP_AS_SET..=BGP_CONFED_AS_SET).contains(&segment) {
            return Ok(4);
        }
        tptr += 2 + usize::from(get_u8(pptr, tptr + 1)?) * 2;
    }
    Ok(if tptr == len { 2 } else { 4 })
}

/// The size of the length of an attribute, 2 with the extended length
/// flag. print-bgp.c, bgp_attr_lenlen.
fn bgp_attr_lenlen(flags: u8) -> usize {
    if flags & 0x10 != 0 { 2 } else { 1 }
}

/// The length of an attribute. print-bgp.c, bgp_attr_len.
fn bgp_attr_len(flags: u8, p: &[u8], offset: usize) -> Result<u32, Stop> {
    Ok(if flags & 0x10 != 0 {
        u32::from(get_be_u16(p, offset)?)
    } else {
        u32::from(get_u8(p, offset)?)
    })
}

/// Prints the flags of an attribute as letters, and the low bits in
/// hexadecimal. print-bgp.c, bgp_update_print and bgp_attr_print.
fn attr_flags_print(ndo: &mut Netdissect, aflags: u8) -> PrintResult {
    let letter = |bit: u8, letter: &'static str| if aflags & bit != 0 { letter } else { "" };
    nd_print!(
        ndo,
        ", Flags [{}{}{}{}",
        letter(0x80, "O"),
        letter(0x40, "T"),
        letter(0x20, "P"),
        letter(0x10, "E")
    )?;
    if aflags & 0xf != 0 {
        nd_print!(ndo, "+{:x}", aflags & 0xf)?;
    }
    nd_print!(ndo, "]")
}

/// Prints the value of a path attribute of `len` bytes, nested `level`
/// deep in attribute sets. Returns false where the original returns 0 for
/// a cut attribute, and the caller marks the cut. print-bgp.c,
/// bgp_attr_print.
fn bgp_attr_print(
    ndo: &mut Netdissect,
    atype: u8,
    pptr: &[u8],
    len: u32,
    level: u32,
) -> Result<bool, Stop> {
    match attr_print(ndo, atype, pptr, len, level) {
        Ok(()) => Ok(true),
        Err(Goto::Trunc) => Ok(false),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The body of `bgp_attr_print`.
fn attr_print(
    ndo: &mut Netdissect,
    atype: u8,
    pptr: &[u8],
    len: u32,
    level: u32,
) -> Result<(), Goto> {
    // The value of a few types uses up `len`, so the dump at the end
    // leaves them out.
    let mut len = len;
    let invalid = |ndo: &mut Netdissect| nd_print!(ndo, "invalid len");
    match atype {
        BGPTYPE_ORIGIN => {
            if len != 1 {
                invalid(ndo)?;
            } else {
                let origin = get_u8(pptr, 0)?;
                let name = tok2str(BGP_ORIGIN_VALUES, origin).unwrap_or("Unknown Origin Typecode");
                nd_print!(ndo, "{name}")?;
            }
        }
        BGPTYPE_AS4_PATH | BGPTYPE_AS_PATH => {
            if !len.is_multiple_of(2) {
                invalid(ndo)?;
            } else if len == 0 {
                nd_print!(ndo, "empty")?;
            } else {
                as_path_print(ndo, atype, pptr, len)?;
            }
        }
        BGPTYPE_NEXT_HOP | BGPTYPE_ORIGINATOR_ID => {
            if len != 4 {
                invalid(ndo)?;
            } else {
                nd_print!(ndo, "{}", get_ipaddr_string(ndo, pptr, 0)?)?;
            }
        }
        BGPTYPE_MULTI_EXIT_DISC | BGPTYPE_LOCAL_PREF => {
            if len != 4 {
                invalid(ndo)?;
            } else {
                nd_print!(ndo, "{}", get_be_u32(pptr, 0)?)?;
            }
        }
        BGPTYPE_ATOMIC_AGGREGATE => {
            if len != 0 {
                invalid(ndo)?;
            }
        }
        BGPTYPE_AGGREGATOR => {
            // The AS number has 2 or 4 bytes.
            if len != 6 && len != 8 {
                invalid(ndo)?;
            } else {
                tcheck(pptr, 0, len as usize)?;
                let (asnum, origin) = if len == 6 {
                    (u32::from(get_be_u16(pptr, 0)?), 2)
                } else {
                    (get_be_u32(pptr, 0)?, 4)
                };
                let origin = get_ipaddr_string(ndo, pptr, origin)?;
                nd_print!(ndo, " AS #{}, origin {origin}", as_printf(ndo, asnum))?;
            }
        }
        BGPTYPE_AGGREGATOR4 => {
            if len != 8 {
                invalid(ndo)?;
            } else {
                let asnum = as_printf(ndo, get_be_u32(pptr, 0)?);
                let origin = get_ipaddr_string(ndo, pptr, 4)?;
                nd_print!(ndo, " AS #{asnum}, origin {origin}")?;
            }
        }
        BGPTYPE_COMMUNITIES => {
            if !len.is_multiple_of(4) {
                invalid(ndo)?;
            } else {
                communities_print(ndo, pptr, len)?;
            }
        }
        BGPTYPE_CLUSTER_LIST => {
            if !len.is_multiple_of(4) {
                invalid(ndo)?;
            } else {
                let mut tptr = 0;
                let mut tlen = len;
                while tlen != 0 {
                    let id = get_ipaddr_string(ndo, pptr, tptr)?;
                    nd_print!(ndo, "{id}{}", if tlen > 4 { ", " } else { "" })?;
                    tlen -= 4;
                    tptr += 4;
                }
            }
        }
        BGPTYPE_MP_REACH_NLRI => {
            return Ok(not_implemented(ndo, "bgp_attr_print mp_reach_nlri")?);
        }
        BGPTYPE_MP_UNREACH_NLRI => {
            return Ok(not_implemented(ndo, "bgp_attr_print mp_unreach_nlri")?);
        }
        BGPTYPE_EXTD_COMMUNITIES => {
            return Ok(not_implemented(ndo, "bgp_extended_community_print")?);
        }
        BGPTYPE_PMSI_TUNNEL => {
            return Ok(not_implemented(ndo, "bgp_attr_print pmsi_tunnel")?);
        }
        BGPTYPE_AIGP => {
            return Ok(not_implemented(ndo, "bgp_attr_print aigp")?);
        }
        BGPTYPE_ATTR_SET => {
            tcheck(pptr, 0, 4)?;
            if len < 4 {
                return Err(Goto::Trunc);
            }
            let origin = as_printf(ndo, get_be_u32(pptr, 0)?);
            nd_print!(ndo, "\n\t    Origin AS: {origin}")?;
            len -= 4;
            attr_set_print(ndo, after(pptr, 4), &mut len, level)?;
        }
        BGPTYPE_LARGE_COMMUNITY => {
            if len == 0 || !len.is_multiple_of(12) {
                invalid(ndo)?;
            } else {
                nd_print!(ndo, "\n\t    ")?;
                let mut tptr = 0;
                while len != 0 {
                    nd_print!(
                        ndo,
                        "{}:{}:{}{}",
                        get_be_u32(pptr, tptr)?,
                        get_be_u32(pptr, tptr + 4)?,
                        get_be_u32(pptr, tptr + 8)?,
                        if len > 12 { ", " } else { "" }
                    )?;
                    tptr += 12;
                    len -= 12;
                }
            }
        }
        _ => {
            tcheck(pptr, 0, len as usize)?;
            nd_print!(ndo, "\n\t    no Attribute {atype} decoder")?;
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, pptr, 0, "\n\t    ", len)?;
            }
        }
    }
    // Attributes of no length are left out.
    if ndo.vflag > 1 && len != 0 {
        tcheck(pptr, 0, len as usize)?;
        print_unknown_data(ndo, pptr, 0, "\n\t    ", len)?;
    }
    Ok(())
}

/// Prints the segments of an AS path, which may go past the attribute in
/// the original. print-bgp.c, bgp_attr_print.
fn as_path_print(ndo: &mut Netdissect, atype: u8, pptr: &[u8], len: u32) -> Result<(), Goto> {
    let as_size = bgp_attr_get_as_size(atype, pptr, len)?;
    let mut tptr = 0;
    while tptr < len as usize {
        let segment = get_u8(pptr, tptr)?;
        let open = tok2str(BGP_AS_PATH_SEGMENT_OPEN_VALUES, segment).unwrap_or("?");
        nd_print!(ndo, "{open}")?;
        let count = usize::from(get_u8(pptr, tptr + 1)?);
        for i in (0..count * as_size).step_by(as_size) {
            tcheck(pptr, tptr + 2 + i, as_size)?;
            let asnum = if as_size == 2 {
                u32::from(get_be_u16(pptr, tptr + 2 + i)?)
            } else {
                get_be_u32(pptr, tptr + 2 + i)?
            };
            nd_print!(ndo, "{} ", as_printf(ndo, asnum))?;
        }
        let close = tok2str(BGP_AS_PATH_SEGMENT_CLOSE_VALUES, segment).unwrap_or("?");
        nd_print!(ndo, "{close}")?;
        tptr += 2 + count * as_size;
    }
    Ok(())
}

/// Prints communities of 4 bytes each. print-bgp.c, bgp_attr_print.
fn communities_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    let mut tptr = 0;
    let mut tlen = len;
    while tlen != 0 {
        tcheck(pptr, tptr, 4)?;
        let comm = get_be_u32(pptr, tptr)?;
        match comm {
            BGP_COMMUNITY_NO_EXPORT => nd_print!(ndo, " NO_EXPORT")?,
            BGP_COMMUNITY_NO_ADVERT => nd_print!(ndo, " NO_ADVERTISE")?,
            BGP_COMMUNITY_NO_EXPORT_SUBCONFED => nd_print!(ndo, " NO_EXPORT_SUBCONFED")?,
            _ => nd_print!(
                ndo,
                "{}:{}{}",
                comm >> 16,
                comm & 0xffff,
                if tlen > 4 { ", " } else { "" }
            )?,
        }
        tlen -= 4;
        tptr += 4;
    }
    Ok(())
}

/// Prints the attributes inside an attribute set of RFC 6368 and leaves
/// in `len` what an attribute that does not fit leaves over.
/// print-bgp.c, bgp_attr_print.
fn attr_set_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    len: &mut u32,
    level: u32,
) -> Result<(), Goto> {
    let mut tptr = 0;
    while *len != 0 {
        tcheck(pptr, tptr, 2)?;
        if *len < 2 {
            nd_print!(ndo, " [path attr too short]")?;
            break;
        }
        let aflags = get_u8(pptr, tptr)?;
        let atype = get_u8(pptr, tptr + 1)?;
        tptr += 2;
        *len -= 2;
        let alenlen = bgp_attr_lenlen(aflags);
        tcheck(pptr, tptr, alenlen)?;
        if (*len as usize) < alenlen {
            nd_print!(ndo, " [path attr too short]")?;
            break;
        }
        let alen = bgp_attr_len(aflags, pptr, tptr)?;
        tptr += alenlen;
        *len -= alenlen as u32;
        let name = tok2str(BGP_ATTR_VALUES, atype).unwrap_or("Unknown Attribute");
        nd_print!(ndo, "\n\t      {name} ({atype}), length: {alen}")?;
        if aflags != 0 {
            attr_flags_print(ndo, aflags)?;
        }
        nd_print!(ndo, ": ")?;
        if *len < alen {
            nd_print!(ndo, " [path attr too short]")?;
            break;
        }
        // The encoding allows any depth, the original stops at a limit.
        if level == ATTR_SET_MAX_LEVEL {
            nd_print!(ndo, "(too many nested levels, not recursing)")?;
        } else if !bgp_attr_print(ndo, atype, after(pptr, tptr), alen, level + 1)? {
            return Err(Goto::Trunc);
        }
        tptr += alen as usize;
        *len -= alen;
    }
    Ok(())
}

/// Prints the capabilities of `caps_len` bytes in an OPEN message.
/// print-bgp.c, bgp_capabilities_print.
fn bgp_capabilities_print(ndo: &mut Netdissect, opt: &[u8], caps_len: usize) -> Result<(), Goto> {
    let mut i = 0;
    while i < caps_len {
        tcheck(opt, i, BGP_CAP_HEADER_SIZE)?;
        let cap_type = get_u8(opt, i)?;
        let cap_len = usize::from(get_u8(opt, i + 1)?);
        let name = tok2str(BGP_CAPCODE_VALUES, cap_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t      {name} ({cap_type}), length: {cap_len}")?;
        tcheck(opt, i + 2, cap_len)?;
        let cap = after(opt, i + 2);
        let af = |offset: usize| -> Result<String, Stop> {
            Ok(afi_safi(get_be_u16(cap, offset)?, get_u8(cap, offset + 2)?))
        };
        match cap_type {
            BGP_CAPCODE_MP => {
                // AFI, a reserved byte and SAFI.
                if cap_len < 4 {
                    return Ok(nd_print!(ndo, " (too short, < 4)")?);
                }
                let text = afi_safi(get_be_u16(cap, 0)?, get_u8(cap, 3)?);
                nd_print!(ndo, "\n\t\t{text}")?;
            }
            BGP_CAPCODE_ML => {
                for offset in (0..cap_len / 4).map(|n| n * 4) {
                    let count = get_u8(cap, offset + 3)?;
                    nd_print!(ndo, "\n\t\t{}, Count: {count}", af(offset)?)?;
                }
            }
            BGP_CAPCODE_RESTART => {
                // Restart flags of 4 bits and the restart time of 12 bits.
                if cap_len < 2 {
                    return Ok(nd_print!(ndo, " (too short, < 2)")?);
                }
                let flags = if get_u8(cap, 0)? & 0x80 != 0 {
                    "R"
                } else {
                    "none"
                };
                let time = get_be_u16(cap, 0)? & 0xfff;
                nd_print!(ndo, "\n\t\tRestart Flags: [{flags}], Restart Time {time}s")?;
                for offset in (0..(cap_len - 2) / 4).map(|n| 2 + n * 4) {
                    let text = af(offset)?;
                    let preserved = get_u8(cap, offset + 3)? & 0x80 != 0;
                    nd_print!(
                        ndo,
                        "\n\t\t  {text}, Forwarding state preserved: {}",
                        if preserved { "yes" } else { "no" }
                    )?;
                }
            }
            BGP_CAPCODE_RR | BGP_CAPCODE_LLGR | BGP_CAPCODE_RR_CISCO => {}
            BGP_CAPCODE_AS_NEW => {
                if cap_len < 4 {
                    return Ok(nd_print!(ndo, " (too short, < 4)")?);
                }
                let asnum = as_printf(ndo, get_be_u32(cap, 0)?);
                nd_print!(ndo, "\n\t\t 4 Byte AS {asnum}")?;
            }
            BGP_CAPCODE_ADD_PATH => {
                if cap_len == 0 {
                    nd_print!(ndo, " (bogus)")?;
                } else {
                    let mut offset = 0;
                    while offset != cap_len {
                        if cap_len - offset < 4 {
                            nd_print_invalid(ndo)?;
                            break;
                        }
                        let text = af(offset)?;
                        let recvsend = get_u8(cap, offset + 3)?;
                        let recvsend = tok2str(BGP_ADD_PATH_RECVSEND, recvsend)
                            .map_or_else(|| format!("Bogus (0x{recvsend:02x})"), str::to_string);
                        nd_print!(ndo, "\n\t\t{text}, Send/Receive: {recvsend}")?;
                        offset += 4;
                    }
                }
            }
            _ => {
                nd_print!(ndo, "\n\t\tno decoder for Capability {cap_type}")?;
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, cap, 0, "\n\t\t", cap_len as u32)?;
                }
            }
        }
        if ndo.vflag > 1 && cap_len != 0 {
            print_unknown_data(ndo, cap, 0, "\n\t\t", cap_len as u32)?;
        }
        i += BGP_CAP_HEADER_SIZE + cap_len;
    }
    Ok(())
}

/// Prints an OPEN message of `length` bytes. print-bgp.c, bgp_open_print.
fn bgp_open_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_OPEN_SIZE)?;
    let Some(length) = (length as usize).checked_sub(BGP_OPEN_SIZE) else {
        return Err(Goto::Trunc);
    };
    nd_print!(ndo, "\n\t  Version {}, ", get_u8(dat, BGPO_VERSION)?)?;
    let myas = as_printf(ndo, u32::from(get_be_u16(dat, BGPO_MYAS)?));
    nd_print!(ndo, "my AS {myas}, ")?;
    nd_print!(ndo, "Holdtime {}s, ", get_be_u16(dat, BGPO_HOLDTIME)?)?;
    nd_print!(ndo, "ID {}", get_ipaddr_string(ndo, dat, BGPO_ID)?)?;
    let optslen = usize::from(get_u8(dat, BGPO_OPTLEN)?);
    nd_print!(ndo, "\n\t  Optional parameters, length: {optslen}")?;

    let opt = after(dat, BGP_OPEN_SIZE);
    let mut i = 0;
    while i < optslen {
        tcheck(opt, i, BGP_OPT_SIZE)?;
        if length < BGP_OPT_SIZE + i {
            return Err(Goto::Trunc);
        }
        let opt_type = get_u8(opt, i)?;
        let opt_len = get_u8(opt, i + 1)?;
        if BGP_OPT_SIZE + i + usize::from(opt_len) > optslen {
            nd_print!(
                ndo,
                "\n\t     Option {opt_type}, length: {opt_len}, goes past the end of the options"
            )?;
            break;
        }
        let name = tok2str(BGP_OPT_VALUES, opt_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t    Option {name} ({opt_type}), length: {opt_len}")?;
        if opt_type == BGP_OPT_CAP {
            // The capabilities mark their own cut and go on with the next
            // option.
            let caps = after(opt, BGP_OPT_SIZE + i);
            trunc_here(ndo, |ndo| bgp_capabilities_print(ndo, caps, opt_len.into()))?;
        } else {
            nd_print!(ndo, "\n\t      no decoder for option {opt_type}")?;
        }
        i += BGP_OPT_SIZE + usize::from(opt_len);
    }
    Ok(())
}

/// Prints the prefixes of withdrawn or updated routes, each one with a
/// path identifier first when `add_path`. Returns where the routes end,
/// and `None` after an illegal prefix length. print-bgp.c,
/// bgp_update_print.
fn bgp_update_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_SIZE)?;
    let Some(mut length) = length.checked_sub(BGP_SIZE as u32) else {
        return Err(Goto::Trunc);
    };
    let mut p = BGP_SIZE;

    // Unfeasible routes.
    tcheck(dat, p, 2)?;
    if length < 2 {
        return Err(Goto::Trunc);
    }
    let mut withdrawn_routes_len = u32::from(get_be_u16(dat, p)?);
    p += 2;
    length -= 2;
    if withdrawn_routes_len > 1 {
        // Without the NLRI of the route, IPv4 and IPv6 look the same, and
        // the original decodes IPv4.
        tcheck(dat, p, withdrawn_routes_len as usize)?;
        if length < withdrawn_routes_len {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, "\n\t  Withdrawn routes:")?;
        let add_path = check_add_path(after(dat, p), withdrawn_routes_len, 32);
        while withdrawn_routes_len != 0 {
            let mut path_id = 0;
            if add_path {
                if withdrawn_routes_len < 4 {
                    p += withdrawn_routes_len as usize;
                    length -= withdrawn_routes_len;
                    break;
                }
                path_id = get_be_u32(dat, p)?;
                p += 4;
                length -= 4;
                withdrawn_routes_len -= 4;
            }
            match decode_prefix4(ndo, after(dat, p), withdrawn_routes_len)? {
                Decoded::Illegal => {
                    nd_print!(ndo, "\n\t    (illegal prefix length)")?;
                    break;
                }
                Decoded::Short => return Err(Goto::Trunc),
                Decoded::Prefix(text, wpfx) => {
                    nd_print!(ndo, "\n\t    {text}")?;
                    if add_path {
                        nd_print!(ndo, "   Path Id: {path_id}")?;
                    }
                    p += wpfx;
                    length -= wpfx as u32;
                    withdrawn_routes_len -= wpfx as u32;
                }
            }
        }
    } else {
        tcheck(dat, p, withdrawn_routes_len as usize)?;
        if length < withdrawn_routes_len {
            return Err(Goto::Trunc);
        }
        p += withdrawn_routes_len as usize;
        length -= withdrawn_routes_len;
    }

    tcheck(dat, p, 2)?;
    if length < 2 {
        return Err(Goto::Trunc);
    }
    let mut len = u32::from(get_be_u16(dat, p)?);
    p += 2;
    length -= 2;

    if withdrawn_routes_len == 0 && len == 0 && length == 0 {
        // No withdrawn routes, no path attributes, no NLRI.
        return Ok(nd_print!(ndo, "\n\t  End-of-Rib Marker (empty NLRI)")?);
    }

    // The path attributes must not go past the end of the message.
    if len != 0 && length < len {
        return Err(Goto::Trunc);
    }
    while len != 0 {
        tcheck(dat, p, 2)?;
        if length < 2 {
            return Err(Goto::Trunc);
        }
        if len < 2 {
            nd_print!(ndo, "\n\t  [path attrs too short]")?;
            p += len as usize;
            length -= len;
            break;
        }
        let aflags = get_u8(dat, p)?;
        let atype = get_u8(dat, p + 1)?;
        p += 2;
        len -= 2;
        length -= 2;
        let alenlen = bgp_attr_lenlen(aflags);
        tcheck(dat, p, alenlen)?;
        if (length as usize) < alenlen {
            return Err(Goto::Trunc);
        }
        if (len as usize) < alenlen {
            nd_print!(ndo, "\n\t  [path attrs too short]")?;
            p += len as usize;
            length -= len;
            break;
        }
        let alen = bgp_attr_len(aflags, dat, p)?;
        p += alenlen;
        len -= alenlen as u32;
        length -= alenlen as u32;

        let name = tok2str(BGP_ATTR_VALUES, atype).unwrap_or("Unknown Attribute");
        nd_print!(ndo, "\n\t  {name} ({atype}), length: {alen}")?;
        if aflags != 0 {
            attr_flags_print(ndo, aflags)?;
            nd_print!(ndo, ": ")?;
        }
        if len < alen {
            nd_print!(ndo, " [path attrs too short]")?;
            p += len as usize;
            length -= len;
            break;
        }
        if length < alen || !bgp_attr_print(ndo, atype, after(dat, p), alen, 0)? {
            return Err(Goto::Trunc);
        }
        p += alen as usize;
        len -= alen;
        length -= alen;
    }

    if length != 0 {
        let add_path = check_add_path(after(dat, p), length, 32);
        nd_print!(ndo, "\n\t  Updated routes:")?;
        while length != 0 {
            let mut path_id = 0;
            if add_path {
                tcheck(dat, p, 4)?;
                if length < 4 {
                    return Err(Goto::Trunc);
                }
                path_id = get_be_u32(dat, p)?;
                p += 4;
                length -= 4;
            }
            match decode_prefix4(ndo, after(dat, p), length)? {
                Decoded::Illegal => {
                    nd_print!(ndo, "\n\t    (illegal prefix length)")?;
                    break;
                }
                Decoded::Short => return Err(Goto::Trunc),
                Decoded::Prefix(text, i) => {
                    nd_print!(ndo, "\n\t    {text}")?;
                    if add_path {
                        nd_print!(ndo, "   Path Id: {path_id}")?;
                    }
                    p += i;
                    length -= i as u32;
                }
            }
        }
    }
    Ok(())
}

/// Prints a NOTIFICATION message of `length` bytes. print-bgp.c,
/// bgp_notification_print.
fn bgp_notification_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_NOTIFICATION_SIZE)?;
    if (length as usize) < BGP_NOTIFICATION_SIZE {
        return Ok(());
    }
    let major = get_u8(dat, BGPN_MAJOR)?;
    let minor = get_u8(dat, BGPN_MINOR)?;
    let name = tok2str(BGP_NOTIFY_MAJOR_VALUES, major).unwrap_or("Unknown Error");
    nd_print!(ndo, ", {name} ({major})")?;

    // Two of the subcodes have no comma in the original.
    let (sep, table) = match major {
        BGP_NOTIFY_MAJOR_MSG => (",", BGP_NOTIFY_MINOR_MSG_VALUES),
        BGP_NOTIFY_MAJOR_OPEN => (",", BGP_NOTIFY_MINOR_OPEN_VALUES),
        BGP_NOTIFY_MAJOR_UPDATE => (",", BGP_NOTIFY_MINOR_UPDATE_VALUES),
        BGP_NOTIFY_MAJOR_FSM => ("", BGP_NOTIFY_MINOR_FSM_VALUES),
        BGP_NOTIFY_MAJOR_CAP => ("", BGP_NOTIFY_MINOR_CAP_VALUES),
        BGP_NOTIFY_MAJOR_CEASE => (",", BGP_NOTIFY_MINOR_CEASE_VALUES),
        _ => return Ok(()),
    };
    let name = tok2str(table, minor).unwrap_or("Unknown");
    nd_print!(ndo, "{sep} subcode {name} ({minor})")?;
    if major != BGP_NOTIFY_MAJOR_CEASE {
        return Ok(());
    }

    // RFC 4486 has an optional AFI, SAFI and the maximum number of
    // prefixes for its subcode.
    let tptr = BGP_NOTIFICATION_SIZE;
    if minor == BGP_NOTIFY_MINOR_CEASE_MAXPRFX && length as usize >= BGP_NOTIFICATION_SIZE + 7 {
        let text = afi_safi(get_be_u16(dat, tptr)?, get_u8(dat, tptr + 2)?);
        let max = get_be_u32(dat, tptr + 3)?;
        nd_print!(ndo, ", {text}, Max Prefixes: {max}")?;
    }
    // RFC 9003 has a message for people with the shutdown and the reset.
    if (minor == BGP_NOTIFY_MINOR_CEASE_SHUT || minor == BGP_NOTIFY_MINOR_CEASE_RESET)
        && length as usize > BGP_NOTIFICATION_SIZE
    {
        let shutdown_comm_length = get_u8(dat, tptr)?;
        // An 8-bit variable in the original, which a message of 255 bytes
        // takes back to 0.
        let mut remainder_offset: u8 = 0;
        if u32::from(shutdown_comm_length) > length - (BGP_NOTIFICATION_SIZE as u32 + 1) {
            nd_print!(ndo, ", invalid Shutdown Communication length")?;
        } else if shutdown_comm_length == 0 {
            nd_print!(ndo, ", empty Shutdown Communication")?;
            remainder_offset = 1;
        } else {
            nd_print!(
                ndo,
                ", Shutdown Communication (length: {shutdown_comm_length}): \""
            )?;
            if !nd_printn(ndo, dat, tptr + 1, shutdown_comm_length.into())? {
                return Err(Stop::Truncated.into());
            }
            nd_print!(ndo, "\"")?;
            remainder_offset = shutdown_comm_length.wrapping_add(1);
        }
        // Trailing data as a dump.
        let rest = length - (u32::from(remainder_offset) + BGP_NOTIFICATION_SIZE as u32);
        if rest > 0 {
            nd_print!(ndo, ", Data: (length: {rest})")?;
            let data = after(dat, tptr + usize::from(remainder_offset));
            hex_print(ndo, "\n\t\t", data, rest)?;
        }
    }
    Ok(())
}

/// Prints a ROUTE-REFRESH message of `length` bytes. print-bgp.c,
/// bgp_route_refresh_print.
fn bgp_route_refresh_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_ROUTE_REFRESH_SIZE)?;
    if (length as usize) < BGP_ROUTE_REFRESH_SIZE {
        return Ok(());
    }
    let afi = get_be_u16(dat, BGP_ROUTE_REFRESH_AFI)?;
    let safi = get_u8(dat, BGP_ROUTE_REFRESH_SAFI)?;
    nd_print!(ndo, "\n\t  {}", afi_safi(afi, safi))?;
    if ndo.vflag > 1 {
        tcheck(dat, 0, length as usize)?;
        print_unknown_data(ndo, dat, 0, "\n\t  ", length)?;
    }
    Ok(())
}

/// Prints a message of `length` bytes. Returns false after a cut header,
/// which ends the printing of the segment. print-bgp.c, bgp_pdu_print.
fn bgp_pdu_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<bool, Stop> {
    if tcheck_len(dat, 0, BGP_SIZE).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(false);
    }
    let bgp_type = get_u8(dat, BGP_TYPE)?;
    let name = tok2str(BGP_MSG_VALUES, bgp_type).unwrap_or("Unknown");
    nd_print!(ndo, "\n\t{name} Message ({bgp_type}), length: {length}")?;
    match bgp_type {
        BGP_OPEN => trunc_here(ndo, |ndo| bgp_open_print(ndo, dat, length))?,
        BGP_UPDATE => trunc_here(ndo, |ndo| bgp_update_print(ndo, dat, length))?,
        BGP_NOTIFICATION => trunc_here(ndo, |ndo| bgp_notification_print(ndo, dat, length))?,
        BGP_KEEPALIVE => {}
        BGP_ROUTE_REFRESH => trunc_here(ndo, |ndo| bgp_route_refresh_print(ndo, dat, length))?,
        _ => {
            if tcheck_len(dat, 0, length as usize).is_err() {
                nd_print_trunc(ndo)?;
                return Ok(false);
            }
            nd_print!(ndo, "\n\t  no Message {bgp_type} decoder")?;
            print_unknown_data(ndo, dat, 0, "\n\t  ", length)?;
        }
    }
    Ok(true)
}

/// Prints the BGP messages of a TCP segment with -v, each one found by its
/// marker. Bytes before a marker show as a cut. print-bgp.c, bgp_print.
pub fn bgp_print(ndo: &mut Netdissect, dat: &[u8], _length: u32) -> PrintResult {
    ndo.protocol = "bgp";
    nd_print!(ndo, ": BGP")?;
    if ndo.vflag < 1 {
        return Ok(());
    }
    let mut p = 0;
    let mut start = 0;
    while p < dat.len() {
        if get_u8(dat, p)? != 0xff {
            p += 1;
            continue;
        }
        let Ok(marker) = get_bytes(dat, p, BGP_MARKER.len()) else {
            break;
        };
        if marker != BGP_MARKER {
            p += 1;
            continue;
        }

        // A BGP header.
        let bgp = after(dat, p);
        if tcheck_len(bgp, 0, BGP_SIZE).is_err() {
            return nd_print_trunc(ndo);
        }
        if start != p {
            nd_print_trunc(ndo)?;
        }
        let hlen = get_be_u16(bgp, BGP_LEN)?;
        if usize::from(hlen) < BGP_SIZE {
            nd_print!(ndo, "\nmessage length {hlen} < {BGP_SIZE}")?;
            nd_print_invalid(ndo)?;
            break;
        }
        if tcheck_len(bgp, 0, hlen.into()).is_ok() {
            if !bgp_pdu_print(ndo, bgp, hlen.into())? {
                return Ok(());
            }
            p += usize::from(hlen);
            start = p;
        } else {
            let bgp_type = get_u8(bgp, BGP_TYPE)?;
            let name = tok2str(BGP_MSG_VALUES, bgp_type).unwrap_or("Unknown Message Type");
            nd_print!(ndo, "\n[|BGP {name}]")?;
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-bgp.c");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_bgp.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(BGP_MSG_VALUES), "bgp_msg_values"),
            (values(BGP_ATTR_VALUES), "bgp_attr_values"),
            (
                values(BGP_AS_PATH_SEGMENT_OPEN_VALUES),
                "bgp_as_path_segment_open_values",
            ),
            (
                values(BGP_AS_PATH_SEGMENT_CLOSE_VALUES),
                "bgp_as_path_segment_close_values",
            ),
            (values(BGP_OPT_VALUES), "bgp_opt_values"),
            (values(BGP_CAPCODE_VALUES), "bgp_capcode_values"),
            (values(BGP_NOTIFY_MAJOR_VALUES), "bgp_notify_major_values"),
            (
                values(BGP_NOTIFY_MINOR_CEASE_VALUES),
                "bgp_notify_minor_cease_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_MSG_VALUES),
                "bgp_notify_minor_msg_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_OPEN_VALUES),
                "bgp_notify_minor_open_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_UPDATE_VALUES),
                "bgp_notify_minor_update_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_FSM_VALUES),
                "bgp_notify_minor_fsm_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_CAP_VALUES),
                "bgp_notify_minor_cap_values",
            ),
            (values(BGP_ORIGIN_VALUES), "bgp_origin_values"),
            (values(BGP_SAFI_VALUES), "bgp_safi_values"),
            (values(BGP_ADD_PATH_RECVSEND), "bgp_add_path_recvsend"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    /// The output of bgp_print with -n and the given -v and -b.
    fn bgp(bp: &[u8], vflag: u32, bflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.bflag = bflag;
            if let Err(Stop::Truncated) = bgp_print(&mut ndo, bp, bp.len() as u32) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// A message with the header.
    fn message(bgp_type: u8, body: &[u8]) -> Vec<u8> {
        let mut bp = BGP_MARKER.to_vec();
        bp.extend_from_slice(&((BGP_SIZE + body.len()) as u16).to_be_bytes());
        bp.push(bgp_type);
        bp.extend_from_slice(body);
        bp
    }

    /// An UPDATE message with withdrawn routes, attributes and routes.
    fn update(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
        let mut body = (withdrawn.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(withdrawn);
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(attrs);
        body.extend_from_slice(nlri);
        message(BGP_UPDATE, &body)
    }

    #[test]
    fn keepalive_and_the_level_of_detail() {
        let bp = message(BGP_KEEPALIVE, &[]);
        assert_eq!(bgp(&bp, 0, 0), ": BGP");
        assert_eq!(bgp(&bp, 1, 0), ": BGP\n\tKeepalive Message (4), length: 19");
    }

    #[test]
    fn markers_in_the_segment() {
        // Bytes before a marker are a cut message.
        let mut bp = vec![1, 0xff, 2];
        bp.extend(message(BGP_KEEPALIVE, &[]));
        assert_eq!(
            bgp(&bp, 1, 0),
            ": BGP [|bgp]\n\tKeepalive Message (4), length: 19"
        );
        let mut bp = message(BGP_KEEPALIVE, &[]);
        bp[17] = 18;
        assert_eq!(bgp(&bp, 1, 0), ": BGP\nmessage length 18 < 19 (invalid)");
        bp[17] = 40;
        assert_eq!(bgp(&bp, 1, 0), ": BGP\n[|BGP Keepalive]");
        assert_eq!(bgp(&bp[..18], 1, 0), ": BGP [|bgp]");
        let bp = message(9, &[0xab]);
        assert_eq!(
            bgp(&bp, 1, 0),
            ": BGP\n\tUnknown Message (9), length: 20\n\t  no Message 9 decoder\
             \n\t  0x0000:  ffff ffff ffff ffff ffff ffff ffff ffff\n\t  0x0010:  0014 09ab"
        );
    }

    #[test]
    fn update_with_attributes() {
        // bgp-large-community.out.
        let attrs = [
            &[0x40, BGPTYPE_ORIGIN, 1, 0][..],
            &[0x40, BGPTYPE_AS_PATH, 6, BGP_AS_SEQUENCE, 1, 0, 1, 0, 0],
            &[0x40, BGPTYPE_NEXT_HOP, 4, 192, 0, 2, 2],
            &[
                0xc0,
                BGPTYPE_LARGE_COMMUNITY,
                24,
                0,
                0,
                0xff,
                0xff,
                0,
                0,
                0,
                1,
                0,
                0,
                0,
                1,
            ],
            &[0xff; 12],
        ]
        .concat();
        let bp = update(&[], &attrs, &[32, 203, 0, 113, 16]);
        let expected = ": BGP\n\tUpdate Message (2), length: 75\
            \n\t  Origin (1), length: 1, Flags [T]: IGP\
            \n\t  AS Path (2), length: 6, Flags [T]: 65536 \
            \n\t  Next Hop (3), length: 4, Flags [T]: 192.0.2.2\
            \n\t  Large Community (32), length: 24, Flags [OT]: \
            \n\t    65535:1:1, 4294967295:4294967295:4294967295\
            \n\t  Updated routes:\n\t    203.0.113.16/32";
        assert_eq!(bgp(&bp, 1, 0), expected);
        // -b prints the AS number with a dot.
        assert!(bgp(&bp, 1, 1).contains("Flags [T]: 1.0 \n"));
        assert_eq!(
            bgp(&update(&[], &[], &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 23\n\t  End-of-Rib Marker (empty NLRI)"
        );
    }

    #[test]
    fn as_paths_of_two_and_four_bytes() {
        // A set and a sequence of 2-byte numbers add up to the length.
        let attrs = [
            0x40,
            BGPTYPE_AS_PATH,
            8,
            BGP_AS_SET,
            1,
            0,
            1,
            BGP_AS_SEQUENCE,
            1,
            0,
            2,
        ];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [T]: { 1 }2 "), "{text}");
        let attrs = [0x40, BGPTYPE_AS4_PATH, 6, BGP_CONFED_AS_SET, 1, 0, 0, 0, 7];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [T]: ({ 7 })"), "{text}");
        let attrs = [0x40, BGPTYPE_AS_PATH, 3, 0, 0, 0];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [T]: invalid len"), "{text}");
    }

    #[test]
    fn withdrawn_routes_with_path_identifiers() {
        // bgp-addpath.out. The original prints the end of the RIB after
        // the routes too, since it counts the withdrawn length down.
        let withdrawn = [0, 0, 0, 20, 24, 8, 2, 0, 0, 0, 0, 21, 24, 8, 2, 1];
        assert!(check_add_path(&withdrawn, 16, 32));
        assert_eq!(
            bgp(&update(&withdrawn, &[], &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 39\n\t  Withdrawn routes:\
             \n\t    8.2.0.0/24   Path Id: 20\n\t    8.2.1.0/24   Path Id: 21\
             \n\t  End-of-Rib Marker (empty NLRI)"
        );
        assert!(!check_add_path(&[24, 8, 2, 0, 24, 8, 2, 1], 8, 32));
        // Too short for path identifiers.
        let text = bgp(&update(&[], &[], &[40, 1]), 1, 0);
        assert!(
            text.ends_with("Updated routes:\n\t    (illegal prefix length)"),
            "{text}"
        );
    }

    #[test]
    fn prefixes_are_masked() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        assert_eq!(
            decode_prefix4(&ndo, &[20, 10, 255, 255], 4).expect("decoded"),
            Decoded::Prefix("10.255.240.0/20".to_string(), 4)
        );
        assert_eq!(
            decode_prefix4(&ndo, &[33], 5).expect("decoded"),
            Decoded::Illegal
        );
        assert_eq!(
            decode_prefix4(&ndo, &[24, 1, 2, 3], 2).expect("decoded"),
            Decoded::Short
        );
        assert_eq!(
            decode_prefix4(&ndo, &[], 0).expect("decoded"),
            Decoded::Short
        );
        assert!(decode_prefix4(&ndo, &[24, 1], 4).is_err());
    }

    #[test]
    fn attribute_sets_and_unknown_attributes() {
        let attrs = [
            &[0xc0, BGPTYPE_ATTR_SET, 8, 0, 0, 0xfd, 0xe8][..],
            &[0x40, BGPTYPE_ORIGIN, 1, 2],
            &[0x8f, 99, 2, 0xab, 0xcd],
        ]
        .concat();
        assert_eq!(
            bgp(&update(&[], &attrs, &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 39\
             \n\t  Attribute Set (128), length: 8, Flags [OT]: \
             \n\t    Origin AS: 65000\
             \n\t      Origin (1), length: 1, Flags [T]: Incomplete\
             \n\t  Unknown Attribute (99), length: 2, Flags [O+f]: \
             \n\t    no Attribute 99 decoder\n\t    0x0000:  abcd"
        );
        // Each level of nesting adds an attribute set.
        let mut inner = vec![0x40, BGPTYPE_ORIGIN, 1, 0];
        for _ in 0..=ATTR_SET_MAX_LEVEL {
            let mut set = vec![0xc0, BGPTYPE_ATTR_SET, (inner.len() + 4) as u8, 0, 0, 0, 1];
            set.extend(inner);
            inner = set;
        }
        let text = bgp(&update(&[], &inner, &[]), 1, 0);
        assert!(
            text.ends_with(": (too many nested levels, not recursing)"),
            "{text}"
        );
    }

    #[test]
    fn communities() {
        let attrs = [
            0xc0,
            BGPTYPE_COMMUNITIES,
            12,
            0,
            1,
            0,
            2,
            0xff,
            0xff,
            0xff,
            0x01,
            0,
            3,
            0,
            4,
        ];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [OT]: 1:2,  NO_EXPORT3:4"), "{text}");
    }

    #[test]
    fn open_with_capabilities() {
        let caps = [
            &[BGP_CAPCODE_MP, 4, 0, 1, 0, 1][..],
            &[BGP_CAPCODE_AS_NEW, 4, 0, 1, 0, 0],
            &[BGP_CAPCODE_ADD_PATH, 4, 0, 1, 1, 5],
            &[BGP_CAPCODE_RESTART, 6, 0x80, 0x78, 0, 1, 1, 0x80],
        ]
        .concat();
        let mut body = vec![4, 0x5b, 0xa0, 0, 180, 0, 0, 1, 1];
        body.push(caps.len() as u8 + 2);
        body.extend([BGP_OPT_CAP, caps.len() as u8]);
        body.extend(caps);
        assert_eq!(
            bgp(&message(BGP_OPEN, &body), 1, 1),
            ": BGP\n\tOpen Message (1), length: 57\
             \n\t  Version 4, my AS 23456, Holdtime 180s, ID 0.0.1.1\
             \n\t  Optional parameters, length: 28\
             \n\t    Option Capabilities Advertisement (2), length: 26\
             \n\t      Multiprotocol Extensions (1), length: 4\
             \n\t\tAFI IPv4 (1), SAFI Unicast (1)\
             \n\t      32-Bit AS Number (65), length: 4\n\t\t 4 Byte AS 1.0\
             \n\t      Multiple Paths (69), length: 4\
             \n\t\tAFI IPv4 (1), SAFI Unicast (1), Send/Receive: Bogus (0x05)\
             \n\t      Graceful Restart (64), length: 6\
             \n\t\tRestart Flags: [R], Restart Time 120s\
             \n\t\t  AFI IPv4 (1), SAFI Unicast (1), Forwarding state preserved: yes"
        );
    }

    #[test]
    fn notifications() {
        let text = bgp(&message(BGP_NOTIFICATION, &[5, 1]), 1, 0);
        assert!(
            text.ends_with(", Finite State Machine Error (5) subcode In OpenSent State (1)"),
            "{text}"
        );
        // bgp-shutdown-communication.out, with trailing data.
        let body = [&[6, 2, 4][..], b"test", &[0xab, 0xcd]].concat();
        assert_eq!(
            bgp(&message(BGP_NOTIFICATION, &body), 1, 0),
            ": BGP\n\tNotification Message (3), length: 28, Cease (6), subcode \
             Administrative Shutdown (2), Shutdown Communication (length: 4): \"test\", \
             Data: (length: 2)\n\t\t0x0000:  abcd"
        );
        let body = [&[6, 4, 200][..], b"test"].concat();
        let text = bgp(&message(BGP_NOTIFICATION, &body), 1, 0);
        assert!(
            text.ends_with(
                "invalid Shutdown Communication length, Data: (length: 5)\
                 \n\t\t0x0000:  c874 6573 74"
            ),
            "{text}"
        );
        let body = [6, 1, 0, 1, 1, 0, 0, 0, 100];
        let text = bgp(&message(BGP_NOTIFICATION, &body), 1, 0);
        assert!(
            text.ends_with("(1), AFI IPv4 (1), SAFI Unicast (1), Max Prefixes: 100"),
            "{text}"
        );
    }

    #[test]
    fn route_refresh() {
        let bp = message(BGP_ROUTE_REFRESH, &[0, 2, 0, 128]);
        assert_eq!(
            bgp(&bp, 1, 0),
            ": BGP\n\tRoute Refresh Message (5), length: 23\
             \n\t  AFI IPv6 (2), SAFI labeled VPN Unicast (128)"
        );
        assert_eq!(
            bgp(&message(BGP_ROUTE_REFRESH, &[0, 2]), 1, 0),
            ": BGP\n\tRoute Refresh Message (5), length: 21 [|bgp]"
        );
    }
}
