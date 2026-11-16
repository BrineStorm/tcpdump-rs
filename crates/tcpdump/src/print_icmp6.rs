// Copyright (c) 1988, 1989, 1990, 1991, 1993, 1994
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

//! ICMPv6 with neighbor discovery and multicast listener discovery, after
//! print-icmp6.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string, tcpport_string, udpport_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::in_cksum::in_cksum_shouldbe;
use crate::ipproto::{
    IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMPV6,
    IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP,
};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print_ascii::hex_print;
use crate::print_domain::fqdn_print;
use crate::print_frag6::IP6F_OFF_MASK;
use crate::print_ip6::{IP6_DST, IP6_FRAG_LEN, IP6_HDRLEN, IP6_NXT, IP6_SRC, nextproto6_cksum};
use crate::util_print::{
    bittok2str, bittok2str_nosep, fn_print_char, nd_print_invalid, nd_print_trunc,
    print_unknown_data, tok2str,
};

/// Message types.
pub const ICMP6_DST_UNREACH: u8 = 1;
pub const ICMP6_PACKET_TOO_BIG: u8 = 2;
pub const ICMP6_TIME_EXCEEDED: u8 = 3;
pub const ICMP6_PARAM_PROB: u8 = 4;
pub const ICMP6_ECHO_REQUEST: u8 = 128;
pub const ICMP6_ECHO_REPLY: u8 = 129;
pub const MLD6_LISTENER_QUERY: u8 = 130;
pub const MLD6_LISTENER_REPORT: u8 = 131;
pub const MLD6_LISTENER_DONE: u8 = 132;
pub const ND_ROUTER_SOLICIT: u8 = 133;
pub const ND_ROUTER_ADVERT: u8 = 134;
pub const ND_NEIGHBOR_SOLICIT: u8 = 135;
pub const ND_NEIGHBOR_ADVERT: u8 = 136;
pub const ND_REDIRECT: u8 = 137;
pub const ICMP6_ROUTER_RENUMBERING: u8 = 138;
pub const ICMP6_NI_QUERY: u8 = 139;
pub const ICMP6_NI_REPLY: u8 = 140;
pub const IND_SOLICIT: u8 = 141;
pub const IND_ADVERT: u8 = 142;
pub const ICMP6_V2_MEMBERSHIP_REPORT: u8 = 143;
pub const MLDV2_LISTENER_REPORT: u8 = 143;
pub const ICMP6_HADISCOV_REQUEST: u8 = 144;
pub const ICMP6_HADISCOV_REPLY: u8 = 145;
pub const ICMP6_MOBILEPREFIX_SOLICIT: u8 = 146;
pub const ICMP6_MOBILEPREFIX_ADVERT: u8 = 147;
pub const MLD6_MTRACE_RESP: u8 = 200;
pub const MLD6_MTRACE: u8 = 201;
pub const ND_RPL_MESSAGE: u8 = 155;

/// Codes of the error messages.
pub const ICMP6_DST_UNREACH_NOROUTE: u8 = 0;
pub const ICMP6_DST_UNREACH_ADMIN: u8 = 1;
pub const ICMP6_DST_UNREACH_BEYONDSCOPE: u8 = 2;
pub const ICMP6_DST_UNREACH_ADDR: u8 = 3;
pub const ICMP6_DST_UNREACH_NOPORT: u8 = 4;
pub const ICMP6_TIME_EXCEED_TRANSIT: u8 = 0;
pub const ICMP6_TIME_EXCEED_REASSEMBLY: u8 = 1;
pub const ICMP6_PARAMPROB_HEADER: u8 = 0;
pub const ICMP6_PARAMPROB_NEXTHEADER: u8 = 1;
pub const ICMP6_PARAMPROB_OPTION: u8 = 2;
pub const ICMP6_PARAMPROB_FRAGHDRCHAIN: u8 = 3;

/// The lengths of multicast listener queries of version 1 and 2.
pub const MLD_MINLEN: u32 = 24;
pub const MLDV2_MINLEN: u32 = 28;

/// Flags of router and neighbor advertisements and of prefixes.
pub const ND_RA_FLAG_MANAGED: u8 = 0x80;
pub const ND_RA_FLAG_OTHER: u8 = 0x40;
pub const ND_RA_FLAG_HOME_AGENT: u8 = 0x20;
pub const ND_RA_FLAG_IPV6ONLY: u8 = 0x02;
pub const ND_RA_FLAG_RTPREF_MASK: u8 = 0x18;
pub const ND_NA_FLAG_ROUTER: u32 = 0x80000000;
pub const ND_NA_FLAG_SOLICITED: u32 = 0x40000000;
pub const ND_NA_FLAG_OVERRIDE: u32 = 0x20000000;
pub const ND_OPT_PI_FLAG_ONLINK: u8 = 0x80;
pub const ND_OPT_PI_FLAG_AUTO: u8 = 0x40;
pub const ND_OPT_PI_FLAG_ROUTER: u8 = 0x20;

/// Neighbor discovery options.
pub const ND_OPT_SOURCE_LINKADDR: u8 = 1;
pub const ND_OPT_TARGET_LINKADDR: u8 = 2;
pub const ND_OPT_PREFIX_INFORMATION: u8 = 3;
pub const ND_OPT_REDIRECTED_HEADER: u8 = 4;
pub const ND_OPT_MTU: u8 = 5;
pub const ND_OPT_ADVINTERVAL: u8 = 7;
pub const ND_OPT_HOMEAGENT_INFO: u8 = 8;
pub const ND_OPT_ROUTE_INFO: u8 = 24;
pub const ND_OPT_RDNSS: u8 = 25;
pub const ND_OPT_DNSSL: u8 = 31;

/// The lengths of the messages before their options.
pub const RTSOLLEN: u32 = 8;
pub const RTADVLEN: u32 = 16;
pub const NDSOLLEN: u32 = 24;
pub const NDADVLEN: u32 = 24;
pub const REDIRECTLEN: u32 = 40;
pub const MPADVLEN: u32 = 8;

/// The ICMPv6 header of 8 bytes, after `struct icmp6_hdr`. The data words
/// at 4 have a meaning for each type. An error quotes the original IPv6
/// header after the ICMPv6 header.
const ICMP6_DATA: usize = 4;
const ICMP6_DATA16_1: usize = 6;
const ICMP6_HDRLEN: usize = 8;
const OIP: usize = ICMP6_HDRLEN;
/// The target address of neighbor discovery messages, and the destination
/// after it in a redirect.
const ND_TARGET: usize = 8;
const ND_RD_DST: usize = 24;

/// print-icmp6.c, icmp6_type_values.
pub const ICMP6_TYPE_VALUES: &[(u8, &str)] = &[
    (ICMP6_DST_UNREACH, "destination unreachable"),
    (ICMP6_PACKET_TOO_BIG, "packet too big"),
    (ICMP6_TIME_EXCEEDED, "time exceeded in-transit"),
    (ICMP6_PARAM_PROB, "parameter problem"),
    (ICMP6_ECHO_REQUEST, "echo request"),
    (ICMP6_ECHO_REPLY, "echo reply"),
    (MLD6_LISTENER_QUERY, "multicast listener query"),
    (MLD6_LISTENER_REPORT, "multicast listener report"),
    (MLD6_LISTENER_DONE, "multicast listener done"),
    (ND_ROUTER_SOLICIT, "router solicitation"),
    (ND_ROUTER_ADVERT, "router advertisement"),
    (ND_NEIGHBOR_SOLICIT, "neighbor solicitation"),
    (ND_NEIGHBOR_ADVERT, "neighbor advertisement"),
    (ND_REDIRECT, "redirect"),
    (ICMP6_ROUTER_RENUMBERING, "router renumbering"),
    (IND_SOLICIT, "inverse neighbor solicitation"),
    (IND_ADVERT, "inverse neighbor advertisement"),
    (MLDV2_LISTENER_REPORT, "multicast listener report v2"),
    (ICMP6_HADISCOV_REQUEST, "ha discovery request"),
    (ICMP6_HADISCOV_REPLY, "ha discovery reply"),
    (ICMP6_MOBILEPREFIX_SOLICIT, "mobile router solicitation"),
    (ICMP6_MOBILEPREFIX_ADVERT, "mobile router advertisement"),
    (ICMP6_NI_QUERY, "node information query"),
    (ICMP6_NI_REPLY, "node information reply"),
    (MLD6_MTRACE, "mtrace message"),
    (MLD6_MTRACE_RESP, "mtrace response"),
    (ND_RPL_MESSAGE, "RPL"),
];

/// print-icmp6.c, icmp6_dst_unreach_code_values.
pub const ICMP6_DST_UNREACH_CODE_VALUES: &[(u8, &str)] = &[
    (ICMP6_DST_UNREACH_NOROUTE, "unreachable route"),
    (ICMP6_DST_UNREACH_ADMIN, " unreachable prohibited"),
    (ICMP6_DST_UNREACH_BEYONDSCOPE, "beyond scope"),
    (ICMP6_DST_UNREACH_ADDR, "unreachable address"),
    (ICMP6_DST_UNREACH_NOPORT, "unreachable port"),
];

/// print-icmp6.c, icmp6_opt_pi_flag_values.
pub const ICMP6_OPT_PI_FLAG_VALUES: &[(u8, &str)] = &[
    (ND_OPT_PI_FLAG_ONLINK, "onlink"),
    (ND_OPT_PI_FLAG_AUTO, "auto"),
    (ND_OPT_PI_FLAG_ROUTER, "router"),
];

/// print-icmp6.c, icmp6_opt_ra_flag_values.
pub const ICMP6_OPT_RA_FLAG_VALUES: &[(u8, &str)] = &[
    (ND_RA_FLAG_MANAGED, "managed"),
    (ND_RA_FLAG_OTHER, "other stateful"),
    (ND_RA_FLAG_HOME_AGENT, "home agent"),
    (ND_RA_FLAG_IPV6ONLY, "ipv6 only"),
];

/// print-icmp6.c, icmp6_nd_na_flag_values.
pub const ICMP6_ND_NA_FLAG_VALUES: &[(u32, &str)] = &[
    (ND_NA_FLAG_ROUTER, "router"),
    (ND_NA_FLAG_SOLICITED, "solicited"),
    (ND_NA_FLAG_OVERRIDE, "override"),
];

/// print-icmp6.c, icmp6_opt_values.
pub const ICMP6_OPT_VALUES: &[(u8, &str)] = &[
    (ND_OPT_SOURCE_LINKADDR, "source link-address"),
    (ND_OPT_TARGET_LINKADDR, "destination link-address"),
    (ND_OPT_PREFIX_INFORMATION, "prefix info"),
    (ND_OPT_REDIRECTED_HEADER, "redirected header"),
    (ND_OPT_MTU, "mtu"),
    (ND_OPT_RDNSS, "rdnss"),
    (ND_OPT_DNSSL, "dnssl"),
    (ND_OPT_ADVINTERVAL, "advertisement interval"),
    (ND_OPT_HOMEAGENT_INFO, "homeagent information"),
    (ND_OPT_ROUTE_INFO, "route info"),
];

/// print-icmp6.c, mldv2report2str.
pub const MLDV2REPORT2STR: &[(u8, &str)] = &[
    (1, "is_in"),
    (2, "is_ex"),
    (3, "to_in"),
    (4, "to_ex"),
    (5, "allow"),
    (6, "block"),
];

/// Where icmp6_print of the original leaves the function.
enum Goto {
    /// `goto trunc`, a failed `ND_TCHECK` or a cut option. The printer
    /// marks the cut and returns normally.
    Trunc,
    /// A failed `GET_` macro, which leaves the printer with longjmp, or an
    /// error of the output.
    Stop(Stop),
}

impl From<Stop> for Goto {
    fn from(stop: Stop) -> Self {
        Goto::Stop(stop)
    }
}

impl From<Truncated> for Goto {
    fn from(_: Truncated) -> Self {
        Goto::Stop(Stop::Truncated)
    }
}

/// Marks a cut message where a printer of the original has its own label
/// `trunc` and returns to its caller.
fn trunc_here(
    ndo: &mut Netdissect,
    print: impl FnOnce(&mut Netdissect) -> Result<(), Goto>,
) -> PrintResult {
    match print(ndo) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) => nd_print_trunc(ndo),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// `ND_TCHECK_LEN`, which jumps to the label `trunc`.
fn tcheck(data: &[u8], offset: usize, len: usize) -> Result<(), Goto> {
    tcheck_len(data, offset, len).map_err(|_| Goto::Trunc)
}

/// The router preference in the flags of a router advertisement or a
/// route information option. print-icmp6.c, get_rtpref.
fn get_rtpref(flags: u8) -> &'static str {
    match (flags & ND_RA_FLAG_RTPREF_MASK) >> 3 {
        0 => "medium",
        1 => "high",
        2 => "rsv",
        _ => "low",
    }
}

/// print-icmp6.c, get_lifetime.
fn get_lifetime(lifetime: u32) -> String {
    match lifetime {
        u32::MAX => "infinity".into(),
        _ => format!("{lifetime}s"),
    }
}

/// The transport header after the IPv6 header at `ip6` and its extension
/// headers, with its protocol, when its destination port is there.
/// print-icmp6.c, get_upperlayer.
fn get_upperlayer(bp: &[u8], ip6: usize) -> Option<(usize, u8)> {
    let mut nh = get_u8(bp, ip6 + IP6_NXT).ok()?;
    let mut hlen = IP6_HDRLEN as usize;
    let mut pos = ip6;
    while pos < bp.len() {
        pos += hlen;
        match nh {
            IPPROTO_UDP | IPPROTO_TCP => {
                // The destination port is at the same place in both.
                tcheck_len(bp, pos + 2, 2).ok()?;
                return Some((pos, nh));
            }
            IPPROTO_HOPOPTS | IPPROTO_DSTOPTS | IPPROTO_ROUTING => {
                let len = get_u8(bp, pos + 1).ok()?;
                nh = get_u8(bp, pos).ok()?;
                hlen = (usize::from(len) + 1) << 3;
            }
            IPPROTO_FRAGMENT => {
                // Only the first fragment has the transport header.
                if get_be_u16(bp, pos + 2).ok()? & IP6F_OFF_MASK != 0 {
                    return None;
                }
                nh = get_u8(bp, pos).ok()?;
                hlen = IP6_FRAG_LEN;
            }
            IPPROTO_AH => {
                let len = get_u8(bp, pos + 1).ok()?;
                nh = get_u8(bp, pos).ok()?;
                hlen = (usize::from(len) + 2) << 2;
            }
            _ => return None,
        }
    }
    None
}

/// Prints the neighbor discovery options in `opts`. `resid` is what the
/// message length leaves for them, negative when the message is shorter
/// than its fixed part, like the signed count of the original.
/// print-icmp6.c, icmp6_opt_print.
fn icmp6_opt_print(ndo: &mut Netdissect, opts: &[u8], mut resid: i32) -> Result<(), Goto> {
    let mut cp = 0;
    while cp < opts.len() {
        tcheck(opts, cp + 1, 1)?;
        if resid <= 0 {
            return Ok(());
        }
        let opt_type = get_u8(opts, cp)?;
        let opt_len = get_u8(opts, cp + 1)?;
        let len = usize::from(opt_len) << 3;
        if opt_len == 0 || cp + len > opts.len() {
            return Err(Goto::Trunc);
        }
        let name = tok2str(ICMP6_OPT_VALUES, opt_type).unwrap_or("unknown");
        nd_print!(
            ndo,
            "\n\t  {name} option ({opt_type}), length {len} ({opt_len}): "
        )?;
        match opt_type {
            ND_OPT_SOURCE_LINKADDR | ND_OPT_TARGET_LINKADDR => {
                // print-icmp6.c, print_lladdr.
                for i in 0..len - 2 {
                    if i > 0 {
                        nd_print!(ndo, ":")?;
                    }
                    nd_print!(ndo, "{:02x}", get_u8(opts, cp + 2 + i)?)?;
                }
            }
            ND_OPT_PREFIX_INFORMATION => {
                let prefix = get_ip6addr_string(ndo, opts, cp + 16)?;
                let prefix_len = get_u8(opts, cp + 2)?;
                let badlen = if opt_len != 4 { "badlen" } else { "" };
                let flags = get_u8(opts, cp + 3)?;
                let flags = bittok2str(ICMP6_OPT_PI_FLAG_VALUES, flags.into());
                let valid = get_lifetime(get_be_u32(opts, cp + 4)?);
                nd_print!(
                    ndo,
                    "{prefix}/{prefix_len}{badlen}, Flags [{}], valid time {valid}",
                    flags.as_deref().unwrap_or("none")
                )?;
                let preferred = get_lifetime(get_be_u32(opts, cp + 8)?);
                nd_print!(ndo, ", pref. time {preferred}")?;
            }
            // The original dumps from the first option on here.
            ND_OPT_REDIRECTED_HEADER => {
                print_unknown_data(ndo, opts, 0, "\n\t    ", len as u32)?;
            }
            ND_OPT_MTU => {
                let mtu = get_be_u32(opts, cp + 4)?;
                let bad = if opt_len != 1 {
                    "bad option length"
                } else {
                    ""
                };
                nd_print!(ndo, " {mtu}{bad}")?;
            }
            ND_OPT_RDNSS => {
                nd_print!(ndo, " lifetime {}s,", get_be_u32(opts, cp + 4)?)?;
                for i in 0..usize::from((opt_len - 1) / 2) {
                    let addr = get_ip6addr_string(ndo, opts, cp + 8 + 16 * i)?;
                    nd_print!(ndo, " addr: {addr}")?;
                }
            }
            ND_OPT_DNSSL => {
                let lifetime = get_be_u32(opts, cp + 4)?;
                nd_print!(ndo, " lifetime {lifetime}s, domain(s):")?;
                // RFC 1035 names follow each other, the base of their
                // pointers is the start of the options.
                let mut domp = cp + 8;
                while domp < cp + len && get_u8(opts, domp)? != 0 {
                    nd_print!(ndo, " ")?;
                    domp = fqdn_print(ndo, opts, domp, 0)?.ok_or(Goto::Trunc)?;
                }
            }
            ND_OPT_ADVINTERVAL => {
                nd_print!(ndo, " {}ms", get_be_u32(opts, cp + 4)?)?;
            }
            ND_OPT_HOMEAGENT_INFO => {
                let preference = get_be_u16(opts, cp + 4)?;
                let lifetime = get_be_u16(opts, cp + 6)?;
                nd_print!(ndo, " preference {preference}, lifetime {lifetime}")?;
            }
            ND_OPT_ROUTE_INFO => {
                tcheck(opts, cp + 4, 4)?;
                // The prefix has as many bytes as the option has room for.
                let mut prefix = [0; 16];
                let prefix_len = match opt_len {
                    1 => 0,
                    2 => 8,
                    3 => 16,
                    _ => return Err(Goto::Trunc),
                };
                for (to, from) in prefix.iter_mut().zip(get_bytes(opts, cp + 8, prefix_len)?) {
                    *to = *from;
                }
                let prefix = get_ip6addr_string(ndo, &prefix, 0)?;
                nd_print!(ndo, " {prefix}/{}", get_u8(opts, cp + 2)?)?;
                nd_print!(ndo, ", pref={}", get_rtpref(get_u8(opts, cp + 3)?))?;
                let lifetime = get_lifetime(get_be_u32(opts, cp + 4)?);
                nd_print!(ndo, ", lifetime={lifetime}")?;
            }
            _ => {
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, opts, cp + 2, "\n\t  ", len as u32 - 2)?;
                    return Ok(());
                }
            }
        }
        if ndo.vflag > 1 {
            print_unknown_data(ndo, opts, cp + 2, "\n\t    ", len as u32 - 2)?;
        }
        cp += len;
        resid -= len as i32;
    }
    Ok(())
}

/// Prints the options of a message with a fixed part of `fixed` bytes.
fn options_print(ndo: &mut Netdissect, bp: &[u8], length: u32, fixed: u32) -> Result<(), Goto> {
    // The original passes the unsigned difference as an int.
    let resid = length.wrapping_sub(fixed) as i32;
    icmp6_opt_print(ndo, after(bp, fixed as usize), resid)
}

/// A multicast listener message of version 1. print-icmp6.c, mld6_print.
fn mld6_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    if bp.len() < MLD_MINLEN as usize {
        return Ok(());
    }
    nd_print!(ndo, "max resp delay: {} ", get_be_u16(bp, ICMP6_DATA)?)?;
    nd_print!(ndo, "addr: {}", get_ip6addr_string(ndo, bp, 8)?)
}

/// The group records of a multicast listener report of version 2.
/// print-icmp6.c, mldv2_report_print.
fn mldv2_report_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    if len < 8 {
        return nd_print!(ndo, " [invalid len {len}]");
    }
    let ngroups = get_be_u16(bp, ICMP6_DATA16_1)?;
    nd_print!(ndo, ", {ngroups} group record(s)")?;
    if ndo.vflag == 0 {
        return Ok(());
    }
    // Wider than the counts of the original, which stay below the length.
    let len = u64::from(len);
    let mut group = 8u64;
    for _ in 0..ngroups {
        // The type, the length of the auxiliary data, the number of
        // sources and the group address.
        if len < group + 20 {
            return nd_print!(ndo, " [invalid number of groups]");
        }
        let at = group as usize;
        nd_print!(ndo, " [gaddr {}", get_ip6addr_string(ndo, bp, at + 4)?)?;
        let record_type = get_u8(bp, at)?;
        match tok2str(MLDV2REPORT2STR, record_type) {
            Some(name) => nd_print!(ndo, " {name}")?,
            None => nd_print!(ndo, "  [v2-report-#{record_type}]")?,
        }
        let nsrcs = get_be_u16(bp, at + 2)?;
        if len < group + 20 + u64::from(nsrcs) * 16 {
            return nd_print!(ndo, " [invalid number of sources {nsrcs}]");
        }
        if ndo.vflag == 1 {
            nd_print!(ndo, ", {nsrcs} source(s)")?;
        } else {
            nd_print!(ndo, " {{")?;
            for j in 0..usize::from(nsrcs) {
                nd_print!(ndo, " {}", get_ip6addr_string(ndo, bp, at + 20 + 16 * j)?)?;
            }
            nd_print!(ndo, " }}")?;
        }
        group += 20 + u64::from(nsrcs) * 16;
        nd_print!(ndo, "]")?;
    }
    Ok(())
}

/// A time code of RFC 3810 with a mantissa of `mant_bits` bits and an
/// exponent of 3 bits above it, for values from `1 << (mant_bits + 3)` on.
fn mld_time_code(code: u32, mant_bits: u32) -> u32 {
    let mant = code & ((1 << mant_bits) - 1);
    let exp = (code >> mant_bits) & 7;
    (mant | 1 << mant_bits) << (exp + 3)
}

/// A multicast listener query of version 2. print-icmp6.c,
/// mldv2_query_print.
fn mldv2_query_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    if len < MLDV2_MINLEN {
        return nd_print!(ndo, " [invalid len {len}]");
    }
    let mrc = u32::from(get_be_u16(bp, ICMP6_DATA)?);
    let mrt = if mrc < 32768 {
        mrc
    } else {
        mld_time_code(mrc, 12)
    };
    if ndo.vflag != 0 {
        nd_print!(ndo, " [max resp delay={mrt}]")?;
    }
    nd_print!(ndo, " [gaddr {}", get_ip6addr_string(ndo, bp, 8)?)?;
    if ndo.vflag != 0 {
        let flags = get_u8(bp, 24)?;
        if flags & 0x08 != 0 {
            nd_print!(ndo, " sflag")?;
        }
        if flags & 0x07 != 0 {
            nd_print!(ndo, " robustness={}", flags & 0x07)?;
        }
        let qqic = u32::from(get_u8(bp, 25)?);
        let qqi = if qqic < 128 {
            qqic
        } else {
            mld_time_code(qqic, 4)
        };
        nd_print!(ndo, " qqi={qqi}")?;
    }
    let nsrcs = get_be_u16(bp, 26)?;
    if nsrcs > 0 {
        if len < MLDV2_MINLEN + u32::from(nsrcs) * 16 {
            nd_print!(ndo, " [invalid number of sources]")?;
        } else if ndo.vflag > 1 {
            nd_print!(ndo, " {{")?;
            for i in 0..usize::from(nsrcs) {
                nd_print!(ndo, " {}", get_ip6addr_string(ndo, bp, 28 + 16 * i)?)?;
            }
            nd_print!(ndo, " }}")?;
        } else {
            nd_print!(ndo, ", {nsrcs} source(s)")?;
        }
    }
    nd_print!(ndo, "]")
}

/// The rest of a destination unreachable message. Returns false where the
/// original dumps the message and returns early.
fn dst_unreach_print(ndo: &mut Netdissect, bp: &[u8], length: u32, code: u8) -> Result<bool, Goto> {
    match tok2str(ICMP6_DST_UNREACH_CODE_VALUES, code) {
        Some(name) => nd_print!(ndo, ", {name}")?,
        None => nd_print!(ndo, ", unknown unreach code ({code})")?,
    }
    let dst = |ndo: &Netdissect| get_ip6addr_string(ndo, bp, OIP + IP6_DST);
    match code {
        ICMP6_DST_UNREACH_NOROUTE | ICMP6_DST_UNREACH_ADMIN | ICMP6_DST_UNREACH_ADDR => {
            nd_print!(ndo, " {}", dst(ndo)?)?;
        }
        ICMP6_DST_UNREACH_BEYONDSCOPE => {
            let src = get_ip6addr_string(ndo, bp, OIP + IP6_SRC)?;
            nd_print!(ndo, " {}, source address {src}", dst(ndo)?)?;
        }
        ICMP6_DST_UNREACH_NOPORT => {
            let (uh, prot) = get_upperlayer(bp, OIP).ok_or(Goto::Trunc)?;
            let dport = get_be_u16(bp, uh + 2)?;
            let dst = dst(ndo)?;
            match prot {
                IPPROTO_TCP => nd_print!(ndo, ", {dst} tcp port {}", tcpport_string(ndo, dport))?,
                IPPROTO_UDP => nd_print!(ndo, ", {dst} udp port {}", udpport_string(ndo, dport))?,
                _ => nd_print!(ndo, ", {dst} protocol {prot} port {dport} unreachable")?,
            }
        }
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, bp, 0, "\n\t", length)?;
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Prints an ICMPv6 message `bp` of `length` bytes. `ip6` is the IPv6
/// header for the checksum, and `fragmented` tells whether more fragments
/// follow, and then the checksum is not checked. print-icmp6.c,
/// icmp6_print.
pub fn icmp6_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    ip6: &[u8],
    fragmented: bool,
) -> PrintResult {
    match message_print(ndo, bp, length, ip6, fragmented) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) => nd_print_trunc(ndo),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

fn message_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    ip6: &[u8],
    fragmented: bool,
) -> Result<(), Goto> {
    ndo.protocol = "icmp6";
    if length == 0 {
        nd_print!(ndo, "ICMP6, length 0")?;
        nd_print_invalid(ndo)?;
        return Ok(());
    }
    if ndo.vflag != 0 && !fragmented && tcheck_len(bp, 0, length as usize).is_ok() {
        let field = get_be_u16(bp, 2)?;
        let sum = nextproto6_cksum(ip6, bp, length, length as usize, IPPROTO_ICMPV6)?;
        if sum != 0 {
            let shouldbe = in_cksum_shouldbe(field, sum);
            nd_print!(ndo, "[bad icmp6 cksum 0x{field:04x} -> 0x{shouldbe:04x}!] ")?;
        } else {
            nd_print!(ndo, "[icmp6 sum ok] ")?;
        }
    }
    let icmp6_type = get_u8(bp, 0)?;
    match tok2str(ICMP6_TYPE_VALUES, icmp6_type) {
        Some(name) => nd_print!(ndo, "ICMP6, {name}")?,
        None => nd_print!(ndo, "ICMP6, unknown icmp6 type ({icmp6_type})")?,
    }
    // These types print the length here with -v, before their options.
    let length_first = matches!(
        icmp6_type,
        ND_ROUTER_SOLICIT
            | ND_ROUTER_ADVERT
            | ND_NEIGHBOR_ADVERT
            | ND_NEIGHBOR_SOLICIT
            | ND_REDIRECT
            | ICMP6_HADISCOV_REPLY
            | ICMP6_MOBILEPREFIX_ADVERT
    );
    if ndo.vflag != 0 && length_first {
        nd_print!(ndo, ", length {length}")?;
    }
    let code = get_u8(bp, 1)?;
    match icmp6_type {
        ICMP6_DST_UNREACH => {
            if !dst_unreach_print(ndo, bp, length, code)? {
                return Ok(());
            }
        }
        ICMP6_PACKET_TOO_BIG => nd_print!(ndo, ", mtu {}", get_be_u32(bp, ICMP6_DATA)?)?,
        ICMP6_TIME_EXCEEDED => match code {
            ICMP6_TIME_EXCEED_TRANSIT => {
                let dst = get_ip6addr_string(ndo, bp, OIP + IP6_DST)?;
                nd_print!(ndo, " for {dst}")?;
            }
            ICMP6_TIME_EXCEED_REASSEMBLY => nd_print!(ndo, " (reassembly)")?,
            _ => nd_print!(ndo, ", unknown code ({code})")?,
        },
        ICMP6_PARAM_PROB => {
            tcheck(bp, OIP + IP6_DST, 16)?;
            let what = match code {
                ICMP6_PARAMPROB_HEADER => "erroneous",
                ICMP6_PARAMPROB_NEXTHEADER => "next header",
                ICMP6_PARAMPROB_OPTION => "option",
                ICMP6_PARAMPROB_FRAGHDRCHAIN => "incomplete header chain",
                _ => "",
            };
            if what.is_empty() {
                nd_print!(ndo, ", code-#{code}")?;
            } else {
                nd_print!(ndo, ", {what} - octet {}", get_be_u32(bp, ICMP6_DATA)?)?;
            }
        }
        ICMP6_ECHO_REQUEST | ICMP6_ECHO_REPLY => {
            let id = get_be_u16(bp, ICMP6_DATA)?;
            let seq = get_be_u16(bp, ICMP6_DATA16_1)?;
            nd_print!(ndo, ", id {id}, seq {seq}")?;
        }
        MLD6_LISTENER_QUERY => {
            if length == MLD_MINLEN {
                mld6_print(ndo, bp)?;
            } else if length >= MLDV2_MINLEN {
                nd_print!(ndo, " v2")?;
                mldv2_query_print(ndo, bp, length)?;
            } else {
                nd_print!(ndo, " unknown-version (len {length}) ")?;
            }
        }
        MLD6_LISTENER_REPORT | MLD6_LISTENER_DONE => mld6_print(ndo, bp)?,
        ND_ROUTER_SOLICIT => {
            if ndo.vflag != 0 {
                options_print(ndo, bp, length, RTSOLLEN)?;
            }
        }
        ND_ROUTER_ADVERT => {
            if ndo.vflag != 0 {
                let hop_limit = get_u8(bp, 4)?;
                let flags = get_u8(bp, 5)?;
                let flag_names = bittok2str(ICMP6_OPT_RA_FLAG_VALUES, flags.into());
                let lifetime = get_be_u16(bp, 6)?;
                let reachable = get_be_u32(bp, 8)?;
                let retransmit = get_be_u32(bp, 12)?;
                nd_print!(
                    ndo,
                    "\n\thop limit {hop_limit}, Flags [{}], pref {}, router lifetime {lifetime}s, \
                     reachable time {reachable}ms, retrans timer {retransmit}ms",
                    flag_names.as_deref().unwrap_or("none"),
                    get_rtpref(flags)
                )?;
                options_print(ndo, bp, length, RTADVLEN)?;
            }
        }
        ND_NEIGHBOR_SOLICIT => {
            let target = get_ip6addr_string(ndo, bp, ND_TARGET)?;
            nd_print!(ndo, ", who has {target}")?;
            if ndo.vflag != 0 {
                options_print(ndo, bp, length, NDSOLLEN)?;
            }
        }
        ND_NEIGHBOR_ADVERT => {
            let target = get_ip6addr_string(ndo, bp, ND_TARGET)?;
            nd_print!(ndo, ", tgt is {target}")?;
            if ndo.vflag != 0 {
                let flags = get_be_u32(bp, ICMP6_DATA)?;
                let names = bittok2str(ICMP6_ND_NA_FLAG_VALUES, flags);
                nd_print!(ndo, ", Flags [{}]", names.as_deref().unwrap_or("none"))?;
                options_print(ndo, bp, length, NDADVLEN)?;
            }
        }
        ND_REDIRECT => {
            nd_print!(ndo, ", {}", get_ip6addr_string(ndo, bp, ND_RD_DST)?)?;
            nd_print!(ndo, " to {}", get_ip6addr_string(ndo, bp, ND_TARGET)?)?;
            if ndo.vflag != 0 {
                options_print(ndo, bp, length, REDIRECTLEN)?;
            }
        }
        // These printers mark a cut message themselves and go on.
        ICMP6_ROUTER_RENUMBERING => trunc_here(ndo, |ndo| icmp6_rrenum_print(ndo, bp))?,
        ICMP6_NI_QUERY | ICMP6_NI_REPLY => {
            trunc_here(ndo, |ndo| icmp6_nodeinfo_print(ndo, length, bp))?;
        }
        IND_SOLICIT | IND_ADVERT => {}
        ICMP6_V2_MEMBERSHIP_REPORT => mldv2_report_print(ndo, bp, length)?,
        ICMP6_MOBILEPREFIX_SOLICIT | ICMP6_HADISCOV_REQUEST => {
            nd_print!(ndo, ", id 0x{:04x}", get_be_u16(bp, ICMP6_DATA)?)?;
        }
        ICMP6_HADISCOV_REPLY => {
            if ndo.vflag != 0 {
                nd_print!(ndo, ", id 0x{:04x}", get_be_u16(bp, ICMP6_DATA)?)?;
                // The home agent addresses up to the end of the message
                // or of the capture.
                let end = bp.len().min(length as usize);
                for at in (ICMP6_HDRLEN..end).step_by(16) {
                    nd_print!(ndo, ", {}", get_ip6addr_string(ndo, bp, at)?)?;
                }
            }
        }
        ICMP6_MOBILEPREFIX_ADVERT => {
            if ndo.vflag != 0 {
                nd_print!(ndo, ", id 0x{:04x}", get_be_u16(bp, ICMP6_DATA)?)?;
                let flags = get_be_u16(bp, ICMP6_DATA16_1)?;
                if flags & 0xc000 != 0 {
                    nd_print!(ndo, " ")?;
                }
                if flags & 0x8000 != 0 {
                    nd_print!(ndo, "M")?;
                }
                if flags & 0x4000 != 0 {
                    nd_print!(ndo, "O")?;
                }
                options_print(ndo, bp, length, MPADVLEN)?;
            }
        }
        // The data words of the header are the start of the message.
        ND_RPL_MESSAGE => rpl_print(ndo, code, after(bp, ICMP6_DATA), length.wrapping_sub(4))?,
        _ => {
            nd_print!(ndo, ", length {length}")?;
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, bp, 0, "\n\t", length)?;
            }
            return Ok(());
        }
    }
    if ndo.vflag == 0 {
        nd_print!(ndo, ", length {length}")?;
    }
    Ok(())
}

/// Subjects of node information queries and codes of their replies.
pub const ICMP6_NI_SUBJ_IPV6: u8 = 0;
pub const ICMP6_NI_SUBJ_FQDN: u8 = 1;
pub const ICMP6_NI_SUBJ_IPV4: u8 = 2;
pub const ICMP6_NI_SUCCESS: u8 = 0;
pub const ICMP6_NI_REFUSED: u8 = 1;
pub const ICMP6_NI_UNKNOWN: u8 = 2;

/// Query types and flags of node information messages.
pub const NI_QTYPE_NOOP: u16 = 0;
pub const NI_QTYPE_NODENAME: u16 = 2;
pub const NI_QTYPE_NODEADDR: u16 = 3;
pub const NI_QTYPE_IPV4ADDR: u16 = 4;
pub const NI_NODEADDR_FLAG_TRUNCATE: u16 = 0x0001;
pub const NI_NODEADDR_FLAG_ALL: u16 = 0x0002;
pub const NI_NODEADDR_FLAG_COMPAT: u16 = 0x0004;
pub const NI_NODEADDR_FLAG_LINKLOCAL: u16 = 0x0008;
pub const NI_NODEADDR_FLAG_SITELOCAL: u16 = 0x0010;
pub const NI_NODEADDR_FLAG_GLOBAL: u16 = 0x0020;

/// The length of a node information message without its data.
const NI_HDRLEN: usize = 16;

/// print-icmp6.c, ni_nodeaddr_flag_values.
pub const NI_NODEADDR_FLAG_VALUES: &[(u16, &str)] = &[
    (NI_NODEADDR_FLAG_TRUNCATE, "T"),
    (NI_NODEADDR_FLAG_ALL, "A"),
    (NI_NODEADDR_FLAG_COMPAT, "C"),
    (NI_NODEADDR_FLAG_LINKLOCAL, "L"),
    (NI_NODEADDR_FLAG_SITELOCAL, "S"),
    (NI_NODEADDR_FLAG_GLOBAL, "G"),
];

/// print-icmp6.c, ni_ipv4addr_flag_values.
pub const NI_IPV4ADDR_FLAG_VALUES: &[(u16, &str)] = &[
    (NI_NODEADDR_FLAG_TRUNCATE, "T"),
    (NI_NODEADDR_FLAG_ALL, "A"),
];

/// Codes and flags of router renumbering messages.
pub const ICMP6_ROUTER_RENUMBERING_COMMAND: u8 = 0;
pub const ICMP6_ROUTER_RENUMBERING_RESULT: u8 = 1;
pub const ICMP6_ROUTER_RENUMBERING_SEQNUM_RESET: u8 = 255;
pub const ICMP6_RR_FLAGS_TEST: u8 = 0x80;
pub const ICMP6_RR_FLAGS_REQRESULT: u8 = 0x40;
pub const ICMP6_RR_FLAGS_FORCEAPPLY: u8 = 0x20;
pub const ICMP6_RR_FLAGS_SPECSITE: u8 = 0x10;
pub const ICMP6_RR_FLAGS_PREVDONE: u8 = 0x08;
pub const RPM_PCO_ADD: u8 = 1;
pub const RPM_PCO_CHANGE: u8 = 2;
pub const RPM_PCO_SETGLOBAL: u8 = 3;

/// The flags of a use-prefix part in the first byte of its flags field.
/// The original tests the byte against `htonl` of the 32-bit flags, which
/// on the little-endian machines of its test outputs is the top byte.
const RR_PCOUSE_FLAGS_DECRVLTIME: u8 = 0x80;
const RR_PCOUSE_FLAGS_DECRPLTIME: u8 = 0x40;

/// The lengths of the router renumbering header and of its match-prefix
/// and use-prefix parts.
const RR_HDRLEN: usize = 16;
const RR_PCO_MATCH_LEN: usize = 24;
const RR_PCO_USE_LEN: usize = 32;

/// print-icmp6.c, router_renum_flag_values.
pub const ROUTER_RENUM_FLAG_VALUES: &[(u8, &str)] = &[
    (ICMP6_RR_FLAGS_TEST, "T"),
    (ICMP6_RR_FLAGS_REQRESULT, "R"),
    (ICMP6_RR_FLAGS_FORCEAPPLY, "A"),
    (ICMP6_RR_FLAGS_SPECSITE, "S"),
    (ICMP6_RR_FLAGS_PREVDONE, "P"),
];

/// RPL codes, after `enum ND_RPL_CODE`. The top bit marks a secured
/// message.
pub const ND_RPL_DAG_IS: u8 = 0x00;
pub const ND_RPL_DAG_IO: u8 = 0x01;
pub const ND_RPL_DAO: u8 = 0x02;
pub const ND_RPL_DAO_ACK: u8 = 0x03;

/// Modes of operation of a DODAG, after `enum RPL_DIO_MOP`.
pub const RPL_DIO_NONSTORING: u8 = 0x0;
pub const RPL_DIO_STORING: u8 = 0x1;
pub const RPL_DIO_NONSTORING_MULTICAST: u8 = 0x2;
pub const RPL_DIO_STORING_MULTICAST: u8 = 0x3;

/// RPL options, after `enum RPL_SUBOPT`.
pub const RPL_OPT_PAD1: u8 = 0;
pub const RPL_OPT_PADN: u8 = 1;
pub const RPL_DIO_METRICS: u8 = 2;
pub const RPL_DIO_ROUTINGINFO: u8 = 3;
pub const RPL_DIO_CONFIG: u8 = 4;
pub const RPL_DAO_RPLTARGET: u8 = 5;
pub const RPL_DAO_TRANSITINFO: u8 = 6;
pub const RPL_DIO_DESTPREFIX: u8 = 8;
pub const RPL_DAO_RPLTARGET_DESC: u8 = 9;

pub const DAGID_LEN: usize = 16;
pub const RPL_GENOPTION_LEN: u32 = 2;
pub const ND_RPL_DAO_MIN_LEN: u32 = 4;
pub const ND_RPL_DAOACK_MIN_LEN: u32 = 4;
pub const RPL_DIO_GROUND_FLAG: u8 = 0x80;

/// The length of `struct nd_rpl_dio`, with the DODAG ID at 8.
const RPL_DIO_LEN: u32 = 24;
const RPL_DIO_DAGID: usize = 8;
/// The K and D flags of a DAO and the D flag of its acknowledgment.
const RPL_DAO_K_MASK: u8 = 0x80;
const RPL_DAO_D_MASK: u8 = 0x40;
const RPL_DAOACK_D_MASK: u8 = 0x80;

/// print-icmp6.c, rpl_mop_values.
pub const RPL_MOP_VALUES: &[(u8, &str)] = &[
    (RPL_DIO_NONSTORING, "nonstoring"),
    (RPL_DIO_STORING, "storing"),
    (RPL_DIO_NONSTORING_MULTICAST, "nonstoring-multicast"),
    (RPL_DIO_STORING_MULTICAST, "storing-multicast"),
];

/// print-icmp6.c, rpl_subopt_values.
pub const RPL_SUBOPT_VALUES: &[(u8, &str)] = &[
    (RPL_OPT_PAD1, "pad1"),
    (RPL_OPT_PADN, "padN"),
    (RPL_DIO_METRICS, "metrics"),
    (RPL_DIO_ROUTINGINFO, "routinginfo"),
    (RPL_DIO_CONFIG, "config"),
    (RPL_DAO_RPLTARGET, "rpltarget"),
    (RPL_DAO_TRANSITINFO, "transitinfo"),
    (RPL_DIO_DESTPREFIX, "destprefix"),
    (RPL_DAO_RPLTARGET_DESC, "rpltargetdesc"),
];

/// The options of an RPL message, which end with the message.
/// print-icmp6.c, rpl_printopts.
fn rpl_printopts(ndo: &mut Netdissect, opts: &[u8], mut length: u32) -> PrintResult {
    let mut at = 0;
    while length != 0 {
        let dio_type = get_u8(opts, at)?;
        let optlen = if dio_type == RPL_OPT_PAD1 {
            nd_print!(ndo, " opt:pad1")?;
            1
        } else {
            if length < RPL_GENOPTION_LEN {
                return nd_print_trunc(ndo);
            }
            let optlen = u32::from(get_u8(opts, at + 1)?) + RPL_GENOPTION_LEN;
            match tok2str(RPL_SUBOPT_VALUES, dio_type) {
                Some(name) => nd_print!(ndo, " opt:{name} len:{optlen} ")?,
                None => nd_print!(ndo, " opt:subopt:{dio_type} len:{optlen} ")?,
            }
            if tcheck_len(opts, at, optlen as usize).is_err() || length < optlen {
                return nd_print_trunc(ndo);
            }
            if ndo.vflag > 2 {
                let content = after(opts, at + RPL_GENOPTION_LEN as usize);
                hex_print(ndo, " ", content, optlen - RPL_GENOPTION_LEN)?;
            }
            optlen
        };
        at += optlen as usize;
        length -= optlen;
    }
    Ok(())
}

/// A DODAG information object. print-icmp6.c, rpl_dio_print.
fn rpl_dio_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length < RPL_DIO_LEN {
        nd_print!(ndo, " [length {length} < {RPL_DIO_LEN}]")?;
        return nd_print_invalid(ndo);
    }
    let dagid = get_ip6addr_string(ndo, bp, RPL_DIO_DAGID)?;
    let dtsn = get_u8(bp, 5)?;
    let instance = get_u8(bp, 0)?;
    let rank = get_be_u16(bp, 2)?;
    let mopprf = get_u8(bp, 4)?;
    let grounded = if mopprf & RPL_DIO_GROUND_FLAG != 0 {
        "grounded,"
    } else {
        ""
    };
    let mop = (mopprf >> 3) & 7;
    let prf = mopprf & 7;
    nd_print!(
        ndo,
        " [dagid:{dagid},seq:{dtsn},instance:{instance},rank:{rank},{grounded}"
    )?;
    match tok2str(RPL_MOP_VALUES, mop) {
        Some(name) => nd_print!(ndo, "mop:{name},prf:{prf}]")?,
        None => nd_print!(ndo, "mop:mop{mop},prf:{prf}]")?,
    }
    if ndo.vflag > 1 {
        let opts = after(bp, RPL_DIO_LEN as usize);
        rpl_printopts(ndo, opts, length - RPL_DIO_LEN)?;
    }
    Ok(())
}

/// The DODAG ID after the fixed part of 4 bytes of a DAO or of its
/// acknowledgment when `present`.
enum Dagid {
    /// The ID or `<elided>`, then the offset and the length of the options.
    Found(String, usize, u32),
    /// The message is too short for the ID.
    TooShort,
    /// The ID is cut, a jump to the label `trunc` of the original.
    Cut,
}

fn rpl_dagid(ndo: &Netdissect, bp: &[u8], length: u32, present: bool) -> Result<Dagid, Truncated> {
    let start = ND_RPL_DAO_MIN_LEN as usize;
    let length = length - ND_RPL_DAO_MIN_LEN;
    if !present {
        return Ok(Dagid::Found("<elided>".into(), start, length));
    }
    if tcheck_len(bp, start, DAGID_LEN).is_err() {
        return Ok(Dagid::Cut);
    }
    if length < DAGID_LEN as u32 {
        return Ok(Dagid::TooShort);
    }
    let dagid = get_ip6addr_string(ndo, bp, start)?;
    Ok(Dagid::Found(
        dagid,
        start + DAGID_LEN,
        length - DAGID_LEN as u32,
    ))
}

/// A destination advertisement object. print-icmp6.c, rpl_dao_print.
fn rpl_dao_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    const TOO_SHORT: &str = " [|length too short]";
    // The original checks the whole structure with the DODAG ID first.
    if tcheck_len(bp, 0, ND_RPL_DAO_MIN_LEN as usize + DAGID_LEN).is_err() {
        return nd_print_trunc(ndo);
    }
    if length < ND_RPL_DAO_MIN_LEN {
        return nd_print!(ndo, "{TOO_SHORT}");
    }
    let flags = get_u8(bp, 1)?;
    let (dagid, opts, length) = match rpl_dagid(ndo, bp, length, flags & RPL_DAO_D_MASK != 0)? {
        Dagid::Found(dagid, opts, length) => (dagid, opts, length),
        Dagid::TooShort => return nd_print!(ndo, "{TOO_SHORT}"),
        Dagid::Cut => return nd_print_trunc(ndo),
    };
    let seq = get_u8(bp, 3)?;
    let instance = get_u8(bp, 0)?;
    let ack = if flags & RPL_DAO_K_MASK != 0 {
        ",acK"
    } else {
        ""
    };
    let has_dagid = if flags & RPL_DAO_D_MASK != 0 {
        ",Dagid"
    } else {
        ""
    };
    nd_print!(
        ndo,
        " [dagid:{dagid},seq:{seq},instance:{instance}{ack}{has_dagid},flags:{flags:02x}]"
    )?;
    if ndo.vflag > 1 {
        rpl_printopts(ndo, after(bp, opts), length)?;
    }
    Ok(())
}

/// A DAO acknowledgment. print-icmp6.c, rpl_daoack_print.
fn rpl_daoack_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    const TOO_SHORT: &str = " [|dao-length too short]";
    if tcheck_len(bp, 0, ND_RPL_DAOACK_MIN_LEN as usize).is_err() {
        return nd_print_trunc(ndo);
    }
    if length < ND_RPL_DAOACK_MIN_LEN {
        return nd_print!(ndo, "{TOO_SHORT}");
    }
    let flags = get_u8(bp, 1)?;
    let (dagid, opts, length) = match rpl_dagid(ndo, bp, length, flags & RPL_DAOACK_D_MASK != 0)? {
        Dagid::Found(dagid, opts, length) => (dagid, opts, length),
        Dagid::TooShort => return nd_print!(ndo, "{TOO_SHORT}"),
        Dagid::Cut => return nd_print_trunc(ndo),
    };
    let seq = get_u8(bp, 2)?;
    let instance = get_u8(bp, 0)?;
    let status = get_u8(bp, 3)?;
    nd_print!(
        ndo,
        " [dagid:{dagid},seq:{seq},instance:{instance},status:{status}]"
    )?;
    // No options are defined for it, but the original prints any.
    if ndo.vflag > 1 {
        rpl_printopts(ndo, after(bp, opts), length)?;
    }
    Ok(())
}

/// An RPL message after the first 4 bytes of the ICMPv6 header.
/// print-icmp6.c, rpl_print.
fn rpl_print(ndo: &mut Netdissect, code: u8, bp: &[u8], length: u32) -> PrintResult {
    if code & 0x80 != 0 {
        // The original does not decode the security part.
        return nd_print!(ndo, ", (SEC) [worktodo]");
    }
    nd_print!(ndo, ", (CLR)")?;
    match code & 0x7f {
        ND_RPL_DAG_IS => nd_print!(ndo, "DODAG Information Solicitation"),
        ND_RPL_DAG_IO => {
            nd_print!(ndo, "DODAG Information Object")?;
            if ndo.vflag != 0 {
                rpl_dio_print(ndo, bp, length)?;
            }
            Ok(())
        }
        ND_RPL_DAO => {
            nd_print!(ndo, "Destination Advertisement Object")?;
            if ndo.vflag != 0 {
                rpl_dao_print(ndo, bp, length)?;
            }
            Ok(())
        }
        ND_RPL_DAO_ACK => {
            nd_print!(ndo, "Destination Advertisement Object Ack")?;
            if ndo.vflag != 0 {
                rpl_daoack_print(ndo, bp, length)?;
            }
            Ok(())
        }
        _ => nd_print!(ndo, "RPL message, unknown code {code}"),
    }
}

/// A DNS name without compression from `cp` to the end of `bp`.
/// print-icmp6.c, dnsname_print.
fn dnsname_print(ndo: &mut Netdissect, bp: &[u8], mut cp: usize) -> PrintResult {
    let ep = bp.len();
    nd_print!(ndo, ", \"")?;
    while cp < ep {
        let label = usize::from(get_u8(bp, cp)?);
        cp += 1;
        if label == 0 {
            if cp == ep {
                // A fully qualified name.
                nd_print!(ndo, ".")?;
            } else if !(cp + 1 == ep && get_u8(bp, cp)? == 0) {
                // A cut name ends with a second zero, anything else is
                // invalid.
                nd_print!(ndo, "???")?;
            }
            break;
        }
        if label > ep - cp {
            nd_print!(ndo, "???")?;
            break;
        }
        for &c in get_bytes(bp, cp, label)? {
            fn_print_char(ndo, c)?;
        }
        cp += label;
        if cp + 1 < ep && get_u8(bp, cp)? != 0 {
            nd_print!(ndo, ".")?;
        }
    }
    nd_print!(ndo, "\"")
}

/// The flags of a node information message in brackets, when any is set.
fn ni_flags_print(ndo: &mut Netdissect, table: &[(u16, &str)], flags: u16) -> PrintResult {
    if flags != 0 {
        let names = bittok2str_nosep(table, flags.into());
        nd_print!(ndo, " [{}]", names.as_deref().unwrap_or("none"))?;
    }
    Ok(())
}

/// A node information query.
fn ni_query_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<(), Goto> {
    let siz = bp.len();
    if siz == ICMP6_HDRLEN + 4 {
        // The who-are-you request of KAME.
        nd_print!(ndo, " who-are-you request")?;
        return Ok(());
    }
    tcheck(bp, 0, NI_HDRLEN)?;
    nd_print!(ndo, " (")?;
    let qtype = get_be_u16(bp, ICMP6_DATA)?;
    match qtype {
        NI_QTYPE_NOOP => nd_print!(ndo, "noop")?,
        NI_QTYPE_NODENAME => nd_print!(ndo, "node name")?,
        NI_QTYPE_NODEADDR | NI_QTYPE_IPV4ADDR => {
            let (name, table) = if qtype == NI_QTYPE_NODEADDR {
                ("node addresses", NI_NODEADDR_FLAG_VALUES)
            } else {
                ("ipv4 addresses", NI_IPV4ADDR_FLAG_VALUES)
            };
            nd_print!(ndo, "{name}")?;
            let flags = get_be_u16(bp, ICMP6_DATA16_1)?;
            ni_flags_print(ndo, table, flags)?;
            if flags & NI_NODEADDR_FLAG_TRUNCATE != 0 {
                nd_print!(ndo, " [invalid flag Truncate present]")?;
            }
        }
        _ => nd_print!(ndo, "unknown")?,
    }
    if qtype == NI_QTYPE_NOOP {
        if siz != NI_HDRLEN && ndo.vflag != 0 {
            nd_print!(ndo, ", invalid len")?;
        }
        nd_print!(ndo, ")")?;
        return Ok(());
    }
    match get_u8(bp, 1)? {
        ICMP6_NI_SUBJ_IPV6 => subject_print(ndo, bp, 16, get_ip6addr_string)?,
        ICMP6_NI_SUBJ_FQDN => {
            nd_print!(ndo, ", subject=DNS name")?;
            dnsname_print(ndo, bp, NI_HDRLEN)?;
        }
        ICMP6_NI_SUBJ_IPV4 => subject_print(ndo, bp, 4, get_ipaddr_string)?,
        _ => nd_print!(ndo, ", unknown subject")?,
    }
    nd_print!(ndo, ")")?;
    Ok(())
}

/// The address of `len` bytes that a node information query asks about.
fn subject_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    len: usize,
    to_string: fn(&Netdissect, &[u8], usize) -> Result<String, Truncated>,
) -> PrintResult {
    // A cut subject is left out.
    if tcheck_len(bp, 0, NI_HDRLEN + len).is_err() {
        return Ok(());
    }
    if bp.len() != NI_HDRLEN + len {
        if ndo.vflag != 0 {
            nd_print!(ndo, ", invalid subject len")?;
        }
        return Ok(());
    }
    nd_print!(ndo, ", subject={}", to_string(ndo, bp, NI_HDRLEN)?)
}

/// A node information reply, of `icmp6len` bytes in the IPv6 header.
fn ni_reply_print(ndo: &mut Netdissect, bp: &[u8], icmp6len: u32) -> Result<(), Goto> {
    let siz = bp.len();
    if icmp6len as usize > siz {
        return Err(Goto::Trunc);
    }
    tcheck(bp, 0, NI_HDRLEN)?;
    nd_print!(ndo, " (")?;
    let code = get_u8(bp, 1)?;
    let mut needcomma = false;
    match code {
        ICMP6_NI_SUCCESS => {
            if ndo.vflag != 0 {
                nd_print!(ndo, "success")?;
                needcomma = true;
            }
        }
        ICMP6_NI_REFUSED | ICMP6_NI_UNKNOWN => {
            let name = if code == ICMP6_NI_REFUSED {
                "refused"
            } else {
                "unknown"
            };
            nd_print!(ndo, "{name}")?;
            needcomma = true;
            if siz != NI_HDRLEN && ndo.vflag != 0 {
                nd_print!(ndo, ", invalid length")?;
            }
        }
        _ => {}
    }
    if code != ICMP6_NI_SUCCESS {
        nd_print!(ndo, ")")?;
        return Ok(());
    }
    if needcomma {
        nd_print!(ndo, ", ")?;
    }
    match get_be_u16(bp, ICMP6_DATA)? {
        NI_QTYPE_NOOP => {
            nd_print!(ndo, "noop")?;
            if siz != NI_HDRLEN && ndo.vflag != 0 {
                nd_print!(ndo, ", invalid length")?;
            }
        }
        NI_QTYPE_NODENAME => {
            nd_print!(ndo, "node name")?;
            // The name follows a TTL of 4 bytes.
            dnsname_print(ndo, bp, NI_HDRLEN + 4)?;
            if get_be_u16(bp, ICMP6_DATA16_1)? & 0x01 != 0 {
                nd_print!(ndo, " [TTL={}]", get_be_u32(bp, NI_HDRLEN)?)?;
            }
        }
        NI_QTYPE_NODEADDR => {
            nd_print!(ndo, "node addresses")?;
            let flags = get_be_u16(bp, ICMP6_DATA16_1)?;
            ni_flags_print(ndo, NI_NODEADDR_FLAG_VALUES, flags)?;
            // Each address after its TTL, as long as both fit.
            let mut i = NI_HDRLEN;
            while i + 4 + 16 <= siz {
                let addr = get_ip6addr_string(ndo, bp, i + 4)?;
                nd_print!(ndo, " {addr}({})", get_be_u32(bp, i)?)?;
                i += 4 + 16;
            }
        }
        NI_QTYPE_IPV4ADDR => {
            nd_print!(ndo, "ipv4 addresses")?;
            // The original names these flags from the table of node
            // addresses.
            let flags = get_be_u16(bp, ICMP6_DATA16_1)?;
            ni_flags_print(ndo, NI_NODEADDR_FLAG_VALUES, flags)?;
            let mut cp = NI_HDRLEN;
            while cp < siz {
                let ttl = get_be_u32(bp, cp)?;
                let addr = get_ipaddr_string(ndo, bp, cp + 4)?;
                nd_print!(ndo, " {addr}({ttl})")?;
                cp += 8;
            }
        }
        _ => nd_print!(ndo, "unknown")?,
    }
    nd_print!(ndo, ")")?;
    Ok(())
}

/// A node information query or reply. print-icmp6.c,
/// icmp6_nodeinfo_print.
fn icmp6_nodeinfo_print(ndo: &mut Netdissect, icmp6len: u32, bp: &[u8]) -> Result<(), Goto> {
    match get_u8(bp, 0)? {
        ICMP6_NI_QUERY => ni_query_print(ndo, bp),
        ICMP6_NI_REPLY => ni_reply_print(ndo, bp, icmp6len),
        _ => Ok(()),
    }
}

/// A router renumbering message. print-icmp6.c, icmp6_rrenum_print.
fn icmp6_rrenum_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<(), Goto> {
    tcheck(bp, 12, 4)?;
    let code = get_u8(bp, 1)?;
    match code {
        ICMP6_ROUTER_RENUMBERING_COMMAND => nd_print!(ndo, ", command")?,
        ICMP6_ROUTER_RENUMBERING_RESULT => nd_print!(ndo, ", result")?,
        ICMP6_ROUTER_RENUMBERING_SEQNUM_RESET => nd_print!(ndo, ", sequence number reset")?,
        _ => nd_print!(ndo, ", code-#{code}")?,
    }
    nd_print!(ndo, ", seq={}", get_be_u32(bp, ICMP6_DATA)?)?;
    if ndo.vflag != 0 {
        let flags = get_u8(bp, 9)?;
        nd_print!(ndo, "[")?;
        if flags != 0 {
            let names = bittok2str_nosep(ROUTER_RENUM_FLAG_VALUES, flags.into());
            nd_print!(ndo, "{},", names.as_deref().unwrap_or("none"))?;
        }
        nd_print!(ndo, "seg={},", get_u8(bp, 8)?)?;
        nd_print!(ndo, "maxdelay={}", get_be_u16(bp, 10)?)?;
        let reserved = get_be_u32(bp, 12)?;
        if reserved != 0 {
            nd_print!(ndo, "rsvd=0x{reserved:x}")?;
        }
        nd_print!(ndo, "]")?;
    }
    if code != ICMP6_ROUTER_RENUMBERING_COMMAND {
        return Ok(());
    }
    let separator = if ndo.vflag > 1 { "\n\t" } else { " " };
    let pco = RR_HDRLEN;
    tcheck(bp, pco + 8, 16)?;
    nd_print!(ndo, "{separator}match(")?;
    let pco_code = get_u8(bp, pco)?;
    match pco_code {
        RPM_PCO_ADD => nd_print!(ndo, "add")?,
        RPM_PCO_CHANGE => nd_print!(ndo, "change")?,
        RPM_PCO_SETGLOBAL => nd_print!(ndo, "setglobal")?,
        _ => nd_print!(ndo, "#{pco_code}")?,
    }
    if ndo.vflag != 0 {
        nd_print!(ndo, ",ord={}", get_u8(bp, pco + 2)?)?;
        nd_print!(ndo, ",min={}", get_u8(bp, pco + 4)?)?;
        nd_print!(ndo, ",max={}", get_u8(bp, pco + 5)?)?;
    }
    let prefix = get_ip6addr_string(ndo, bp, pco + 8)?;
    nd_print!(ndo, ",{prefix}/{})", get_u8(bp, pco + 3)?)?;
    // The length counts units of 8 bytes, 3 of them for the match part
    // and 4 for each use part.
    let units = i32::from(get_u8(bp, pco + 1)?) - 3;
    if units % 4 != 0 {
        return Err(Goto::Trunc);
    }
    let mut at = pco + RR_PCO_MATCH_LEN;
    for _ in 0..units / 4 {
        tcheck(bp, at + 16, 16)?;
        nd_print!(ndo, "{separator}use(")?;
        let flags = get_u8(bp, at + 12)?;
        if flags != 0 {
            let decr_valid = if flags & RR_PCOUSE_FLAGS_DECRVLTIME != 0 {
                "V"
            } else {
                ""
            };
            let decr_preferred = if flags & RR_PCOUSE_FLAGS_DECRPLTIME != 0 {
                "P"
            } else {
                ""
            };
            nd_print!(ndo, "{decr_valid}{decr_preferred},")?;
        }
        if ndo.vflag != 0 {
            nd_print!(ndo, "mask=0x{:x},", get_u8(bp, at + 2)?)?;
            nd_print!(ndo, "raflags=0x{:x},", get_u8(bp, at + 3)?)?;
            for (name, offset) in [("vltime", 4), ("pltime", 8)] {
                match get_be_u32(bp, at + offset)? {
                    u32::MAX => nd_print!(ndo, "{name}=infty,")?,
                    time => nd_print!(ndo, "{name}={time},")?,
                }
            }
        }
        let prefix = get_ip6addr_string(ndo, bp, at + 16)?;
        let uselen = get_u8(bp, at)?;
        let keeplen = get_u8(bp, at + 1)?;
        nd_print!(ndo, "{prefix}/{uselen}/{keeplen})")?;
        at += RR_PCO_USE_LEN;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::in_cksum::in_cksum;
    use crate::upstream_test::{c_defines, c_enums, c_table_values, read, rust_constants, values};

    const SRC: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const DST: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// An IPv6 header from fe80::1 to ff02::1 for a message of `len` bytes.
    fn ip6(len: usize) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0, 0, 0, IPPROTO_ICMPV6, 255];
        h[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        h.extend(SRC);
        h.extend(DST);
        h
    }

    /// A message with the checksum of RFC 4443 over the pseudo-header.
    fn message(icmp6_type: u8, code: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![icmp6_type, code, 0, 0];
        p.extend(rest);
        let mut pseudo = [&SRC[..], &DST[..]].concat();
        pseudo.extend((p.len() as u32).to_be_bytes());
        pseudo.extend([0, 0, 0, IPPROTO_ICMPV6]);
        let sum = in_cksum(&[&pseudo, &p]);
        p[2..4].copy_from_slice(&sum.to_be_bytes());
        p
    }

    /// Prints a message with -n and the given level of -v.
    fn print(p: &[u8], vflag: u32) -> String {
        print_cut(p, p.len() as u32, vflag)
    }

    /// Prints the captured part `p` of a message of `length` bytes.
    fn print_cut(p: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        let ip6 = ip6(length as usize);
        if let Err(Stop::Truncated) = icmp6_print(&mut ndo, p, length, &ip6, false) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn addr(text: &str) -> [u8; 16] {
        let addr: std::net::Ipv6Addr = text.parse().expect("address");
        addr.octets()
    }

    #[test]
    fn rpl_messages() {
        // rpl-14-daovvv.out.
        let rest = [&[1, 0x40, 0, 1][..], b"pandora is fun\nl"].concat();
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAO, &rest);
        assert_eq!(
            print(&p, 3),
            "[icmp6 sum ok] ICMP6, RPL, (CLR)Destination Advertisement Object \
             [dagid:7061:6e64:6f72:6120:6973:2066:756e:a6c,seq:1,instance:1,Dagid,flags:40]"
        );
        assert_eq!(
            print(&p, 0),
            "ICMP6, RPL, (CLR)Destination Advertisement Object, length 24"
        );
        // Options without a DODAG ID, with their contents from -vvv on.
        let rest = [
            &[42, 0x80, 0, 0][..],
            &[13, 0, 0, 5, 3, 1, 2, 3],
            &[1, 6, 0, 0, 0, 0, 0, 0],
        ]
        .concat();
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAO, &rest);
        assert_eq!(
            print(&p, 2),
            "[icmp6 sum ok] ICMP6, RPL, (CLR)Destination Advertisement Object \
             [dagid:<elided>,seq:0,instance:42,acK,flags:80] opt:subopt:13 len:2  opt:pad1 \
             opt:rpltarget len:5  opt:padN len:8 "
        );
        assert!(print(&p, 3).ends_with(
            " opt:rpltarget len:5  0x0000:  0102 03 opt:padN len:8  0x0000:  0000 0000 0000"
        ));
        // An option longer than the message is cut.
        let mut cut = rest.clone();
        cut[13] = 20;
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAO, &cut);
        assert!(print(&p, 2).ends_with(" opt:padN len:22  [|icmp6]"));
        // The original wants room for the DODAG ID even without it.
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAO, &rest[..12]);
        assert!(print(&p, 1).ends_with("Destination Advertisement Object [|icmp6]"));

        let rest = [&[1, 0, 1, 0, 0x88, 10, 0, 0][..], &addr("fd00::1")].concat();
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAG_IO, &rest);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, RPL, (CLR)DODAG Information Object \
             [dagid:fd00::1,seq:10,instance:1,rank:256,grounded,mop:storing,prf:0]"
        );
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAG_IO, &rest[..4]);
        assert!(print(&p, 1).ends_with("Information Object [length 4 < 24] (invalid)"));

        let rest = [&[3, 0x80, 7, 0][..], &addr("fd00::1")].concat();
        let p = message(ND_RPL_MESSAGE, ND_RPL_DAO_ACK, &rest);
        assert_eq!(
            print(&p, 2),
            "[icmp6 sum ok] ICMP6, RPL, (CLR)Destination Advertisement Object Ack \
             [dagid:fd00::1,seq:7,instance:3,status:0]"
        );
        // The captured ID after a message that ends before it.
        assert!(print_cut(&p, 12, 1).ends_with("Object Ack [|dao-length too short]"));
        assert!(print(&p[..12], 1).ends_with("Object Ack [|icmp6]"));

        let p = message(ND_RPL_MESSAGE, 0x81, &[0; 4]);
        assert_eq!(print(&p, 0), "ICMP6, RPL, (SEC) [worktodo], length 8");
        let p = message(ND_RPL_MESSAGE, 5, &[0; 4]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, RPL, (CLR)RPL message, unknown code 5, length 8"
        );
    }

    /// A node information message with the given query type and flags,
    /// a nonce and `data`.
    fn nodeinfo(icmp6_type: u8, code: u8, qtype: u16, flags: u16, data: &[u8]) -> Vec<u8> {
        let mut rest = [qtype.to_be_bytes(), flags.to_be_bytes()].concat();
        rest.extend([0x5a; 8]);
        rest.extend(data);
        message(icmp6_type, code, &rest)
    }

    #[test]
    fn node_information_queries() {
        // icmpv6-ni-flags.out.
        let subject = addr("fe80::5054:ff:fe2c:3629");
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_IPV6, 3, 2, &subject);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query (node addresses [A], \
             subject=fe80::5054:ff:fe2c:3629), length 32"
        );
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_IPV6, 4, 0x3f, &subject);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query (ipv4 addresses [TA] [invalid flag Truncate present], \
             subject=fe80::5054:ff:fe2c:3629), length 32"
        );
        // A cut subject is left out, a longer one is invalid.
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_IPV6, 3, 0, &subject[..8]);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, node information query (node addresses)"
        );
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_IPV6, 3, 0, &[0; 17]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query (node addresses), length 33"
        );
        assert!(print(&p, 1).ends_with("(node addresses, invalid subject len)"));
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_IPV4, 2, 0, &[192, 0, 2, 1]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query (node name, subject=192.0.2.1), length 20"
        );
        let name = b"\x03www\x07example\x03com\x00";
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_FQDN, 2, 0, name);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query (node name, subject=DNS name, \"www.example.com.\"), \
             length 33"
        );
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_FQDN, 2, 0, b"\x03www\x00\x00");
        assert!(print(&p, 0).ends_with("\"www\"), length 22"));
        let p = nodeinfo(ICMP6_NI_QUERY, ICMP6_NI_SUBJ_FQDN, 2, 0, b"\x09www\x00");
        assert!(print(&p, 0).ends_with("\"???\"), length 21"));
        let p = nodeinfo(ICMP6_NI_QUERY, 7, 0, 0, &[1]);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, node information query (noop, invalid len)"
        );
        let p = nodeinfo(ICMP6_NI_QUERY, 7, 9, 0, &[]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query (unknown, unknown subject), length 16"
        );
        let p = message(ICMP6_NI_QUERY, 0, &[0; 8]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information query who-are-you request, length 12"
        );
    }

    #[test]
    fn node_information_replies() {
        // icmpv6_nodeinfo_replyipv6.out.
        let data = [
            &[0, 0, 0, 0][..],
            &addr("::1"),
            &[0, 0, 0, 0],
            &addr("2001:db8::1"),
        ]
        .concat();
        let p = nodeinfo(ICMP6_NI_REPLY, ICMP6_NI_SUCCESS, 3, 2, &data);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, node information reply \
             (success, node addresses [A] ::1(0) 2001:db8::1(0))"
        );
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information reply (node addresses [A] ::1(0) 2001:db8::1(0)), length 56"
        );
        let p = nodeinfo(
            ICMP6_NI_REPLY,
            ICMP6_NI_SUCCESS,
            4,
            0,
            &[0, 0, 0, 5, 192, 0, 2, 1],
        );
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information reply (ipv4 addresses 192.0.2.1(5)), length 24"
        );
        let data = b"\x00\x00\x00\x1e\x04host\x00";
        let p = nodeinfo(ICMP6_NI_REPLY, ICMP6_NI_SUCCESS, 2, 1, data);
        assert_eq!(
            print(&p, 0),
            "ICMP6, node information reply (node name, \"host.\" [TTL=30]), length 26"
        );
        let p = nodeinfo(ICMP6_NI_REPLY, ICMP6_NI_REFUSED, 3, 0, &[0]);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, node information reply (refused, invalid length)"
        );
        let p = nodeinfo(ICMP6_NI_REPLY, ICMP6_NI_SUCCESS, 9, 0, &[]);
        assert!(print(&p, 1).ends_with("reply (success, unknown)"));
        // A reply longer than the capture is marked as cut, and the
        // message goes on.
        assert_eq!(
            print_cut(&p[..12], 40, 0),
            "ICMP6, node information reply [|icmp6], length 40"
        );
    }

    #[test]
    fn router_renumbering() {
        // icmpv6-RFC2894-RR.out.
        let mut rest = vec![0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0];
        rest.extend([RPM_PCO_ADD, 7, 0, 48, 0, 128, 0, 0]);
        rest.extend(addr("fec0::"));
        rest.extend([48, 16, 0, 0, 0, 0x27, 0x8d, 0, 0, 9, 0x3a, 0x80, 0, 0, 0, 0]);
        rest.extend(addr("3ffe:501:fffe::"));
        let p = message(
            ICMP6_ROUTER_RENUMBERING,
            ICMP6_ROUTER_RENUMBERING_COMMAND,
            &rest,
        );
        assert_eq!(
            print(&p, 0),
            "ICMP6, router renumbering, command, seq=0 match(add,fec0::/48) \
             use(3ffe:501:fffe::/48/16), length 72"
        );
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, router renumbering, command, seq=0[S,seg=0,maxdelay=0] \
             match(add,ord=0,min=0,max=128,fec0::/48) \
             use(mask=0x0,raflags=0x0,vltime=2592000,pltime=604800,3ffe:501:fffe::/48/16)"
        );
        let mut both = rest.clone();
        both[40..44].copy_from_slice(&[0xff; 4]);
        both[48] = 0xc0;
        let p = message(
            ICMP6_ROUTER_RENUMBERING,
            ICMP6_ROUTER_RENUMBERING_COMMAND,
            &both,
        );
        assert!(print(&p, 2).ends_with(
            "\n\tmatch(add,ord=0,min=0,max=128,fec0::/48)\n\t\
             use(VP,mask=0x0,raflags=0x0,vltime=infty,pltime=604800,3ffe:501:fffe::/48/16)"
        ));
        let mut odd = rest.clone();
        odd[13] = 6;
        let p = message(
            ICMP6_ROUTER_RENUMBERING,
            ICMP6_ROUTER_RENUMBERING_COMMAND,
            &odd,
        );
        assert_eq!(
            print(&p, 0),
            "ICMP6, router renumbering, command, seq=0 match(add,fec0::/48) [|icmp6], length 72"
        );
        let p = message(
            ICMP6_ROUTER_RENUMBERING,
            ICMP6_ROUTER_RENUMBERING_COMMAND,
            &rest[..50],
        );
        assert!(print(&p, 0).ends_with("match(add,fec0::/48) [|icmp6], length 54"));
        let p = message(
            ICMP6_ROUTER_RENUMBERING,
            9,
            &[0, 0, 0, 5, 1, 0, 0, 2, 0, 0, 0, 1],
        );
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, router renumbering, code-#9, seq=5[seg=1,maxdelay=2rsvd=0x1]"
        );
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-icmp6.c");
        let mut defines = c_defines(&source);
        defines.extend(c_enums(&source));
        for (name, value) in rust_constants(include_str!("print_icmp6.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(ICMP6_TYPE_VALUES), "icmp6_type_values"),
            (
                values(ICMP6_DST_UNREACH_CODE_VALUES),
                "icmp6_dst_unreach_code_values",
            ),
            (values(ICMP6_OPT_PI_FLAG_VALUES), "icmp6_opt_pi_flag_values"),
            (values(ICMP6_OPT_RA_FLAG_VALUES), "icmp6_opt_ra_flag_values"),
            (values(ICMP6_ND_NA_FLAG_VALUES), "icmp6_nd_na_flag_values"),
            (values(ICMP6_OPT_VALUES), "icmp6_opt_values"),
            (values(MLDV2REPORT2STR), "mldv2report2str"),
            (values(NI_NODEADDR_FLAG_VALUES), "ni_nodeaddr_flag_values"),
            (values(NI_IPV4ADDR_FLAG_VALUES), "ni_ipv4addr_flag_values"),
            (values(ROUTER_RENUM_FLAG_VALUES), "router_renum_flag_values"),
            (values(RPL_MOP_VALUES), "rpl_mop_values"),
            (values(RPL_SUBOPT_VALUES), "rpl_subopt_values"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    #[test]
    fn simple_messages() {
        let p = message(ICMP6_ECHO_REQUEST, 0, &[0, 1, 0, 2]);
        assert_eq!(print(&p, 0), "ICMP6, echo request, id 1, seq 2, length 8");
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, echo request, id 1, seq 2"
        );
        let mut bad = p.clone();
        bad[2] ^= 0x10;
        let field = u16::from_be_bytes([bad[2], bad[3]]);
        let good = u16::from_be_bytes([p[2], p[3]]);
        assert_eq!(
            print(&bad, 1),
            format!(
                "[bad icmp6 cksum 0x{field:04x} -> 0x{good:04x}!] ICMP6, echo request, id 1, seq 2"
            )
        );
        let p = message(ICMP6_PACKET_TOO_BIG, 0, &[0, 0, 5, 0]);
        assert_eq!(print(&p, 0), "ICMP6, packet too big, mtu 1280, length 8");
        assert_eq!(print(&[], 0), "ICMP6, length 0 (invalid)");
        let p = message(99, 0, &[0; 4]);
        assert_eq!(
            print(&p, 0),
            format!(
                "ICMP6, unknown icmp6 type (99), length 8\n\t0x0000:  6300 {:02x}{:02x} 0000 0000",
                p[2], p[3]
            )
        );
        let p = message(IND_SOLICIT, 0, &[0; 4]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, inverse neighbor solicitation, length 8"
        );
    }

    #[test]
    fn errors_name_the_original_destination() {
        let mut quoted = vec![0x60, 0, 0, 0, 0, 16, IPPROTO_HOPOPTS, 64];
        quoted.extend(addr("2001:db8::1"));
        quoted.extend(addr("2001:db8::2"));
        // A hop-by-hop header of 8 bytes before UDP.
        quoted.extend([IPPROTO_UDP, 0, 1, 4, 0, 0, 0, 0]);
        quoted.extend([0x30, 0x39, 0, 53, 0, 8, 0, 0]);
        let rest = [&[0; 4][..], &quoted].concat();
        let p = message(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOPORT, &rest);
        assert_eq!(
            print(&p, 0),
            "ICMP6, destination unreachable, unreachable port, 2001:db8::2 udp port 53, length 64"
        );
        // Without the ports of the quoted datagram the message is cut.
        let p = message(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOPORT, &rest[..54]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, destination unreachable, unreachable port [|icmp6]"
        );
        let p = message(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_BEYONDSCOPE, &rest);
        assert_eq!(
            print(&p, 0),
            "ICMP6, destination unreachable, beyond scope 2001:db8::2, source address 2001:db8::1, \
             length 64"
        );
        let p = message(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN, &rest);
        assert!(
            print(&p, 0).starts_with("ICMP6, destination unreachable,  unreachable prohibited ")
        );
        let p = message(ICMP6_DST_UNREACH, 9, &[0; 4]);
        assert_eq!(
            print(&p, 0),
            format!(
                "ICMP6, destination unreachable, unknown unreach code (9)\n\t0x0000:  0109 {:02x}{:02x} 0000 0000",
                p[2], p[3]
            )
        );
        let p = message(ICMP6_TIME_EXCEEDED, ICMP6_TIME_EXCEED_TRANSIT, &rest);
        assert_eq!(
            print(&p, 0),
            "ICMP6, time exceeded in-transit for 2001:db8::2, length 64"
        );
        let p = message(ICMP6_PARAM_PROB, ICMP6_PARAMPROB_NEXTHEADER, &rest);
        let mut p = p.clone();
        p[7] = 40;
        assert_eq!(
            print(&p, 0),
            "ICMP6, parameter problem, next header - octet 40, length 64"
        );
        assert_eq!(print(&p[..47], 0), "ICMP6, parameter problem [|icmp6]");
        let p = message(ICMP6_PARAM_PROB, 7, &rest);
        assert_eq!(print(&p, 0), "ICMP6, parameter problem, code-#7, length 64");
    }

    #[test]
    fn router_advertisements_print_their_options() {
        // icmpv6.out, the first packet without the DNS options.
        let mut rest = vec![64, 0x20, 0, 15, 0, 0, 0, 0, 0, 0, 0, 0];
        rest.extend([
            3, 4, 0x48, 0xc0, 0, 0x27, 0x8d, 0, 0, 9, 0x3a, 0x80, 0, 0, 0, 0,
        ]);
        rest.extend(addr("2222:3333:4444:5555:6600::"));
        rest.extend([5, 1, 0, 0, 0, 0, 0, 100]);
        rest.extend([1, 1, 0xb0, 0x99, 0x28, 0xc8, 0xd6, 0x6c]);
        let p = message(ND_ROUTER_ADVERT, 0, &rest);
        assert_eq!(
            print(&p, 2),
            "[icmp6 sum ok] ICMP6, router advertisement, length 64\n\
             \thop limit 64, Flags [home agent], pref medium, router lifetime 15s, \
             reachable time 0ms, retrans timer 0ms\n\
             \t  prefix info option (3), length 32 (4): 2222:3333:4444:5555:6600::/72, \
             Flags [onlink, auto], valid time 2592000s, pref. time 604800s\n\
             \t    0x0000:  48c0 0027 8d00 0009 3a80 0000 0000 2222\n\
             \t    0x0010:  3333 4444 5555 6600 0000 0000 0000\n\
             \t  mtu option (5), length 8 (1):  100\n\
             \t    0x0000:  0000 0000 0064\n\
             \t  source link-address option (1), length 8 (1): b0:99:28:c8:d6:6c\n\
             \t    0x0000:  b099 28c8 d66c"
        );
        assert_eq!(print(&p, 0), "ICMP6, router advertisement, length 64");
        // An option of length 0 ends the message as cut.
        let p = message(ND_ROUTER_SOLICIT, 0, &[0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, router solicitation, length 12 [|icmp6]"
        );
    }

    #[test]
    fn other_options() {
        let mut rest = vec![0; 4];
        rest.extend([7, 1, 0, 0, 0, 0, 0x13, 0x88]);
        rest.extend([8, 1, 0, 0, 0, 3, 0x07, 0x08]);
        rest.extend([
            24, 2, 48, 0x08, 0xff, 0xff, 0xff, 0xff, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0,
        ]);
        rest.extend([25, 3, 0, 0, 0, 0, 0, 5]);
        rest.extend(addr("abcd::efef"));
        rest.extend([99, 1, 1, 2, 3, 4, 5, 6]);
        let p = message(ND_ROUTER_SOLICIT, 0, &rest);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, router solicitation, length 72\n\
             \t  advertisement interval option (7), length 8 (1):  5000ms\n\
             \t  homeagent information option (8), length 8 (1):  preference 3, lifetime 1800\n\
             \t  route info option (24), length 16 (2):  2001:db8::/48, pref=high, \
             lifetime=infinity\n\
             \t  rdnss option (25), length 24 (3):  lifetime 5s, addr: abcd::efef\n\
             \t  unknown option (99), length 8 (1): \n\
             \t  0x0000:  0102 0304 0506"
        );
    }

    #[test]
    fn neighbor_discovery() {
        let target = addr("fe80::2");
        let p = message(ND_NEIGHBOR_SOLICIT, 0, &[&[0; 4][..], &target].concat());
        assert_eq!(
            print(&p, 0),
            "ICMP6, neighbor solicitation, who has fe80::2, length 24"
        );
        let rest = [&[0xe0, 0, 0, 0][..], &target, &[2, 1, 0, 1, 2, 3, 4, 5]].concat();
        let p = message(ND_NEIGHBOR_ADVERT, 0, &rest);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, neighbor advertisement, length 32, tgt is fe80::2, \
             Flags [router, solicited, override]\n\
             \t  destination link-address option (2), length 8 (1): 00:01:02:03:04:05"
        );
        let rest = [&[0; 4][..], &target, &addr("2001:db8::9")].concat();
        let p = message(ND_REDIRECT, 0, &rest);
        assert_eq!(
            print(&p, 0),
            "ICMP6, redirect, 2001:db8::9 to fe80::2, length 40"
        );
    }

    #[test]
    fn multicast_listener_messages() {
        // The last line of mld-v2-report.out.
        let rest = [&[0, 0, 0, 1, 4, 0, 0, 0][..], &addr("ff02::1:ff00:0")].concat();
        let p = message(ICMP6_V2_MEMBERSHIP_REPORT, 0, &rest);
        assert_eq!(
            print(&p, 2),
            "[icmp6 sum ok] ICMP6, multicast listener report v2, 1 group record(s) \
             [gaddr ff02::1:ff00:0 to_ex { }]"
        );
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, multicast listener report v2, 1 group record(s) \
             [gaddr ff02::1:ff00:0 to_ex, 0 source(s)]"
        );
        let mut rest2 = rest.clone();
        rest2[3] = 2;
        let p = message(ICMP6_V2_MEMBERSHIP_REPORT, 0, &rest2);
        assert!(print(&p, 1).ends_with(" [invalid number of groups]"));
        let rest = [
            &[0x27, 0x10, 0, 0][..],
            &addr("::"),
            &[0x0a, 125, 0, 1],
            &addr("::1"),
        ]
        .concat();
        let p = message(MLD6_LISTENER_QUERY, 0, &rest);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, multicast listener query v2 [max resp delay=10000] \
             [gaddr :: sflag robustness=2 qqi=125, 1 source(s)]"
        );
        assert_eq!(
            print(&p, 2),
            "[icmp6 sum ok] ICMP6, multicast listener query v2 [max resp delay=10000] \
             [gaddr :: sflag robustness=2 qqi=125 { ::1 }]"
        );
        let rest = [&[0, 100, 0, 0][..], &addr("ff02::fb")].concat();
        let p = message(MLD6_LISTENER_REPORT, 0, &rest);
        assert_eq!(
            print(&p, 0),
            "ICMP6, multicast listener reportmax resp delay: 100 addr: ff02::fb, length 24"
        );
        let p = message(MLD6_LISTENER_QUERY, 0, &rest[..16]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, multicast listener query unknown-version (len 20) , length 20"
        );
    }

    #[test]
    fn time_codes_of_rfc_3810() {
        assert_eq!(mld_time_code(0xffff, 12), 0x1fff << 10);
        assert_eq!(mld_time_code(0x8000, 12), 0x1000 << 3);
        assert_eq!(mld_time_code(0xff, 4), 0x1f << 10);
        assert_eq!(mld_time_code(0x80, 4), 0x10 << 3);
    }

    #[test]
    fn home_agent_and_mobile_prefix_messages() {
        let rest = [
            &[0x12, 0x34, 0, 0][..],
            &addr("2001:db8::1"),
            &addr("2001:db8::2"),
        ]
        .concat();
        let p = message(ICMP6_HADISCOV_REPLY, 0, &rest);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, ha discovery reply, length 40, id 0x1234, 2001:db8::1, 2001:db8::2"
        );
        // A partial address at the end of the capture ends the packet.
        assert_eq!(
            print_cut(&p[..30], 40, 1),
            "ICMP6, ha discovery reply, length 40, id 0x1234, 2001:db8::1 [|icmp6]"
        );
        let p = message(ICMP6_MOBILEPREFIX_ADVERT, 0, &[0, 7, 0xc0, 0]);
        assert_eq!(
            print(&p, 1),
            "[icmp6 sum ok] ICMP6, mobile router advertisement, length 8, id 0x0007 MO"
        );
        let p = message(ICMP6_HADISCOV_REQUEST, 0, &[0, 7, 0, 0]);
        assert_eq!(
            print(&p, 0),
            "ICMP6, ha discovery request, id 0x0007, length 8"
        );
    }
}
