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

use crate::addrtoname::{get_ip6addr_string, tcpport_string, udpport_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::in_cksum::in_cksum_shouldbe;
use crate::ipproto::{
    IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMPV6,
    IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP,
};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print::not_implemented;
use crate::print_frag6::IP6F_OFF_MASK;
use crate::print_ip6::{IP6_DST, IP6_FRAG_LEN, IP6_HDRLEN, IP6_NXT, IP6_SRC, nextproto6_cksum};
use crate::util_print::{
    bittok2str, nd_print_invalid, nd_print_trunc, print_unknown_data, tok2str,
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
                if cp + 8 < cp + len && get_u8(opts, cp + 8)? != 0 {
                    not_implemented(ndo, "fqdn_print")?;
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
        ICMP6_ROUTER_RENUMBERING => return Ok(not_implemented(ndo, "icmp6_rrenum_print")?),
        ICMP6_NI_QUERY | ICMP6_NI_REPLY => {
            return Ok(not_implemented(ndo, "icmp6_nodeinfo_print")?);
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
        ND_RPL_MESSAGE => return Ok(not_implemented(ndo, "rpl_print")?),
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

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::in_cksum::in_cksum;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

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
    fn constants_and_tables_match_the_original() {
        let source = read("print-icmp6.c");
        let defines = c_defines(&source);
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
