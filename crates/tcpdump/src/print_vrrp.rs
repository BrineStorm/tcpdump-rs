// Copyright (c) 2000 William C. Fenner.
//                All rights reserved.
//
// Kevin Steves <ks@hp.se> July 2000
// Modified to:
// - print version, type string and packet length
// - print IP address count if > 1 (-v)
// - verify checksum (-v)
// - print authentication string (-v)
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// The name of William C. Fenner may not be used to endorse or
// promote products derived from this software without specific prior
// written permission.  THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.

//! The Virtual Router Redundancy Protocol, versions 2 (RFC 2338) and 3
//! (RFC 5798). print-vrrp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u16, get_bytes, get_u8};
use crate::in_cksum::in_cksum;
use crate::ipproto::IPPROTO_VRRP;
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_ip::nextproto4_cksum;
use crate::print_ip6::nextproto6_cksum;
use crate::util_print::{nd_print_protocol_caps, nd_printjnp, tok2str};

const VRRP_TYPE_ADVERTISEMENT: u8 = 1;

const TYPE2STR: &[(u8, &str)] = &[(VRRP_TYPE_ADVERTISEMENT, "Advertisement")];

const VRRP_AUTH_NONE: u8 = 0;
const VRRP_AUTH_SIMPLE: u8 = 1;
const VRRP_AUTH_AH: u8 = 2;

const AUTH2STR: &[(u8, &str)] = &[
    (VRRP_AUTH_NONE, "none"),
    (VRRP_AUTH_SIMPLE, "simple"),
    (VRRP_AUTH_AH, "ah"),
];

/// Whether the checksum of the `len` bytes of the message is wrong, when
/// they were all captured. Version 2 sums the message alone, version 3
/// adds the pseudo-header of the IP header `bp2` of version `ver`.
/// print-vrrp.c, vrrp_print.
fn bad_cksum(bp: &[u8], len: u32, bp2: &[u8], version: u8, ver: u32) -> Result<bool, Stop> {
    let Ok(data) = get_bytes(bp, 0, len as usize) else {
        return Ok(false);
    };
    let cksum = match (version, ver) {
        (2, _) => in_cksum(&[data]),
        (_, 4) => nextproto4_cksum(bp2, bp, len, len as usize, IPPROTO_VRRP)?,
        _ => nextproto6_cksum(bp2, bp, len, len as usize, IPPROTO_VRRP)?,
    };
    Ok(cksum != 0)
}

/// Prints a VRRP message of `len` bytes after the IP header `bp2` of
/// version `ver`, sent with the TTL or hop limit `ttl`. print-vrrp.c,
/// vrrp_print.
pub fn vrrp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    len: u32,
    bp2: &[u8],
    ttl: u8,
    ver: u32,
) -> PrintResult {
    ndo.protocol = "vrrp";
    nd_print_protocol_caps(ndo)?;
    let first = get_u8(bp, 0)?;
    let version = (first & 0xf0) >> 4;
    let ty = first & 0x0f;
    match tok2str(TYPE2STR, ty) {
        Some(name) => nd_print!(ndo, "v{version}, {name}")?,
        None => nd_print!(ndo, "v{version}, unknown type ({ty})")?,
    }
    if ttl != 255 {
        nd_print!(ndo, ", (ttl {ttl})")?;
    }
    if !(2..=3).contains(&version) || ty != VRRP_TYPE_ADVERTISEMENT {
        return Ok(());
    }
    let (vrid, prio) = (get_u8(bp, 1)?, get_u8(bp, 2)?);
    nd_print!(ndo, ", vrid {vrid}, prio {prio}")?;

    let mut auth_type = VRRP_AUTH_NONE;
    if version == 2 {
        auth_type = get_u8(bp, 4)?;
        match tok2str(AUTH2STR, auth_type) {
            Some(name) => nd_print!(ndo, ", authtype {name}")?,
            None => nd_print!(ndo, ", authtype #{auth_type}")?,
        }
        nd_print!(ndo, ", intvl {}s, length {len}", get_u8(bp, 5)?)?;
    } else {
        let intvl = u16::from(get_u8(bp, 4)? & 0x0f) << 8 | u16::from(get_u8(bp, 5)?);
        nd_print!(ndo, ", intvl {intvl}cs, length {len}")?;
    }

    if ndo.vflag == 0 {
        return Ok(());
    }
    let naddrs = get_u8(bp, 3)?;
    if bad_cksum(bp, len, bp2, version, ver)? {
        nd_print!(ndo, ", (bad vrrp cksum {:x})", get_be_u16(bp, 6)?)?;
    }
    nd_print!(ndo, ", addrs")?;
    if naddrs > 1 {
        nd_print!(ndo, "({naddrs})")?;
    }
    nd_print!(ndo, ":")?;
    let mut c = ' ';
    let mut offset = 8;
    for _ in 0..naddrs {
        let addr = if ver == 4 {
            get_ipaddr_string(ndo, bp, offset)?
        } else {
            get_ip6addr_string(ndo, bp, offset)?
        };
        nd_print!(ndo, "{c}{addr}")?;
        offset += if ver == 4 { 4 } else { 16 };
        c = ',';
    }
    if version == 2 && auth_type == VRRP_AUTH_SIMPLE {
        // RFC 2338, section 5.3.10, fills a shorter password with zeros.
        nd_print!(ndo, " auth \"")?;
        nd_printjnp(ndo, bp, offset, 8)?;
        nd_print!(ndo, "\"")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};
    use crate::util_print::nd_print_trunc;

    const SRC4: [u8; 4] = [10, 0, 0, 91];
    const DST4: [u8; 4] = [224, 0, 0, 18];

    /// An IPv4 header from SRC4 to DST4 without options.
    fn ip4() -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 255, IPPROTO_VRRP, 0, 0];
        h.extend_from_slice(&SRC4);
        h.extend_from_slice(&DST4);
        h
    }

    /// An IPv6 header from fe80::1 to ff02::12 with VRRP next.
    fn ip6() -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0, 0, 0, IPPROTO_VRRP, 255];
        h.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        h.extend_from_slice(&[0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12]);
        h
    }

    /// Sets the checksum field of `msg` so that the sum over `pseudo` and
    /// the message is 0.
    fn fix_cksum(msg: &mut [u8], pseudo: &[u8]) {
        msg[6..8].fill(0);
        let sum = in_cksum(&[pseudo, msg]);
        msg[6..8].copy_from_slice(&sum.to_be_bytes());
    }

    /// The pseudo-header of RFC 768 for a message of `len` bytes.
    fn pseudo4(len: usize) -> Vec<u8> {
        let mut p = SRC4.to_vec();
        p.extend_from_slice(&DST4);
        p.extend_from_slice(&[0, IPPROTO_VRRP]);
        p.extend_from_slice(&(len as u16).to_be_bytes());
        p
    }

    /// The pseudo-header of RFC 8200 for a message of `len` bytes.
    fn pseudo6(len: usize) -> Vec<u8> {
        let mut p = ip6()[8..40].to_vec();
        p.extend_from_slice(&(len as u32).to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, IPPROTO_VRRP]);
        p
    }

    /// Prints `data` as a message of `len` bytes after `iph`, with the
    /// truncation marker that the caller of the original adds.
    fn run(data: &[u8], len: u32, iph: &[u8], ttl: u8, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        let ver = u32::from(iph[0] >> 4);
        if let Err(Stop::Truncated) = vrrp_print(&mut ndo, data, len, iph, ttl, ver) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// Prints a whole message after an IPv4 header at -v.
    fn print4(data: &[u8]) -> String {
        run(data, data.len() as u32, &ip4(), 255, 1)
    }

    /// The version 2 message of the first packet of vrrp.pcap, with a
    /// correct checksum.
    fn v2() -> Vec<u8> {
        let mut m = vec![0x21, 42, 191, 3, VRRP_AUTH_SIMPLE, 10, 0, 0];
        m.extend_from_slice(&[10, 4, 42, 1, 10, 4, 42, 2, 10, 4, 42, 3]);
        m.extend_from_slice(b"abcdefgh");
        fix_cksum(&mut m, &[]);
        m
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-vrrp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_vrrp.rs"));
        assert_eq!(constants.len(), 4);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(TYPE2STR),
            c_table_values(&source, "type2str", &defines)
        );
        assert_eq!(
            values(AUTH2STR),
            c_table_values(&source, "auth2str", &defines)
        );
    }

    #[test]
    fn version_2_has_the_auth_type_and_password() {
        let m = v2();
        let summary = "VRRPv2, Advertisement, vrid 42, prio 191, authtype simple, intvl 10s, \
                       length 28";
        assert_eq!(run(&m, 28, &ip4(), 255, 0), summary);
        assert_eq!(
            print4(&m),
            format!("{summary}, addrs(3): 10.4.42.1,10.4.42.2,10.4.42.3 auth \"abcdefgh\"")
        );
        // A shorter password ends at its first zero.
        let mut short = v2();
        short[22..].fill(0);
        fix_cksum(&mut short, &[]);
        assert!(print4(&short).ends_with(" auth \"ab\""));
        // Other auth types print no password.
        let mut ah = vec![0x21, 1, 100, 1, VRRP_AUTH_AH, 1, 0, 0, 10, 0, 0, 1];
        fix_cksum(&mut ah, &[]);
        assert_eq!(
            print4(&ah),
            "VRRPv2, Advertisement, vrid 1, prio 100, authtype ah, intvl 1s, length 12, \
             addrs: 10.0.0.1"
        );
        ah[4] = 7;
        assert!(print4(&ah).contains(", authtype #7, "));
    }

    #[test]
    fn bad_checksums_are_shown() {
        let mut m = v2();
        m[6..8].copy_from_slice(&[0x0a, 0xbc]);
        assert!(print4(&m).contains(", length 28, (bad vrrp cksum abc), addrs(3): "));
        // Without all the message the checksum is not checked.
        let out = run(&m, 29, &ip4(), 255, 1);
        assert!(out.contains(", length 29, addrs(3): "), "{out}");
    }

    #[test]
    fn version_3_sums_the_pseudo_header() {
        // Version 3 has 12 bits of interval in centiseconds.
        let mut m = vec![0x31, 7, 100, 2, 0xf1, 0x2c, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        fix_cksum(&mut m, &pseudo4(16));
        let summary = "VRRPv3, Advertisement, vrid 7, prio 100, intvl 300cs, length 16";
        assert_eq!(
            print4(&m),
            format!("{summary}, addrs(2): 10.0.0.1,10.0.0.2")
        );
        // The checksum of version 2 is wrong for it.
        fix_cksum(&mut m, &[]);
        let bad = format!(
            "{summary}, (bad vrrp cksum {:x}), addrs(2): ",
            u16::from_be_bytes([m[6], m[7]])
        );
        assert!(print4(&m).starts_with(&bad));

        let mut m6 = vec![0x31, 7, 100, 1, 0, 100, 0, 0];
        m6.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        fix_cksum(&mut m6, &pseudo6(24));
        let summary = "VRRPv3, Advertisement, vrid 7, prio 100, intvl 100cs, length 24";
        assert_eq!(
            run(&m6, 24, &ip6(), 255, 1),
            format!("{summary}, addrs: fe80::1")
        );
        m6[7] ^= 1;
        assert!(run(&m6, 24, &ip6(), 255, 1).contains(", (bad vrrp cksum "));
    }

    #[test]
    fn other_versions_and_types_stop_after_the_type() {
        assert_eq!(
            run(&[0xf2], 1, &ip4(), 35, 1),
            "VRRPv15, unknown type (2), (ttl 35)"
        );
        assert_eq!(run(&[0x11], 1, &ip4(), 255, 1), "VRRPv1, Advertisement");
        assert_eq!(run(&[0x40], 1, &ip4(), 255, 1), "VRRPv4, unknown type (0)");
        assert_eq!(run(&[0x22], 1, &ip4(), 255, 1), "VRRPv2, unknown type (2)");
    }

    #[test]
    fn short_captures_are_cut() {
        let ip = ip4();
        assert_eq!(run(&[], 8, &ip, 255, 1), "VRRP [|vrrp]");
        let m = v2();
        assert_eq!(
            run(&m[..2], 28, &ip, 254, 1),
            "VRRPv2, Advertisement, (ttl 254) [|vrrp]"
        );
        assert_eq!(
            run(&m[..5], 28, &ip, 255, 1),
            "VRRPv2, Advertisement, vrid 42, prio 191, authtype simple [|vrrp]"
        );
        let summary = "VRRPv2, Advertisement, vrid 42, prio 191, authtype simple, intvl 10s, \
                       length 28";
        // Without -v the rest is not needed.
        assert_eq!(run(&m[..6], 28, &ip, 255, 0), summary);
        assert_eq!(
            run(&m[..6], 28, &ip, 255, 1),
            format!("{summary}, addrs(3): [|vrrp]")
        );
        assert_eq!(
            run(&m[..14], 28, &ip, 255, 1),
            format!("{summary}, addrs(3): 10.4.42.1 [|vrrp]")
        );
        assert_eq!(
            run(&m[..24], 28, &ip, 255, 1),
            format!("{summary}, addrs(3): 10.4.42.1,10.4.42.2,10.4.42.3 auth \"abcd [|vrrp]")
        );
        // A wrong checksum of a short message needs the checksum field.
        let mut tiny = vec![0x21, 2, 0, 1, VRRP_AUTH_SIMPLE, 255];
        let out = run(&tiny, 6, &ip, 254, 1);
        assert_eq!(
            out,
            "VRRPv2, Advertisement, (ttl 254), vrid 2, prio 0, authtype simple, intvl 255s, \
             length 6 [|vrrp]"
        );
        // A message of zero sum has no checksum to show.
        tiny[4..6].copy_from_slice(&[0xde, 0xfe]);
        tiny[0..4].copy_from_slice(&[0x21, 0x01, 0, 0]);
        let sum = in_cksum(&[&tiny]);
        assert_eq!(sum, 0);
        assert!(run(&tiny, 6, &ip, 255, 1).ends_with(", length 6, addrs:"));
    }
}
