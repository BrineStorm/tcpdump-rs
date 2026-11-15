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

//! IP protocol numbers and their names, after ipproto.h and ipproto.c.
//! maint/ipproto.py writes the constants and the table.

pub const IPPROTO_IP: u8 = 0;
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_IGMP: u8 = 2;
pub const IPPROTO_IPV4: u8 = 4;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_EGP: u8 = 8;
pub const IPPROTO_PIGP: u8 = 9;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_DCCP: u8 = 33;
pub const IPPROTO_IPV6: u8 = 41;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_RSVP: u8 = 46;
pub const IPPROTO_GRE: u8 = 47;
pub const IPPROTO_ESP: u8 = 50;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_MOBILE: u8 = 55;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPPROTO_MOBILITY_OLD: u8 = 62;
pub const IPPROTO_ND: u8 = 77;
pub const IPPROTO_EIGRP: u8 = 88;
pub const IPPROTO_OSPF: u8 = 89;
pub const IPPROTO_PIM: u8 = 103;
pub const IPPROTO_IPCOMP: u8 = 108;
pub const IPPROTO_VRRP: u8 = 112;
pub const IPPROTO_PGM: u8 = 113;
pub const IPPROTO_SCTP: u8 = 132;
pub const IPPROTO_MOBILITY: u8 = 135;
pub const IPPROTO_ETHERNET: u8 = 143;

/// Names of the protocols, ipproto_values in ipproto.c.
pub const IPPROTO_VALUES: &[(u8, &str)] = &[
    (IPPROTO_HOPOPTS, "HBH"),
    (IPPROTO_ICMP, "ICMP"),
    (IPPROTO_IGMP, "IGMP"),
    (IPPROTO_IPV4, "IPIP"),
    (IPPROTO_TCP, "TCP"),
    (IPPROTO_EGP, "EGP"),
    (IPPROTO_PIGP, "IGRP"),
    (IPPROTO_UDP, "UDP"),
    (IPPROTO_DCCP, "DCCP"),
    (IPPROTO_IPV6, "IPv6"),
    (IPPROTO_ROUTING, "Routing"),
    (IPPROTO_FRAGMENT, "Fragment"),
    (IPPROTO_RSVP, "RSVP"),
    (IPPROTO_GRE, "GRE"),
    (IPPROTO_ESP, "ESP"),
    (IPPROTO_AH, "AH"),
    (IPPROTO_MOBILE, "Mobile IP"),
    (IPPROTO_ICMPV6, "ICMPv6"),
    (IPPROTO_DSTOPTS, "DSTOPT"),
    (IPPROTO_MOBILITY_OLD, "Mobile IP (old)"),
    (IPPROTO_EIGRP, "EIGRP"),
    (IPPROTO_OSPF, "OSPF"),
    (IPPROTO_PIM, "PIM"),
    (IPPROTO_IPCOMP, "Compressed IP"),
    (IPPROTO_VRRP, "VRRP"),
    (IPPROTO_PGM, "PGM"),
    (IPPROTO_SCTP, "SCTP"),
    (IPPROTO_MOBILITY, "Mobility"),
    (IPPROTO_ETHERNET, "Ethernet"),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn upstream() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream")
    }

    /// The `pub const ...: u8` lines of this file as name and value.
    fn rust_constants(source: &str) -> BTreeMap<&str, u32> {
        source
            .lines()
            .filter_map(|line| {
                let (name, value) = line.strip_prefix("pub const ")?.split_once(": u8 = ")?;
                Some((name, value.strip_suffix(';')?.parse().expect("a number")))
            })
            .collect()
    }

    /// The `#define IPPROTO_...` lines of ipproto.h as name and value.
    fn c_constants(header: &str) -> BTreeMap<&str, u32> {
        header
            .lines()
            .filter_map(|line| {
                let mut words = line.strip_prefix("#define")?.split_whitespace();
                let name = words.next().filter(|n| n.starts_with("IPPROTO_"))?;
                Some((name, words.next()?.parse().expect("a number")))
            })
            .collect()
    }

    /// The `(IPPROTO_..., "...")` rows of this file.
    fn rust_rows(source: &str) -> Vec<(&str, &str)> {
        source
            .lines()
            .filter_map(|line| {
                let row = line.trim().strip_prefix('(')?.strip_suffix("\"),")?;
                row.split_once(", \"")
            })
            .collect()
    }

    /// The `{ IPPROTO_..., "..." }` rows of ipproto_values in ipproto.c.
    fn c_rows(source: &str) -> Vec<(&str, &str)> {
        let table = source
            .split_once("ipproto_values[] = {")
            .expect("table")
            .1
            .split_once("{ 0, NULL }")
            .expect("end")
            .0;
        table
            .lines()
            .filter_map(|line| {
                let row = line.trim().strip_prefix('{')?.split_once('}')?.0;
                let (name, text) = row.split_once(',')?;
                let text = text.trim().strip_prefix('"')?.strip_suffix('"')?;
                Some((name.trim(), text))
            })
            .collect()
    }

    #[test]
    fn constants_match_the_header_of_the_original() {
        let header = fs::read_to_string(upstream().join("ipproto.h")).expect("ipproto.h");
        let ported = rust_constants(include_str!("ipproto.rs"));
        assert_eq!(ported.len(), 32);
        assert_eq!(ported, c_constants(&header));
    }

    #[test]
    fn names_match_the_table_of_the_original() {
        let source = fs::read_to_string(upstream().join("ipproto.c")).expect("ipproto.c");
        let expected = c_rows(&source);
        assert_eq!(expected.len(), 29);
        assert_eq!(rust_rows(include_str!("ipproto.rs")), expected);
        assert_eq!(super::IPPROTO_VALUES.len(), 29);
    }
}
