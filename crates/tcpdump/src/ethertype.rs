// Copyright (c) 1993, 1994, 1996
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
//
// Maximum length of the length field in an Ethernet header; any value
// greater than this is not a length value, so it's either an Ethernet
// type or an invalid value.

//! Ethernet types, after ethertype.h. maint/ethertypes.py writes the
//! constants.

// The names stay those of the original, such as ETHERTYPE_8021QinQ.
#![allow(non_upper_case_globals)]

pub const MAX_ETHERNET_LENGTH_VAL: u16 = 1500;
pub const ETHERTYPE_LEN: u16 = 2;
pub const ETHERTYPE_GRE_ISO: u16 = 0x00fe;
pub const ETHERTYPE_PUP: u16 = 0x0200;
pub const ETHERTYPE_IP: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_REVARP: u16 = 0x8035;
pub const ETHERTYPE_NS: u16 = 0x0600;
pub const ETHERTYPE_SPRITE: u16 = 0x0500;
pub const ETHERTYPE_TRAIL: u16 = 0x1000;
pub const ETHERTYPE_MOPDL: u16 = 0x6001;
pub const ETHERTYPE_MOPRC: u16 = 0x6002;
pub const ETHERTYPE_DN: u16 = 0x6003;
pub const ETHERTYPE_LAT: u16 = 0x6004;
pub const ETHERTYPE_SCA: u16 = 0x6007;
pub const ETHERTYPE_TEB: u16 = 0x6558;
pub const ETHERTYPE_LANBRIDGE: u16 = 0x8038;
pub const ETHERTYPE_DECDNS: u16 = 0x803c;
pub const ETHERTYPE_DECDTS: u16 = 0x803e;
pub const ETHERTYPE_VEXP: u16 = 0x805b;
pub const ETHERTYPE_VPROD: u16 = 0x805c;
pub const ETHERTYPE_ATALK: u16 = 0x809b;
pub const ETHERTYPE_AARP: u16 = 0x80f3;
pub const ETHERTYPE_TIPC: u16 = 0x88ca;
pub const ETHERTYPE_8021Q: u16 = 0x8100;
pub const ETHERTYPE_8021Q9100: u16 = 0x9100;
pub const ETHERTYPE_8021Q9200: u16 = 0x9200;
pub const ETHERTYPE_8021QinQ: u16 = 0x88a8;
pub const ETHERTYPE_MACSEC: u16 = 0x88e5;
pub const ETHERTYPE_IPX: u16 = 0x8137;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_PPP: u16 = 0x880b;
pub const ETHERTYPE_MPCP: u16 = 0x8808;
pub const ETHERTYPE_SLOW: u16 = 0x8809;
pub const ETHERTYPE_MPLS: u16 = 0x8847;
pub const ETHERTYPE_MPLS_MULTI: u16 = 0x8848;
pub const ETHERTYPE_PPPOED: u16 = 0x8863;
pub const ETHERTYPE_PPPOES: u16 = 0x8864;
pub const ETHERTYPE_NSH: u16 = 0x894f;
pub const ETHERTYPE_PPPOED2: u16 = 0x3c12;
pub const ETHERTYPE_PPPOES2: u16 = 0x3c13;
pub const ETHERTYPE_MS_NLB_HB: u16 = 0x886f;
pub const ETHERTYPE_JUMBO: u16 = 0x8870;
pub const ETHERTYPE_LLDP: u16 = 0x88cc;
pub const ETHERTYPE_EAPOL: u16 = 0x888e;
pub const ETHERTYPE_REALTEK: u16 = 0x8899;
pub const ETHERTYPE_AOE: u16 = 0x88a2;
pub const ETHERTYPE_PTP: u16 = 0x88f7;
pub const ETHERTYPE_LOOPBACK: u16 = 0x9000;
pub const ETHERTYPE_VMAN: u16 = 0x9100;
pub const ETHERTYPE_CFM_OLD: u16 = 0xabcd;
pub const ETHERTYPE_CFM: u16 = 0x8902;
pub const ETHERTYPE_IEEE1905_1: u16 = 0x893a;
pub const ETHERTYPE_ISO: u16 = 0xfefe;
pub const ETHERTYPE_CALM_FAST: u16 = 0x1111;
pub const ETHERTYPE_GEONET_OLD: u16 = 0x0707;
pub const ETHERTYPE_GEONET: u16 = 0x8947;
pub const ETHERTYPE_ARISTA: u16 = 0xd28b;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    /// The `pub const` lines of a Rust source as name and value.
    fn rust_constants(source: &str) -> BTreeMap<&str, u32> {
        source
            .lines()
            .filter_map(|line| {
                let (name, value) = line.strip_prefix("pub const ")?.split_once(": u16 = ")?;
                let value = value.strip_suffix(';')?;
                let value = match value.strip_prefix("0x") {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => value.parse(),
                };
                Some((name, value.expect("a number")))
            })
            .collect()
    }

    /// The `#define` lines of ethertype.h as name and value.
    fn c_constants(header: &str) -> BTreeMap<&str, u32> {
        header
            .lines()
            .filter_map(|line| {
                let mut words = line.strip_prefix("#define")?.split_whitespace();
                let name = words.next()?;
                let value = words.next()?;
                let value = match value.strip_prefix("0x") {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => value.parse(),
                };
                Some((name, value.expect("a number")))
            })
            .collect()
    }

    #[test]
    fn constants_match_the_header_of_the_original() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let header = fs::read_to_string(root.join("upstream/ethertype.h")).expect("ethertype.h");
        let expected = c_constants(&header);
        let ported = rust_constants(include_str!("ethertype.rs"));
        assert_eq!(ported.len(), 58);
        assert_eq!(ported, expected);
    }
}
