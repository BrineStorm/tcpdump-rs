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

#[allow(dead_code, reason = "the defines of the original are ported whole")]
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

/// The names of the protocols that the original prints without `-n`,
/// after `/etc/protocols`. ipproto.c, netdb_protocol_names.
const NETDB_PROTOCOL_NAMES: [Option<&str>; 256] = [
    Some("hopopt"),
    Some("icmp"),
    Some("igmp"),
    Some("ggp"),
    Some("ipencap"),
    Some("st"),
    Some("tcp"),
    Some("cbt"),
    Some("egp"),
    Some("igp"),
    Some("bbn-rcc-mon"),
    Some("nvp-ii"),
    Some("pup"),
    Some("argus"),
    Some("emcon"),
    Some("xnet"),
    Some("chaos"),
    Some("udp"),
    Some("mux"),
    Some("dcn-meas"),
    Some("hmp"),
    Some("prm"),
    Some("xns-idp"),
    Some("trunk-1"),
    Some("trunk-2"),
    Some("leaf-1"),
    Some("leaf-2"),
    Some("rdp"),
    Some("irtp"),
    Some("iso-tp4"),
    Some("netblt"),
    Some("mfe-nsp"),
    Some("merit-inp"),
    Some("dccp"),
    Some("3pc"),
    Some("idpr"),
    Some("xtp"),
    Some("ddp"),
    Some("idpr-cmtp"),
    Some("tp++"),
    Some("il"),
    Some("ipv6"),
    Some("sdrp"),
    Some("ipv6-route"),
    Some("ipv6-frag"),
    Some("idrp"),
    Some("rsvp"),
    Some("gre"),
    Some("dsr"),
    Some("bna"),
    Some("esp"),
    Some("ah"),
    Some("i-nlsp"),
    Some("swipe"),
    Some("narp"),
    Some("mobile"),
    Some("tlsp"),
    Some("skip"),
    Some("ipv6-icmp"),
    Some("ipv6-nonxt"),
    Some("ipv6-opts"),
    None,
    Some("cftp"),
    None,
    Some("sat-expak"),
    Some("kryptolan"),
    Some("rvd"),
    Some("ippc"),
    None,
    Some("sat-mon"),
    Some("visa"),
    Some("ipcv"),
    Some("cpnx"),
    Some("rspf"),
    Some("wsn"),
    Some("pvp"),
    Some("br-sat-mon"),
    Some("sun-nd"),
    Some("wb-mon"),
    Some("wb-expak"),
    Some("iso-ip"),
    Some("vmtp"),
    Some("secure-vmtp"),
    Some("vines"),
    Some("ttp"),
    Some("nsfnet-igp"),
    Some("dgp"),
    Some("tcf"),
    Some("eigrp"),
    Some("ospf"),
    Some("sprite-rpc"),
    Some("larp"),
    Some("mtp"),
    Some("ax.25"),
    Some("ipip"),
    Some("micp"),
    Some("scc-sp"),
    Some("etherip"),
    Some("encap"),
    None,
    Some("gmtp"),
    Some("ifmp"),
    Some("pnni"),
    Some("pim"),
    Some("aris"),
    Some("scps"),
    Some("qnx"),
    Some("a/n"),
    Some("ipcomp"),
    Some("snp"),
    Some("compaq-peer"),
    Some("ipx-in-ip"),
    Some("vrrp"),
    Some("pgm"),
    None,
    Some("l2tp"),
    Some("ddx"),
    Some("iatp"),
    Some("stp"),
    Some("srp"),
    Some("uti"),
    Some("smp"),
    Some("sm"),
    Some("ptp"),
    Some("isis"),
    Some("fire"),
    Some("crtp"),
    Some("crudp"),
    Some("sscopmce"),
    Some("iplt"),
    Some("sps"),
    Some("pipe"),
    Some("sctp"),
    Some("fc"),
    Some("rsvp-e2e-ignore"),
    Some("mobility-header"),
    Some("udplite"),
    Some("mpls-in-ip"),
    Some("manet"),
    Some("hip"),
    Some("shim6"),
    Some("wesp"),
    Some("rohc"),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some("exptest-253"),
    Some("exptest-254"),
    Some("reserved"),
];

/// The name of a protocol number, if it has one. ipproto.c, netdb_protoname.
pub fn netdb_protoname(protoid: u8) -> Option<&'static str> {
    NETDB_PROTOCOL_NAMES
        .get(usize::from(protoid))
        .copied()
        .flatten()
}

#[cfg(test)]
mod tests {
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_match_the_header_of_the_original() {
        let header = read("ipproto.h");
        let mut expected = c_defines(&header);
        expected.retain(|name, _| name.starts_with("IPPROTO_"));
        let ported = rust_constants(include_str!("ipproto.rs"));
        assert_eq!(ported.len(), 32);
        assert_eq!(ported, expected);
    }

    #[test]
    fn netdb_names_match_the_table_of_the_original() {
        let source = read("ipproto.c");
        let start = "netdb_protocol_names[256] = {";
        let at = source.find(start).unwrap() + start.len();
        let expected: Vec<Option<&str>> = source[at..]
            .lines()
            .map(str::trim)
            .take_while(|line| *line != "};")
            .filter_map(|line| {
                if line.starts_with("NULL") {
                    Some(None)
                } else {
                    Some(Some(line.strip_prefix('"')?.split_once('"')?.0))
                }
            })
            .collect();
        assert_eq!(expected.len(), 256);
        assert_eq!(super::NETDB_PROTOCOL_NAMES.to_vec(), expected);
        assert_eq!(super::netdb_protoname(6), Some("tcp"));
        assert_eq!(super::netdb_protoname(252), None);
    }

    #[test]
    fn names_match_the_table_of_the_original() {
        let (header, source) = (read("ipproto.h"), read("ipproto.c"));
        let expected = c_table_values(&source, "ipproto_values", &c_defines(&header));
        assert_eq!(expected.len(), 29);
        assert_eq!(values(super::IPPROTO_VALUES), expected);
    }
}
