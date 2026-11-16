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

//! Organizationally unique identifiers and their names, after oui.h and
//! oui.c. maint/defines.py writes the constants and the table.

pub const OUI_ENCAP_ETHER: u32 = 0x000000;
pub const OUI_CISCO: u32 = 0x00000c;
pub const OUI_IANA: u32 = 0x00005e;
pub const OUI_NORTEL: u32 = 0x000081;
pub const OUI_CISCO_90: u32 = 0x0000f8;
pub const OUI_RFC2684: u32 = 0x0080c2;
pub const OUI_ATM_FORUM: u32 = 0x00a03e;
pub const OUI_CABLE_BPDU: u32 = 0x00e02f;
pub const OUI_APPLETALK: u32 = 0x080007;
pub const OUI_JUNIPER: u32 = 0x009069;
pub const OUI_HP: u32 = 0x080009;
pub const OUI_IEEE_8021_PRIVATE: u32 = 0x0080c2;
pub const OUI_IEEE_8023_PRIVATE: u32 = 0x00120f;
pub const OUI_TIA: u32 = 0x0012bb;
pub const OUI_DCBX: u32 = 0x001b21;
pub const OUI_NICIRA: u32 = 0x002320;
pub const OUI_BSN: u32 = 0x5c16c7;
pub const OUI_VELLO: u32 = 0xb0d2f5;
pub const OUI_HP2: u32 = 0x002481;
pub const OUI_HPLABS: u32 = 0x0004ea;
pub const OUI_INFOBLOX: u32 = 0x748771;
pub const OUI_ONLAB: u32 = 0xa42305;
pub const OUI_FREESCALE: u32 = 0x00049f;
pub const OUI_NETRONOME: u32 = 0x0015ad;
pub const OUI_BROADCOM: u32 = 0x001018;
pub const OUI_PMC_SIERRA: u32 = 0x00e004;
pub const OUI_ERICSSON: u32 = 0xd0f0db;
pub const OUI_VALUES: &[(u32, &str)] = &[
    (OUI_ENCAP_ETHER, "Ethernet"),
    (OUI_CISCO, "Cisco"),
    (OUI_IANA, "IANA"),
    (OUI_NORTEL, "Nortel Networks SONMP"),
    (OUI_CISCO_90, "Cisco bridged"),
    (OUI_RFC2684, "Ethernet bridged"),
    (OUI_ATM_FORUM, "ATM Forum"),
    (OUI_CABLE_BPDU, "DOCSIS Spanning Tree"),
    (OUI_APPLETALK, "Appletalk"),
    (OUI_JUNIPER, "Juniper"),
    (OUI_HP, "Hewlett-Packard"),
    (OUI_IEEE_8021_PRIVATE, "IEEE 802.1 Private"),
    (OUI_IEEE_8023_PRIVATE, "IEEE 802.3 Private"),
    (OUI_TIA, "ANSI/TIA"),
    (OUI_DCBX, "DCBX"),
    (OUI_NICIRA, "Nicira Networks"),
    (OUI_BSN, "Big Switch Networks"),
    (OUI_VELLO, "Vello Systems"),
    (OUI_HP2, "HP"),
    (OUI_HPLABS, "HP-Labs"),
    (OUI_INFOBLOX, "Infoblox Inc"),
    (OUI_ONLAB, "Open Networking Lab"),
    (OUI_FREESCALE, "Freescale"),
    (OUI_NETRONOME, "Netronome"),
    (OUI_BROADCOM, "Broadcom"),
    (OUI_PMC_SIERRA, "PMC-Sierra"),
    (OUI_ERICSSON, "Ericsson"),
];

#[cfg(test)]
mod tests {
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_match_the_header_of_the_original() {
        let header = read("oui.h");
        let mut expected = c_defines(&header);
        // The SMI enterprise numbers of the same header have no use yet.
        expected.retain(|name, _| name.starts_with("OUI_"));
        assert_eq!(expected.len(), 27);
        assert_eq!(rust_constants(include_str!("oui.rs")), expected);
    }

    #[test]
    fn names_match_the_table_of_the_original() {
        let (header, source) = (read("oui.h"), read("oui.c"));
        let expected = c_table_values(&source, "oui_values", &c_defines(&header));
        assert_eq!(expected.len(), 27);
        assert_eq!(values(super::OUI_VALUES), expected);
    }
}
