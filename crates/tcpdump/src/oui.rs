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

//! Organizationally unique identifiers, SMI enterprise numbers and their
//! names, after oui.h and oui.c. maint/defines.py writes the constants and
//! the tables.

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

// The SMI enterprise numbers of the same header.
pub const SMI_IETF: u32 = 0;
pub const SMI_ACC: u32 = 5;
pub const SMI_CISCO: u32 = 9;
pub const SMI_HEWLETT_PACKARD: u32 = 11;
pub const SMI_SUN_MICROSYSTEMS: u32 = 42;
pub const SMI_MERIT: u32 = 61;
pub const SMI_AT_AND_T: u32 = 74;
pub const SMI_MOTOROLA: u32 = 161;
pub const SMI_SHIVA: u32 = 166;
pub const SMI_ERICSSON: u32 = 193;
pub const SMI_CISCO_VPN5000: u32 = 255;
pub const SMI_LIVINGSTON: u32 = 307;
pub const SMI_MICROSOFT: u32 = 311;
pub const SMI_3COM: u32 = 429;
pub const SMI_ASCEND: u32 = 529;
pub const SMI_BAY: u32 = 1584;
pub const SMI_FOUNDRY: u32 = 1991;
pub const SMI_VERSANET: u32 = 2180;
pub const SMI_REDBACK: u32 = 2352;
pub const SMI_JUNIPER: u32 = 2636;
pub const SMI_APTIS: u32 = 2637;
pub const SMI_DT_AG: u32 = 2937;
pub const SMI_IXIA: u32 = 3054;
pub const SMI_CISCO_VPN3000: u32 = 3076;
pub const SMI_COSINE: u32 = 3085;
pub const SMI_SHASTA: u32 = 3199;
pub const SMI_NETSCREEN: u32 = 3224;
pub const SMI_NOMADIX: u32 = 3309;
pub const SMI_T_MOBILE: u32 = 3414;
pub const SMI_BROADBAND_FORUM: u32 = 3561;
pub const SMI_ZTE: u32 = 3902;
pub const SMI_SIEMENS: u32 = 4329;
pub const SMI_CABLELABS: u32 = 4491;
pub const SMI_UNISPHERE: u32 = 4874;
pub const SMI_CISCO_BBSM: u32 = 5263;
pub const SMI_THE3GPP2: u32 = 5535;
pub const SMI_SKT_TELECOM: u32 = 5806;
pub const SMI_IP_UNPLUGGED: u32 = 5925;
pub const SMI_ISSANNI: u32 = 5948;
pub const SMI_NETSCALER: u32 = 5951;
pub const SMI_DE_TE_MOBIL: u32 = 6490;
pub const SMI_QUINTUM: u32 = 6618;
pub const SMI_INTERLINK: u32 = 6728;
pub const SMI_CNCTC: u32 = 7951;
pub const SMI_STARENT_NETWORKS: u32 = 8164;
pub const SMI_COLUBRIS: u32 = 8744;
pub const SMI_THE3GPP: u32 = 10415;
pub const SMI_GEMTEK_SYSTEMS: u32 = 10529;
pub const SMI_BARRACUDA: u32 = 10704;
pub const SMI_ERICSSON_PKT_CORE: u32 = 10923;
pub const SMI_DACOM: u32 = 11665;
pub const SMI_COLUMBIA_UNIVERSITY: u32 = 11862;
pub const SMI_FORTINET: u32 = 12356;
pub const SMI_VERIZON: u32 = 12951;
pub const SMI_PLIXER: u32 = 13745;
pub const SMI_WIFI_ALLIANCE: u32 = 14122;
pub const SMI_T_SYSTEMS_NOVA: u32 = 16787;
pub const SMI_CHINATELECOM_GUANZHOU: u32 = 20942;
pub const SMI_GIGAMON: u32 = 26866;
pub const SMI_CACE: u32 = 32622;
pub const SMI_NTOP: u32 = 35632;
pub const SMI_ERICSSON_CANADA_INC: u32 = 46098;
/// The names of the SMI enterprise numbers. oui.c, smi_values.
pub const SMI_VALUES: &[(u32, &str)] = &[
    (SMI_IETF, "IETF (reserved)"),
    (SMI_ACC, "ACC"),
    (SMI_CISCO, "Cisco"),
    (SMI_HEWLETT_PACKARD, "Hewlett Packard"),
    (SMI_SUN_MICROSYSTEMS, "Sun Microsystems"),
    (SMI_MERIT, "Merit"),
    (SMI_AT_AND_T, "AT&T"),
    (SMI_MOTOROLA, "Motorola"),
    (SMI_SHIVA, "Shiva"),
    (SMI_ERICSSON, "Ericsson AB"),
    (SMI_CISCO_VPN5000, "Cisco VPN 5000"),
    (SMI_LIVINGSTON, "Livingston"),
    (SMI_MICROSOFT, "Microsoft"),
    (SMI_3COM, "3Com"),
    (SMI_ASCEND, "Ascend"),
    (SMI_BAY, "Bay Networks"),
    (SMI_FOUNDRY, "Foundry"),
    (SMI_VERSANET, "Versanet"),
    (SMI_REDBACK, "Redback"),
    (SMI_JUNIPER, "Juniper Networks"),
    (SMI_APTIS, "Aptis"),
    (SMI_DT_AG, "Deutsche Telekom AG"),
    (SMI_IXIA, "Ixia Communications"),
    (SMI_CISCO_VPN3000, "Cisco VPN 3000"),
    (SMI_COSINE, "CoSine Communications"),
    (SMI_NETSCREEN, "Netscreen"),
    (SMI_SHASTA, "Shasta"),
    (SMI_NOMADIX, "Nomadix"),
    (SMI_T_MOBILE, "T-Mobile"),
    (SMI_BROADBAND_FORUM, "The Broadband Forum"),
    (SMI_ZTE, "ZTE"),
    (SMI_SIEMENS, "Siemens"),
    (SMI_CABLELABS, "CableLabs"),
    (SMI_UNISPHERE, "Unisphere Networks"),
    (SMI_CISCO_BBSM, "Cisco BBSM"),
    (SMI_THE3GPP2, "3rd Generation Partnership Project 2 (3GPP2)"),
    (SMI_SKT_TELECOM, "SK Telecom"),
    (SMI_IP_UNPLUGGED, "ipUnplugged"),
    (SMI_ISSANNI, "Issanni Communications"),
    (SMI_NETSCALER, "Netscaler"),
    (SMI_DE_TE_MOBIL, "T-Mobile"),
    (SMI_QUINTUM, "Quintum"),
    (SMI_INTERLINK, "Interlink"),
    (SMI_CNCTC, "CNCTC"),
    (SMI_STARENT_NETWORKS, "Starent Networks"),
    (SMI_COLUBRIS, "Colubris"),
    (SMI_THE3GPP, "3GPP"),
    (SMI_GEMTEK_SYSTEMS, "Gemtek-Systems"),
    (SMI_BARRACUDA, "Barracuda Networks"),
    (SMI_ERICSSON_PKT_CORE, "Ericsson AB - Packet Core Networks"),
    (SMI_DACOM, "dacom"),
    (SMI_COLUMBIA_UNIVERSITY, "Columbia University"),
    (SMI_FORTINET, "Fortinet"),
    (SMI_VERIZON, "Verizon Wireless"),
    (SMI_PLIXER, "Plixer"),
    (SMI_WIFI_ALLIANCE, "Wi-Fi Alliance"),
    (SMI_T_SYSTEMS_NOVA, "T-Systems Nova"),
    (
        SMI_CHINATELECOM_GUANZHOU,
        "China Telecom - Guangzhou Research Institute",
    ),
    (SMI_GIGAMON, "Gigamon Systems"),
    (SMI_CACE, "CACE Technologies"),
    (SMI_NTOP, "ntop"),
    (SMI_ERICSSON_CANADA_INC, "Ericsson Canada"),
];

#[cfg(test)]
mod tests {
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_match_the_header_of_the_original() {
        let header = read("oui.h");
        let mut expected = c_defines(&header);
        expected.retain(|name, _| name.starts_with("OUI_") || name.starts_with("SMI_"));
        assert_eq!(expected.len(), 27 + 62);
        assert_eq!(rust_constants(include_str!("oui.rs")), expected);
    }

    #[test]
    fn names_match_the_table_of_the_original() {
        let (header, source) = (read("oui.h"), read("oui.c"));
        let expected = c_table_values(&source, "oui_values", &c_defines(&header));
        assert_eq!(expected.len(), 27);
        assert_eq!(values(super::OUI_VALUES), expected);
        let expected = c_table_values(&source, "smi_values", &c_defines(&header));
        assert_eq!(expected.len(), 62);
        assert_eq!(values(super::SMI_VALUES), expected);
    }
}
