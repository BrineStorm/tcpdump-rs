//! Link-layer header types, after pcap/dlt.h and pcap-common.c of libpcap.
//!
//! Some `DLT_` values differ between platforms. The values here are those of
//! Linux, where the expected output of the tests comes from.

/// Defines the `DLT_` constants and, for the tests, their names.
macro_rules! dlts {
    ($($name:ident = $value:expr,)*) => {
        $(pub const $name: u32 = $value;)*
        #[cfg(test)]
        const DLT_CONSTANTS: &[(&str, u32)] = &[$((stringify!($name), $name),)*];
    };
}

dlts! {
    DLT_NULL = 0,
    DLT_EN10MB = 1,
    DLT_EN3MB = 2,
    DLT_AX25 = 3,
    DLT_PRONET = 4,
    DLT_CHAOS = 5,
    DLT_IEEE802 = 6,
    DLT_ARCNET = 7,
    DLT_SLIP = 8,
    DLT_PPP = 9,
    DLT_FDDI = 10,
    DLT_ATM_RFC1483 = 11,
    DLT_RAW = 12,
    DLT_SLIP_BSDOS = 15,
    DLT_PPP_BSDOS = 16,
    DLT_ATM_CLIP = 19,
    DLT_REDBACK_SMARTEDGE = 32,
    DLT_PPP_SERIAL = 50,
    DLT_PPP_ETHER = 51,
    DLT_SYMANTEC_FIREWALL = 99,
    DLT_C_HDLC = 104,
    DLT_IEEE802_11 = 105,
    DLT_FRELAY = 107,
    DLT_LOOP = 108,
    DLT_ENC = 109,
    DLT_HDLC = 112,
    DLT_LINUX_SLL = 113,
    DLT_LTALK = 114,
    DLT_PFLOG = 117,
    DLT_PRISM_HEADER = 119,
    DLT_HHDLC = 121,
    DLT_IP_OVER_FC = 122,
    DLT_SUNATM = 123,
    DLT_IEEE802_11_RADIO = 127,
    DLT_ARCNET_LINUX = 129,
    DLT_JUNIPER_MLPPP = 130,
    DLT_JUNIPER_MLFR = 131,
    DLT_JUNIPER_ES = 132,
    DLT_JUNIPER_GGSN = 133,
    DLT_JUNIPER_MFR = 134,
    DLT_JUNIPER_ATM2 = 135,
    DLT_JUNIPER_SERVICES = 136,
    DLT_JUNIPER_ATM1 = 137,
    DLT_APPLE_IP_OVER_IEEE1394 = 138,
    DLT_MTP2_WITH_PHDR = 139,
    DLT_MTP2 = 140,
    DLT_DOCSIS = 143,
    DLT_LINUX_IRDA = 144,
    DLT_IEEE802_11_RADIO_AVS = 163,
    DLT_JUNIPER_MONITOR = 164,
    DLT_BACNET_MS_TP = 165,
    DLT_PPP_PPPD = 166,
    DLT_JUNIPER_PPPOE = 167,
    DLT_JUNIPER_PPPOE_ATM = 168,
    DLT_LINUX_LAPD = 177,
    DLT_JUNIPER_ETHER = 178,
    DLT_JUNIPER_PPP = 179,
    DLT_JUNIPER_FRELAY = 180,
    DLT_JUNIPER_CHDLC = 181,
    DLT_MFR = 182,
    DLT_JUNIPER_VP = 183,
    DLT_USB_FREEBSD = 186,
    DLT_BLUETOOTH_HCI_H4 = 187,
    DLT_USB_LINUX = 189,
    DLT_CAN20B = 190,
    DLT_IEEE802_15_4_LINUX = 191,
    DLT_PPI = 192,
    DLT_IEEE802_16_MAC_CPS_RADIO = 193,
    DLT_JUNIPER_ISM = 194,
    DLT_IEEE802_15_4_WITHFCS = 195,
    DLT_IEEE802_15_4 = 195,
    DLT_SITA = 196,
    DLT_ERF = 197,
    DLT_RAIF1 = 198,
    DLT_IPMB_KONTRON = 199,
    DLT_JUNIPER_ST = 200,
    DLT_BLUETOOTH_HCI_H4_WITH_PHDR = 201,
    DLT_AX25_KISS = 202,
    DLT_IPMB_LINUX = 209,
    DLT_IEEE802_15_4_NONASK_PHY = 215,
    DLT_USB_LINUX_MMAPPED = 220,
    DLT_IPNET = 226,
    DLT_CAN_SOCKETCAN = 227,
    DLT_IPV4 = 228,
    DLT_IPV6 = 229,
    DLT_IEEE802_15_4_NOFCS = 230,
    DLT_DBUS = 231,
    DLT_JUNIPER_VS = 232,
    DLT_JUNIPER_SRX_E2E = 233,
    DLT_JUNIPER_FIBRECHANNEL = 234,
    DLT_JUNIPER_ATM_CEMIC = 238,
    DLT_NFLOG = 239,
    DLT_NETANALYZER = 240,
    DLT_NETANALYZER_TRANSPARENT = 241,
    DLT_PFSYNC = 246,
    DLT_USBPCAP = 249,
    DLT_LINUX_SLL2 = 276,
    DLT_EBHSCR = 279,
    DLT_IEEE802_15_4_TAP = 283,
}

/// The highest link-layer type that has the same value on every platform,
/// `LINKTYPE_LOW_MATCHING_MAX` in pcap-common.c.
const LINKTYPE_LOW_MATCHING_MAX: u32 = 10;
const LINKTYPE_ATM_RFC1483: u32 = 100;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_SLIP_BSDOS: u32 = 102;
const LINKTYPE_PPP_BSDOS: u32 = 103;
const LINKTYPE_ATM_CLIP: u32 = 106;

/// The largest snapshot length that libpcap takes for sane, pcap-int.h.
pub const MAXIMUM_SNAPLEN: u32 = 262144;

/// Maps the link-layer type of a capture file to a `DLT_` value.
///
/// pcap-common.c, linktype_to_dlt. The other mappings of the original do
/// nothing on Linux, where both values are equal.
pub fn linktype_to_dlt(linktype: u32) -> u32 {
    match linktype {
        0..=LINKTYPE_LOW_MATCHING_MAX => linktype,
        LINKTYPE_ATM_RFC1483 => DLT_ATM_RFC1483,
        LINKTYPE_RAW => DLT_RAW,
        LINKTYPE_SLIP_BSDOS => DLT_SLIP_BSDOS,
        LINKTYPE_PPP_BSDOS => DLT_PPP_BSDOS,
        LINKTYPE_ATM_CLIP => DLT_ATM_CLIP,
        _ => linktype,
    }
}

/// `LINKTYPE_HIGH_MATCHING_MIN` and `LINKTYPE_HIGH_MATCHING_MAX`.
pub const HIGH_MATCHING: std::ops::RangeInclusive<u32> = 104..=303;

/// Maps a `DLT_` value to the link-layer type of a capture file, or gives
/// nothing for a value that capture files cannot name.
///
/// pcap-common.c, dlt_to_linktype. The mappings that the original builds
/// only on other platforms are left out, like `linktype_to_dlt`.
pub fn dlt_to_linktype(dlt: u32) -> Option<u32> {
    match dlt {
        0..=LINKTYPE_LOW_MATCHING_MAX => Some(dlt),
        _ if HIGH_MATCHING.contains(&dlt) => Some(dlt),
        DLT_ATM_RFC1483 => Some(LINKTYPE_ATM_RFC1483),
        DLT_RAW => Some(LINKTYPE_RAW),
        DLT_SLIP_BSDOS => Some(LINKTYPE_SLIP_BSDOS),
        DLT_PPP_BSDOS => Some(LINKTYPE_PPP_BSDOS),
        DLT_ATM_CLIP => Some(LINKTYPE_ATM_CLIP),
        DLT_REDBACK_SMARTEDGE | DLT_PPP_SERIAL | DLT_PPP_ETHER | DLT_SYMANTEC_FIREWALL => Some(dlt),
        _ => None,
    }
}

/// pcap-common.c, max_snaplen_for_dlt.
pub fn max_snaplen_for_dlt(dlt: u32) -> u32 {
    match dlt {
        DLT_DBUS => 128 * 1024 * 1024,
        DLT_EBHSCR => 8 * 1024 * 1024,
        DLT_USBPCAP => 1024 * 1024,
        _ => MAXIMUM_SNAPLEN,
    }
}

/// The names of the link types by their `DLT_` value, `dlt_choices[]` in
/// pcap.c of libpcap, with the values for Linux. maint/dlt_names.py writes
/// the table, and a test compares it with the sources.
pub const DLT_NAMES: &[(u32, &str)] = &[
    (0, "NULL"),
    (1, "EN10MB"),
    (6, "IEEE802"),
    (7, "ARCNET"),
    (8, "SLIP"),
    (9, "PPP"),
    (10, "FDDI"),
    (11, "ATM_RFC1483"),
    (12, "RAW"),
    (15, "SLIP_BSDOS"),
    (16, "PPP_BSDOS"),
    (19, "ATM_CLIP"),
    (50, "PPP_SERIAL"),
    (51, "PPP_ETHER"),
    (99, "SYMANTEC_FIREWALL"),
    (104, "C_HDLC"),
    (105, "IEEE802_11"),
    (107, "FRELAY"),
    (108, "LOOP"),
    (109, "ENC"),
    (113, "LINUX_SLL"),
    (114, "LTALK"),
    (117, "PFLOG"),
    (246, "PFSYNC"),
    (119, "PRISM_HEADER"),
    (122, "IP_OVER_FC"),
    (123, "SUNATM"),
    (127, "IEEE802_11_RADIO"),
    (129, "ARCNET_LINUX"),
    (130, "JUNIPER_MLPPP"),
    (131, "JUNIPER_MLFR"),
    (132, "JUNIPER_ES"),
    (133, "JUNIPER_GGSN"),
    (134, "JUNIPER_MFR"),
    (135, "JUNIPER_ATM2"),
    (136, "JUNIPER_SERVICES"),
    (137, "JUNIPER_ATM1"),
    (138, "APPLE_IP_OVER_IEEE1394"),
    (139, "MTP2_WITH_PHDR"),
    (140, "MTP2"),
    (141, "MTP3"),
    (142, "SCCP"),
    (143, "DOCSIS"),
    (144, "LINUX_IRDA"),
    (163, "IEEE802_11_RADIO_AVS"),
    (164, "JUNIPER_MONITOR"),
    (165, "BACNET_MS_TP"),
    (166, "PPP_PPPD"),
    (167, "JUNIPER_PPPOE"),
    (168, "JUNIPER_PPPOE_ATM"),
    (169, "GPRS_LLC"),
    (170, "GPF_T"),
    (171, "GPF_F"),
    (174, "JUNIPER_PIC_PEER"),
    (175, "ERF_ETH"),
    (176, "ERF_POS"),
    (177, "LINUX_LAPD"),
    (178, "JUNIPER_ETHER"),
    (179, "JUNIPER_PPP"),
    (180, "JUNIPER_FRELAY"),
    (181, "JUNIPER_CHDLC"),
    (182, "MFR"),
    (183, "JUNIPER_VP"),
    (184, "A429"),
    (185, "A653_ICM"),
    (186, "USB_FREEBSD"),
    (187, "BLUETOOTH_HCI_H4"),
    (188, "IEEE802_16_MAC_CPS"),
    (189, "USB_LINUX"),
    (190, "CAN20B"),
    (191, "IEEE802_15_4_LINUX"),
    (192, "PPI"),
    (193, "IEEE802_16_MAC_CPS_RADIO"),
    (194, "JUNIPER_ISM"),
    (195, "IEEE802_15_4"),
    (196, "SITA"),
    (197, "ERF"),
    (198, "RAIF1"),
    (199, "IPMB_KONTRON"),
    (200, "JUNIPER_ST"),
    (201, "BLUETOOTH_HCI_H4_WITH_PHDR"),
    (202, "AX25_KISS"),
    (209, "IPMB_LINUX"),
    (215, "IEEE802_15_4_NONASK_PHY"),
    (219, "MPLS"),
    (216, "LINUX_EVDEV"),
    (220, "USB_LINUX_MMAPPED"),
    (221, "DECT"),
    (222, "AOS"),
    (223, "WIHART"),
    (224, "FC_2"),
    (225, "FC_2_WITH_FRAME_DELIMS"),
    (226, "IPNET"),
    (227, "CAN_SOCKETCAN"),
    (228, "IPV4"),
    (229, "IPV6"),
    (230, "IEEE802_15_4_NOFCS"),
    (231, "DBUS"),
    (232, "JUNIPER_VS"),
    (233, "JUNIPER_SRX_E2E"),
    (234, "JUNIPER_FIBRECHANNEL"),
    (235, "DVB_CI"),
    (236, "MUX27010"),
    (237, "STANAG_5066_D_PDU"),
    (238, "JUNIPER_ATM_CEMIC"),
    (239, "NFLOG"),
    (240, "NETANALYZER"),
    (241, "NETANALYZER_TRANSPARENT"),
    (242, "IPOIB"),
    (243, "MPEG_2_TS"),
    (244, "NG40"),
    (245, "NFC_LLCP"),
    (247, "INFINIBAND"),
    (248, "SCTP"),
    (249, "USBPCAP"),
    (250, "RTAC_SERIAL"),
    (251, "BLUETOOTH_LE_LL"),
    (253, "NETLINK"),
    (254, "BLUETOOTH_LINUX_MONITOR"),
    (255, "BLUETOOTH_BREDR_BB"),
    (256, "BLUETOOTH_LE_LL_WITH_PHDR"),
    (257, "PROFIBUS_DL"),
    (258, "PKTAP"),
    (259, "EPON"),
    (260, "IPMI_HPM_2"),
    (261, "ZWAVE_R1_R2"),
    (262, "ZWAVE_R3"),
    (263, "WATTSTOPPER_DLM"),
    (264, "ISO_14443"),
    (265, "RDS"),
    (266, "USB_DARWIN"),
    (267, "OPENFLOW"),
    (268, "SDLC"),
    (269, "TI_LLN_SNIFFER"),
    (271, "VSOCK"),
    (272, "NORDIC_BLE"),
    (273, "DOCSIS31_XRA31"),
    (274, "ETHERNET_MPACKET"),
    (275, "DISPLAYPORT_AUX"),
    (276, "LINUX_SLL2"),
    (278, "OPENVIZSLA"),
    (279, "EBHSCR"),
    (280, "VPP_DISPATCH"),
    (281, "DSA_TAG_BRCM"),
    (282, "DSA_TAG_BRCM_PREPEND"),
    (283, "IEEE802_15_4_TAP"),
    (284, "DSA_TAG_DSA"),
    (285, "DSA_TAG_EDSA"),
    (286, "ELEE"),
    (287, "Z_WAVE_SERIAL"),
    (288, "USB_2_0"),
    (289, "ATSC_ALP"),
    (290, "ETW"),
    (291, "NETANALYZER_NG"),
    (292, "ZBOSS_NCP"),
    (293, "USB_2_0_LOW_SPEED"),
    (294, "USB_2_0_FULL_SPEED"),
    (295, "USB_2_0_HIGH_SPEED"),
    (296, "AUERSWALD_LOG"),
    (297, "ZWAVE_TAP"),
    (298, "SILABS_DEBUG_CHANNEL"),
    (299, "FIRA_UCI"),
    (300, "MDB"),
    (301, "DECT_NR"),
    (147, "USER0"),
    (148, "USER1"),
    (149, "USER2"),
    (150, "USER3"),
    (151, "USER4"),
    (152, "USER5"),
    (153, "USER6"),
    (154, "USER7"),
    (155, "USER8"),
    (156, "USER9"),
    (157, "USER10"),
    (158, "USER11"),
    (159, "USER12"),
    (160, "USER13"),
    (161, "USER14"),
    (162, "USER15"),
    (302, "EDK2_MM"),
    (303, "DEBUG_ONLY"),
];

/// The name of a link type without `DLT_`, or None for a value that
/// libpcap does not know. pcap.c, pcap_datalink_val_to_name.
pub fn pcap_datalink_val_to_name(dlt: u32) -> Option<&'static str> {
    DLT_NAMES
        .iter()
        .find(|(d, _)| *d == dlt)
        .map(|&(_, name)| name)
}

/// The link type of a name without `DLT_`, ignoring the case. pcap.c,
/// pcap_datalink_name_to_val.
pub fn pcap_datalink_name_to_val(name: &str) -> Option<u32> {
    DLT_NAMES
        .iter()
        .find(|(_, known)| known.eq_ignore_ascii_case(name))
        .map(|&(dlt, _)| dlt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    #[test]
    fn link_types_map_to_the_values_of_linux() {
        for same in [
            0, 1, 10, 104, 105, 107, 108, 109, 112, 113, 246, 258, 0xffff,
        ] {
            assert_eq!(linktype_to_dlt(same), same);
        }
        assert_eq!(linktype_to_dlt(100), DLT_ATM_RFC1483);
        assert_eq!(linktype_to_dlt(101), DLT_RAW);
        assert_eq!(linktype_to_dlt(102), DLT_SLIP_BSDOS);
        assert_eq!(linktype_to_dlt(103), DLT_PPP_BSDOS);
        assert_eq!(linktype_to_dlt(106), DLT_ATM_CLIP);
        // Values between the two matching ranges pass through unchanged.
        assert_eq!(linktype_to_dlt(12), 12);
        assert_eq!(linktype_to_dlt(50), 50);
    }

    #[test]
    fn dlt_values_map_to_the_link_types_of_files() {
        // pcap-common.c, dlt_to_linktype, with the DLT_ values of Linux.
        for same in [0, 1, 10, 32, 50, 51, 99, 104, 113, 246, 258, 276, 303] {
            assert_eq!(dlt_to_linktype(same), Some(same), "{same}");
        }
        assert_eq!(dlt_to_linktype(DLT_ATM_RFC1483), Some(100));
        assert_eq!(dlt_to_linktype(DLT_RAW), Some(101));
        assert_eq!(dlt_to_linktype(DLT_SLIP_BSDOS), Some(102));
        assert_eq!(dlt_to_linktype(DLT_PPP_BSDOS), Some(103));
        assert_eq!(dlt_to_linktype(DLT_ATM_CLIP), Some(106));
        for none in [13, 14, 17, 18, 20, 31, 100, 101, 103, 304, 0xffff] {
            assert_eq!(dlt_to_linktype(none), None, "{none}");
        }
        // Every type that a file can name reads and writes back unchanged.
        for linktype in (0..=10).chain(100..=303) {
            let dlt = linktype_to_dlt(linktype);
            assert_eq!(dlt_to_linktype(dlt), Some(linktype), "{linktype}");
        }
    }

    #[test]
    fn largest_snapshot_length_depends_on_the_link_type() {
        assert_eq!(max_snaplen_for_dlt(DLT_EN10MB), 262144);
        assert_eq!(max_snaplen_for_dlt(DLT_DBUS), 134217728);
        assert_eq!(max_snaplen_for_dlt(DLT_EBHSCR), 8388608);
        assert_eq!(max_snaplen_for_dlt(DLT_USBPCAP), 1048576);
    }

    /// Reads `dlt_choices[]` of pcap.c and the `DLT_` values of dlt.h,
    /// like maint/dlt_names.py.
    #[test]
    fn names_match_the_sources_of_libpcap() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dlt_h = fs::read_to_string(root.join("upstream-libpcap/pcap/dlt.h")).expect("dlt.h");
        let mut defines = BTreeMap::new();
        for line in dlt_h.lines() {
            let mut words = line.split_whitespace();
            if let (Some("#define"), Some(name), Some(value)) =
                (words.next(), words.next(), words.next())
                && name.starts_with("DLT_")
            {
                defines.insert(name, value);
            }
        }
        let resolve = |name: &str| {
            let mut name = name.to_owned();
            while let Some(value) = defines.get(name.as_str()) {
                name = (*value).to_owned();
            }
            name.parse::<u32>().expect("a number")
        };
        let pcap_c = fs::read_to_string(root.join("upstream-libpcap/pcap.c")).expect("pcap.c");
        let table = pcap_c
            .split("dlt_choices[] = {")
            .nth(1)
            .expect("dlt_choices");
        let table = table.split("DLT_CHOICE_SENTINEL").next().expect("end");
        let rows: Vec<(u32, &str)> = table
            .split("DLT_CHOICE(")
            .skip(1)
            .map(|row| {
                let name = row.split(',').next().expect("name");
                (resolve(&format!("DLT_{name}")), name)
            })
            .collect();
        assert_eq!(rows, DLT_NAMES);
        // The last definition in dlt.h is the one for Linux.
        for &(name, value) in DLT_CONSTANTS {
            let short = name.trim_start_matches("DLT_");
            match DLT_NAMES.iter().find(|row| row.1 == short) {
                Some(&(listed, _)) => assert_eq!(value, listed, "{name}"),
                None => assert_eq!(value, resolve(name), "{name}"),
            }
        }
        assert_eq!(pcap_datalink_val_to_name(DLT_EN10MB), Some("EN10MB"));
        assert_eq!(pcap_datalink_val_to_name(0xffff), None);
    }
}
