//-
// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
//	The Regents of the University of California.  All rights reserved.
//
// This code is derived from the Stanford/CMU enet packet filter,
// (net/enet.c) distributed as part of 4.3BSD, and code contributed
// to Berkeley by Steven McCanne and Van Jacobson both of Lawrence
// Berkeley Laboratory.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
//      @(#)bpf.h       7.1 (Berkeley) 5/7/91
//
// Copyright (c) 1993, 1994, 1995, 1996, 1997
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
// pcap-common.c - common code for pcap and pcapng files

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
    DLT_DSA_TAG_BRCM = 281,
    DLT_IEEE802_15_4_TAP = 283,
    DLT_DSA_TAG_DSA = 284,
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
pub const HIGH_MATCHING: std::ops::RangeInclusive<u32> = 104..=305;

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

/// The names and the descriptions of the link types by their `DLT_` value,
/// `dlt_choices[]` in pcap.c of libpcap, with the values for Linux. maint/dlt_names.py writes
/// the table, and a test compares it with the sources.
pub const DLT_NAMES: &[(u32, &str, &str)] = &[
    (0, "NULL", "BSD loopback"),
    (1, "EN10MB", "Ethernet"),
    (2, "EN3MB", "experimental Ethernet (3Mb/s)"),
    (3, "AX25", "AX.25 layer 2"),
    (4, "PRONET", "Proteon ProNET Token Ring"),
    (5, "CHAOS", "MIT Chaosnet"),
    (6, "IEEE802", "802.5 Token Ring"),
    (7, "ARCNET", "BSD ARCnet"),
    (8, "SLIP", "Serial Line IP"),
    (9, "PPP", "Point-to-Point Protocol"),
    (10, "FDDI", "Fiber Distributed Data Interface"),
    (32, "REDBACK_SMARTEDGE", "Redback SmartEdge 400/800"),
    (11, "ATM_RFC1483", "RFC 1483 LLC-encapsulated ATM"),
    (12, "RAW", "Raw IPv4/IPv6"),
    (15, "SLIP_BSDOS", "BSD/OS Serial Line IP"),
    (16, "PPP_BSDOS", "BSD/OS Point-to-Point Protocol"),
    (19, "ATM_CLIP", "Linux Classical IP over ATM"),
    (50, "PPP_SERIAL", "Point-to-Point Protocol over serial"),
    (51, "PPP_ETHER", "PPPoE session packets"),
    (99, "SYMANTEC_FIREWALL", "Symantec Firewall"),
    (104, "C_HDLC", "Cisco HDLC"),
    (105, "IEEE802_11", "802.11"),
    (107, "FRELAY", "Frame Relay"),
    (108, "LOOP", "OpenBSD loopback"),
    (109, "ENC", "OpenBSD encapsulated IP"),
    (113, "LINUX_SLL", "Linux cooked v1"),
    (114, "LTALK", "LocalTalk"),
    (117, "PFLOG", "OpenBSD pflog file"),
    (246, "PFSYNC", "Packet filter state syncing"),
    (119, "PRISM_HEADER", "802.11 plus Prism header"),
    (122, "IP_OVER_FC", "RFC 2625 IP-over-Fibre Channel"),
    (123, "SUNATM", "Sun raw ATM"),
    (127, "IEEE802_11_RADIO", "802.11 plus radiotap header"),
    (129, "ARCNET_LINUX", "Linux ARCnet"),
    (130, "JUNIPER_MLPPP", "Juniper Multi-Link PPP"),
    (131, "JUNIPER_MLFR", "Juniper Multi-Link Frame Relay"),
    (132, "JUNIPER_ES", "Juniper Encryption Services PIC"),
    (133, "JUNIPER_GGSN", "Juniper GGSN PIC"),
    (134, "JUNIPER_MFR", "Juniper FRF.16 Frame Relay"),
    (135, "JUNIPER_ATM2", "Juniper ATM2 PIC"),
    (136, "JUNIPER_SERVICES", "Juniper Advanced Services PIC"),
    (137, "JUNIPER_ATM1", "Juniper ATM1 PIC"),
    (138, "APPLE_IP_OVER_IEEE1394", "Apple IP-over-IEEE 1394"),
    (139, "MTP2_WITH_PHDR", "SS7 MTP2 with Pseudo-header"),
    (140, "MTP2", "SS7 MTP2"),
    (141, "MTP3", "SS7 MTP3"),
    (142, "SCCP", "SS7 SCCP"),
    (143, "DOCSIS", "DOCSIS"),
    (144, "LINUX_IRDA", "Linux IrDA"),
    (
        163,
        "IEEE802_11_RADIO_AVS",
        "802.11 plus AVS radio information header",
    ),
    (164, "JUNIPER_MONITOR", "Juniper Passive Monitor PIC"),
    (165, "BACNET_MS_TP", "BACnet MS/TP"),
    (166, "PPP_PPPD", "PPP for pppd, with direction flag"),
    (167, "JUNIPER_PPPOE", "Juniper PPPoE"),
    (168, "JUNIPER_PPPOE_ATM", "Juniper PPPoE/ATM"),
    (169, "GPRS_LLC", "GPRS LLC"),
    (170, "GPF_T", "GPF-T"),
    (171, "GPF_F", "GPF-F"),
    (174, "JUNIPER_PIC_PEER", "Juniper PIC Peer"),
    (175, "ERF_ETH", "Ethernet with Endace ERF header"),
    (176, "ERF_POS", "Packet-over-SONET with Endace ERF header"),
    (177, "LINUX_LAPD", "Linux vISDN LAPD"),
    (178, "JUNIPER_ETHER", "Juniper Ethernet"),
    (179, "JUNIPER_PPP", "Juniper PPP"),
    (180, "JUNIPER_FRELAY", "Juniper Frame Relay"),
    (181, "JUNIPER_CHDLC", "Juniper C-HDLC"),
    (182, "MFR", "FRF.16 Frame Relay"),
    (183, "JUNIPER_VP", "Juniper Voice PIC"),
    (184, "A429", "Arinc 429"),
    (185, "A653_ICM", "Arinc 653 Interpartition Communication"),
    (186, "USB_FREEBSD", "USB with FreeBSD header"),
    (
        187,
        "BLUETOOTH_HCI_H4",
        "Bluetooth HCI UART transport layer",
    ),
    (
        188,
        "IEEE802_16_MAC_CPS",
        "IEEE 802.16 MAC Common Part Sublayer",
    ),
    (189, "USB_LINUX", "USB with Linux header"),
    (190, "CAN20B", "Controller Area Network (CAN) v. 2.0B"),
    (
        191,
        "IEEE802_15_4_LINUX",
        "IEEE 802.15.4 with Linux padding",
    ),
    (192, "PPI", "Per-Packet Information"),
    (
        193,
        "IEEE802_16_MAC_CPS_RADIO",
        "IEEE 802.16 MAC Common Part Sublayer plus radiotap header",
    ),
    (194, "JUNIPER_ISM", "Juniper Integrated Service Module"),
    (195, "IEEE802_15_4", "IEEE 802.15.4 with FCS"),
    (196, "SITA", "SITA pseudo-header"),
    (197, "ERF", "Endace ERF header"),
    (198, "RAIF1", "Ethernet with u10 Networks pseudo-header"),
    (199, "IPMB_KONTRON", "IPMB with Kontron pseudo-header"),
    (200, "JUNIPER_ST", "Juniper Secure Tunnel"),
    (
        201,
        "BLUETOOTH_HCI_H4_WITH_PHDR",
        "Bluetooth HCI UART transport layer plus pseudo-header",
    ),
    (202, "AX25_KISS", "AX.25 with KISS header"),
    (
        209,
        "I2C_LINUX",
        "I2C with Linux/Pigeon Point pseudo-header",
    ),
    (
        215,
        "IEEE802_15_4_NONASK_PHY",
        "IEEE 802.15.4 with non-ASK PHY data",
    ),
    (219, "MPLS", "MPLS with label as link-layer header"),
    (216, "LINUX_EVDEV", "Linux evdev events"),
    (220, "USB_LINUX_MMAPPED", "USB with padded Linux header"),
    (221, "DECT", "DECT"),
    (222, "AOS", "AOS Space Data Link protocol"),
    (223, "WIHART", "WirelessHART"),
    (224, "FC_2", "Fibre Channel FC-2"),
    (
        225,
        "FC_2_WITH_FRAME_DELIMS",
        "Fibre Channel FC-2 with frame delimiters",
    ),
    (226, "IPNET", "Solaris ipnet"),
    (227, "CAN_SOCKETCAN", "CAN-bus with SocketCAN headers"),
    (228, "IPV4", "Raw IPv4"),
    (229, "IPV6", "Raw IPv6"),
    (230, "IEEE802_15_4_NOFCS", "IEEE 802.15.4 without FCS"),
    (231, "DBUS", "D-Bus"),
    (232, "JUNIPER_VS", "Juniper Virtual Server"),
    (233, "JUNIPER_SRX_E2E", "Juniper SRX E2E"),
    (234, "JUNIPER_FIBRECHANNEL", "Juniper Fibre Channel"),
    (235, "DVB_CI", "DVB-CI"),
    (236, "MUX27010", "MUX27010"),
    (237, "STANAG_5066_D_PDU", "STANAG 5066 D_PDUs"),
    (238, "JUNIPER_ATM_CEMIC", "Juniper ATM CEMIC"),
    (239, "NFLOG", "Linux netfilter log messages"),
    (
        240,
        "NETANALYZER",
        "Ethernet with Hilscher netANALYZER pseudo-header",
    ),
    (
        241,
        "NETANALYZER_TRANSPARENT",
        "Ethernet with Hilscher netANALYZER pseudo-header and with preamble and SFD",
    ),
    (242, "IPOIB", "RFC 4391 IP-over-InfiniBand"),
    (243, "MPEG_2_TS", "MPEG-2 transport stream"),
    (244, "NG40", "ng40 protocol tester Iub/Iur"),
    (245, "NFC_LLCP", "NFC LLCP PDUs with pseudo-header"),
    (247, "INFINIBAND", "InfiniBand"),
    (248, "SCTP", "SCTP"),
    (249, "USBPCAP", "USB with USBPcap header"),
    (
        250,
        "RTAC_SERIAL",
        "Schweitzer Engineering Laboratories RTAC packets",
    ),
    (251, "BLUETOOTH_LE_LL", "Bluetooth Low Energy air interface"),
    (253, "NETLINK", "Linux netlink"),
    (254, "BLUETOOTH_LINUX_MONITOR", "Bluetooth Linux Monitor"),
    (
        255,
        "BLUETOOTH_BREDR_BB",
        "Bluetooth Basic Rate/Enhanced Data Rate baseband packets",
    ),
    (
        256,
        "BLUETOOTH_LE_LL_WITH_PHDR",
        "Bluetooth Low Energy air interface with pseudo-header",
    ),
    (257, "PROFIBUS_DL", "PROFIBUS data link layer"),
    (258, "PKTAP", "Apple PKTAP"),
    (259, "EPON", "Ethernet with 802.3 Clause 65 EPON preamble"),
    (260, "IPMI_HPM_2", "IPMI trace packets"),
    (261, "ZWAVE_R1_R2", "Z-Wave RF profile R1 and R2 packets"),
    (262, "ZWAVE_R3", "Z-Wave RF profile R3 packets"),
    (
        263,
        "WATTSTOPPER_DLM",
        "WattStopper Digital Lighting Management (DLM) and Legrand Nitoo Open protocol",
    ),
    (264, "ISO_14443", "ISO 14443 messages"),
    (265, "RDS", "IEC 62106 Radio Data System groups"),
    (266, "USB_DARWIN", "USB with Darwin header"),
    (267, "OPENFLOW", "OpenBSD OpenFlow"),
    (268, "SDLC", "IBM SDLC frames"),
    (269, "TI_LLN_SNIFFER", "TI LLN sniffer frames"),
    (271, "VSOCK", "Linux vsock"),
    (
        272,
        "NORDIC_BLE",
        "Nordic Semiconductor Bluetooth LE sniffer frames",
    ),
    (
        273,
        "DOCSIS31_XRA31",
        "Excentis XRA-31 DOCSIS 3.1 RF sniffer frames",
    ),
    (274, "ETHERNET_MPACKET", "802.3br mPackets"),
    (
        275,
        "DISPLAYPORT_AUX",
        "DisplayPort AUX channel monitoring data",
    ),
    (276, "LINUX_SLL2", "Linux cooked v2"),
    (278, "OPENVIZSLA", "OpenVizsla USB"),
    (
        279,
        "EBHSCR",
        "Elektrobit High Speed Capture and Replay (EBHSCR)",
    ),
    (280, "VPP_DISPATCH", "VPP graph dispatch tracer"),
    (281, "DSA_TAG_BRCM", "Broadcom infix DSA tag"),
    (282, "DSA_TAG_BRCM_PREPEND", "Broadcom prefix DSA tag"),
    (283, "IEEE802_15_4_TAP", "IEEE 802.15.4 with pseudo-header"),
    (284, "DSA_TAG_DSA", "Marvell infix 4-octet DSA tag"),
    (285, "DSA_TAG_EDSA", "Marvell infix 8-octet DSA tag"),
    (286, "ELEE", "ELEE lawful intercept packets"),
    (
        287,
        "Z_WAVE_SERIAL",
        "Z-Wave serial frames between host and chip",
    ),
    (
        288,
        "USB_2_0",
        "USB 2.0/1.1/1.0 as transmitted over the cable",
    ),
    (289, "ATSC_ALP", "ATSC Link-Layer Protocol packets"),
    (290, "ETW", "Event Tracing for Windows messages"),
    (
        291,
        "NETANALYZER_NG",
        "Hilscher netANALYZER NG pseudo-footer",
    ),
    (292, "ZBOSS_NCP", "ZBOSS NCP protocol with pseudo-header"),
    (
        293,
        "USB_2_0_LOW_SPEED",
        "Low-Speed USB 2.0/1.1/1.0 as transmitted over the cable",
    ),
    (
        294,
        "USB_2_0_FULL_SPEED",
        "Full-Speed USB 2.0/1.1/1.0 as transmitted over the cable",
    ),
    (
        295,
        "USB_2_0_HIGH_SPEED",
        "High-Speed USB 2.0 as transmitted over the cable",
    ),
    (296, "AUERSWALD_LOG", "Auerswald Logger Protocol"),
    (
        297,
        "ZWAVE_TAP",
        "Z-Wave packets with a TAP meta-data header",
    ),
    (
        298,
        "SILABS_DEBUG_CHANNEL",
        "Silicon Labs debug channel protocol",
    ),
    (
        299,
        "FIRA_UCI",
        "Ultra-wideband controller interface protocol",
    ),
    (300, "MDB", "Multi-Drop Bus"),
    (301, "DECT_NR", "DECT New Radio"),
    (147, "USER0", "Private use 0"),
    (148, "USER1", "Private use 1"),
    (149, "USER2", "Private use 2"),
    (150, "USER3", "Private use 3"),
    (151, "USER4", "Private use 4"),
    (152, "USER5", "Private use 5"),
    (153, "USER6", "Private use 6"),
    (154, "USER7", "Private use 7"),
    (155, "USER8", "Private use 8"),
    (156, "USER9", "Private use 9"),
    (157, "USER10", "Private use 10"),
    (158, "USER11", "Private use 11"),
    (159, "USER12", "Private use 12"),
    (160, "USER13", "Private use 13"),
    (161, "USER14", "Private use 14"),
    (162, "USER15", "Private use 15"),
    (302, "EDK2_MM", "EDK II MM request serialization protocol"),
    (
        303,
        "DEBUG_ONLY",
        "unstructured data for manual debugging only",
    ),
    (304, "DECT_NR_TAP", "DECT-2020 New Radio TAP"),
    (305, "ETW2", "Event Tracing for Windows messages v2"),
];

/// The name of a link type without `DLT_`, or None for a value that
/// libpcap does not know. pcap.c, pcap_datalink_val_to_name.
pub fn pcap_datalink_val_to_name(dlt: u32) -> Option<&'static str> {
    DLT_NAMES.iter().find(|row| row.0 == dlt).map(|row| row.1)
}

/// The description of a link type. pcap.c,
/// pcap_datalink_val_to_description.
pub fn pcap_datalink_val_to_description(dlt: u32) -> Option<&'static str> {
    DLT_NAMES.iter().find(|row| row.0 == dlt).map(|row| row.2)
}

/// The description of a link type, or `DLT` and the number for a value
/// that libpcap does not know. pcap.c,
/// pcap_datalink_val_to_description_or_dlt.
pub fn pcap_datalink_val_to_description_or_dlt(dlt: u32) -> String {
    match DLT_NAMES.iter().find(|row| row.0 == dlt) {
        Some(row) => row.2.to_owned(),
        // The C code prints the value as an int.
        None => format!("DLT {}", dlt as i32),
    }
}

/// The name and the description of a link type, for the errors of the code
/// generator. gencode.c, pcapint_datalink_val_to_string.
pub fn pcapint_datalink_val_to_string(dlt: u32) -> String {
    match DLT_NAMES.iter().find(|row| row.0 == dlt) {
        Some(row) => format!("DLT_{} ({})", row.1, row.2),
        None => pcap_datalink_val_to_description_or_dlt(dlt),
    }
}

/// The link type of a name without `DLT_`, ignoring the case. pcap.c,
/// pcap_datalink_name_to_val.
pub fn pcap_datalink_name_to_val(name: &str) -> Option<u32> {
    DLT_NAMES
        .iter()
        .find(|row| row.1.eq_ignore_ascii_case(name))
        .map(|row| row.0)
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
        for same in [0, 1, 10, 32, 50, 51, 99, 104, 113, 246, 258, 276, 303, 305] {
            assert_eq!(dlt_to_linktype(same), Some(same), "{same}");
        }
        assert_eq!(dlt_to_linktype(DLT_ATM_RFC1483), Some(100));
        assert_eq!(dlt_to_linktype(DLT_RAW), Some(101));
        assert_eq!(dlt_to_linktype(DLT_SLIP_BSDOS), Some(102));
        assert_eq!(dlt_to_linktype(DLT_PPP_BSDOS), Some(103));
        assert_eq!(dlt_to_linktype(DLT_ATM_CLIP), Some(106));
        for none in [13, 14, 17, 18, 20, 31, 100, 101, 103, 306, 0xffff] {
            assert_eq!(dlt_to_linktype(none), None, "{none}");
        }
        // Every type that a file can name reads and writes back unchanged.
        for linktype in (0..=10).chain(100..=305) {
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
        let rows: Vec<(u32, &str, &str)> = table
            .split("DLT_CHOICE(")
            .skip(1)
            .map(|row| {
                let (name, rest) = row.split_once(',').expect("name");
                let description = rest.split('"').nth(1).expect("description");
                (resolve(&format!("DLT_{name}")), name, description)
            })
            .collect();
        assert_eq!(rows, DLT_NAMES);
        // The last definition in dlt.h is the one for Linux.
        for &(name, value) in DLT_CONSTANTS {
            let short = name.trim_start_matches("DLT_");
            match DLT_NAMES.iter().find(|row| row.1 == short) {
                Some(&(listed, _, _)) => assert_eq!(value, listed, "{name}"),
                None => assert_eq!(value, resolve(name), "{name}"),
            }
        }
        assert_eq!(pcap_datalink_val_to_name(DLT_EN10MB), Some("EN10MB"));
        assert_eq!(pcap_datalink_val_to_name(0xffff), None);
        assert_eq!(
            pcap_datalink_val_to_description_or_dlt(DLT_EN10MB),
            "Ethernet"
        );
        assert_eq!(pcap_datalink_val_to_description_or_dlt(0xffff), "DLT 65535");
        assert_eq!(pcap_datalink_val_to_description_or_dlt(u32::MAX), "DLT -1");
    }
}
