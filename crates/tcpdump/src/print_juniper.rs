//     NetBSD: print-juniper.c,v 1.2 2007/07/24 11:53:45 drochner Exp
//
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

//! The headers that Juniper routers put in front of captured packets, one
//! printer per link-layer type. print-juniper.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::ethertype::ETHERTYPE_LEN;
use crate::extract::{
    after, get_be_u16, get_be_u24, get_be_u32, get_le_u16, get_le_u32, get_u8, tcheck_len_longjmp,
};
use crate::llc::{LLC_UI, LLCSAP_ISONS};
use crate::netdissect::{
    Cmp, Invalid, Netdissect, PrintResult, Stop, Truncated, nd_icheckmsg_u, nd_print,
};
use crate::nlpid::{NLPID_IP, NLPID_IP6, NLPID_Q933};
use crate::pcap::PacketHeader;
use crate::ppp::{
    PPP_ADDRESS, PPP_CHAP, PPP_CONTROL, PPP_IP, PPP_IPCP, PPP_IPV6, PPP_IPV6CP, PPP_LCP, PPP_ML,
    PPP_MPLS_MCAST, PPP_MPLS_UCAST, PPP_MPLSCP, PPP_OSI, PPP_OSICP, PPP_PAP,
};
use crate::print_atm::{ATM_OAM_NOHEC, oam_print};
use crate::print_chdlc::chdlc_print;
use crate::print_ether::{ether_print, ethertype_print};
use crate::print_fr::{fr_print, mfr_print};
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_isoclns::isoclns_print;
use crate::print_llc::llc_print;
use crate::print_mpls::mpls_print;
use crate::print_ppp::ppp_print;
use crate::util_print::{bittok2str_or, nd_print_invalid, tok2str};

// The link-layer types of the printers, after pcap/dlt.h of libpcap.
const DLT_JUNIPER_MLPPP: u32 = 130;
const DLT_JUNIPER_MLFR: u32 = 131;
const DLT_JUNIPER_ES: u32 = 132;
const DLT_JUNIPER_GGSN: u32 = 133;
const DLT_JUNIPER_MFR: u32 = 134;
const DLT_JUNIPER_ATM2: u32 = 135;
const DLT_JUNIPER_SERVICES: u32 = 136;
const DLT_JUNIPER_ATM1: u32 = 137;
const DLT_JUNIPER_MONITOR: u32 = 164;
const DLT_JUNIPER_PPPOE: u32 = 167;
const DLT_JUNIPER_PPPOE_ATM: u32 = 168;
const DLT_JUNIPER_ETHER: u32 = 178;
const DLT_JUNIPER_PPP: u32 = 179;
const DLT_JUNIPER_FRELAY: u32 = 180;
const DLT_JUNIPER_CHDLC: u32 = 181;

// The direction and the flags in the fourth byte of the header.
const JUNIPER_BPF_OUT: u8 = 0;
const JUNIPER_BPF_IN: u8 = 1;
const JUNIPER_BPF_PKT_IN: u8 = 0x1;
const JUNIPER_BPF_NO_L2: u8 = 0x2;
const JUNIPER_BPF_IIF: u8 = 0x4;
const JUNIPER_BPF_FILTER: u8 = 0x40;
const JUNIPER_BPF_EXT: u8 = 0x80;
/// "MGC" in the first three bytes.
const JUNIPER_MGC_NUMBER: u32 = 0x4d4743;

// The cookie of the link services PIC.
const JUNIPER_LSQ_COOKIE_RE: u8 = 1 << 3;
const JUNIPER_LSQ_COOKIE_DIR: u8 = 1 << 2;
const JUNIPER_LSQ_L3_PROTO_MASK: u16 = 0x17 << 4;
const JUNIPER_LSQ_L3_PROTO_IPV4: u16 = 0;
const JUNIPER_LSQ_L3_PROTO_IPV6: u16 = 1 << 4;
const JUNIPER_LSQ_L3_PROTO_MPLS: u16 = 2 << 4;
const JUNIPER_LSQ_L3_PROTO_ISO: u16 = 3 << 4;
const AS_PIC_COOKIE_LEN: u8 = 8;

// The types of the IPsec header of the ES PIC.
const JUNIPER_IPSEC_O_ESP_ENCRYPT_ESP_AUTHEN_TYPE: u8 = 1;
const JUNIPER_IPSEC_O_ESP_ENCRYPT_AH_AUTHEN_TYPE: u8 = 2;
const JUNIPER_IPSEC_O_ESP_AUTHENTICATION_TYPE: u8 = 3;
const JUNIPER_IPSEC_O_AH_AUTHENTICATION_TYPE: u8 = 4;
const JUNIPER_IPSEC_O_ESP_ENCRYPTION_TYPE: u8 = 5;

// The TLVs of the extensions, an enum of the original.
const JUNIPER_EXT_TLV_IFD_IDX: u8 = 1;
const JUNIPER_EXT_TLV_IFD_NAME: u8 = 2;
const JUNIPER_EXT_TLV_IFD_MEDIATYPE: u8 = 3;
const JUNIPER_EXT_TLV_IFL_IDX: u8 = 4;
const JUNIPER_EXT_TLV_IFL_UNIT: u8 = 5;
const JUNIPER_EXT_TLV_IFL_ENCAPS: u8 = 6;
const JUNIPER_EXT_TLV_TTP_IFD_MEDIATYPE: u8 = 7;
const JUNIPER_EXT_TLV_TTP_IFL_ENCAPS: u8 = 8;
const JUNIPER_EXT_TLV_OVERHEAD: u32 = 2;

const LS_COOKIE_ID: u8 = 0x54;
const AS_COOKIE_ID: u8 = 0x47;
const ATM2_PKT_TYPE_MASK: u8 = 0x70;
const ATM2_GAP_COUNT_MASK: u32 = 0x3F;

// The protocols of the GGSN header.
const JUNIPER_PROTO_NULL: u8 = 1;
const JUNIPER_PROTO_IPV4: u8 = 2;
const JUNIPER_PROTO_IPV6: u8 = 6;

/// The bundle bits of an MFR child link.
const MFR_BE_MASK: u8 = 0xc0;

// The protocols after an MFR or MLFR cookie.
const OSI_SAPS: u16 = u16::from_be_bytes([LLCSAP_ISONS, LLCSAP_ISONS]);
const UI_Q933: u16 = LLC_UI << 8 | NLPID_Q933 as u16;
const UI_IP: u16 = LLC_UI << 8 | NLPID_IP as u16;
const UI_IP6: u16 = LLC_UI << 8 | NLPID_IP6 as u16;

/// print-juniper.c, juniper_ipsec_type_values.
const JUNIPER_IPSEC_TYPE_VALUES: &[(u8, &str)] = &[
    (JUNIPER_IPSEC_O_ESP_ENCRYPT_ESP_AUTHEN_TYPE, "ESP ENCR-AUTH"),
    (
        JUNIPER_IPSEC_O_ESP_ENCRYPT_AH_AUTHEN_TYPE,
        "ESP ENCR-AH AUTH",
    ),
    (JUNIPER_IPSEC_O_ESP_AUTHENTICATION_TYPE, "ESP AUTH"),
    (JUNIPER_IPSEC_O_AH_AUTHENTICATION_TYPE, "AH AUTH"),
    (JUNIPER_IPSEC_O_ESP_ENCRYPTION_TYPE, "ESP ENCR"),
];

/// print-juniper.c, juniper_direction_values.
const JUNIPER_DIRECTION_VALUES: &[(u8, &str)] = &[(JUNIPER_BPF_IN, "In"), (JUNIPER_BPF_OUT, "Out")];

/// print-juniper.c, jnx_ext_tlv_values.
const JNX_EXT_TLV_VALUES: &[(u8, &str)] = &[
    (JUNIPER_EXT_TLV_IFD_IDX, "Device Interface Index"),
    (JUNIPER_EXT_TLV_IFD_NAME, "Device Interface Name"),
    (JUNIPER_EXT_TLV_IFD_MEDIATYPE, "Device Media Type"),
    (JUNIPER_EXT_TLV_IFL_IDX, "Logical Interface Index"),
    (JUNIPER_EXT_TLV_IFL_UNIT, "Logical Unit Number"),
    (
        JUNIPER_EXT_TLV_IFL_ENCAPS,
        "Logical Interface Encapsulation",
    ),
    (
        JUNIPER_EXT_TLV_TTP_IFD_MEDIATYPE,
        "TTP derived Device Media Type",
    ),
    (
        JUNIPER_EXT_TLV_TTP_IFL_ENCAPS,
        "TTP derived Logical Interface Encapsulation",
    ),
];

/// print-juniper.c, jnx_flag_values.
const JNX_FLAG_VALUES: &[(u8, &str)] = &[
    (JUNIPER_BPF_EXT, "Ext"),
    (JUNIPER_BPF_FILTER, "Filter"),
    (JUNIPER_BPF_IIF, "IIF"),
    (JUNIPER_BPF_NO_L2, "no-L2"),
    (JUNIPER_BPF_PKT_IN, "In"),
];

/// print-juniper.c, juniper_protocol_values.
const JUNIPER_PROTOCOL_VALUES: &[(u8, &str)] = &[
    (JUNIPER_PROTO_NULL, "Null"),
    (JUNIPER_PROTO_IPV4, "IPv4"),
    (JUNIPER_PROTO_IPV6, "IPv6"),
];

/// The PIC types with a cookie, its length and the name of the PIC.
/// print-juniper.c, juniper_cookie_table.
const JUNIPER_COOKIE_TABLE: &[(u32, u8, &str)] = &[
    (DLT_JUNIPER_ATM1, 4, "ATM1"),
    (DLT_JUNIPER_ATM2, 8, "ATM2"),
    (DLT_JUNIPER_MLPPP, 2, "MLPPP"),
    (DLT_JUNIPER_MLFR, 2, "MLFR"),
    (DLT_JUNIPER_MFR, 4, "MFR"),
    (DLT_JUNIPER_PPPOE, 0, "PPPoE"),
    (DLT_JUNIPER_PPPOE_ATM, 0, "PPPoE ATM"),
    (DLT_JUNIPER_GGSN, 8, "GGSN"),
    (DLT_JUNIPER_MONITOR, 8, "MONITOR"),
    (DLT_JUNIPER_SERVICES, 8, "AS"),
    (DLT_JUNIPER_ES, 0, "ES"),
];

/// print-juniper.c, juniper_ifmt_values.
const JUNIPER_IFMT_VALUES: &[(u32, &str)] = &[
    (1, "Ethernet"),
    (2, "FDDI"),
    (3, "Token-Ring"),
    (4, "PPP"),
    (57, "PPP-Subordinate"),
    (5, "Frame-Relay"),
    (6, "Cisco-HDLC"),
    (7, "SMDS-DXI"),
    (8, "ATM-PVC"),
    (9, "PPP-CCC"),
    (10, "Frame-Relay-CCC"),
    (48, "Extended FR-CCC"),
    (11, "IP-over-IP"),
    (12, "GRE"),
    (13, "PIM-Encapsulator"),
    (14, "PIM-Decapsulator"),
    (15, "Cisco-HDLC-CCC"),
    (16, "VLAN-CCC"),
    (32, "Extended-VLAN-CCC"),
    (17, "Multilink-PPP"),
    (18, "Multilink-FR"),
    (39, "Multilink-FR-UNI-NNI"),
    (19, "Multilink"),
    (40, "LinkService"),
    (20, "LSI"),
    (22, "ATM-CCC-Cell-Relay"),
    (23, "IPSEC-over-IP"),
    (24, "GGSN"),
    (27, "PPP-TCC"),
    (28, "Frame-Relay-TCC"),
    (49, "Extended FR-TCC"),
    (29, "Cisco-HDLC-TCC"),
    (30, "Ethernet-CCC"),
    (31, "VPN-Loopback-tunnel"),
    (33, "Ethernet-over-ATM"),
    (46, "Ethernet-VPLS-over-ATM"),
    (34, "Monitor"),
    (35, "Ethernet-TCC"),
    (36, "VLAN-TCC"),
    (37, "Extended-VLAN-TCC"),
    (38, "Controller"),
    (41, "VPLS"),
    (42, "VLAN-VPLS"),
    (43, "Extended-VLAN-VPLS"),
    (44, "Logical-tunnel"),
    (45, "General-Services"),
    (56, "PPPoE"),
    (52, "Flexible-Ethernet-Services"),
    (50, "Flexible-FrameRelay"),
    (53, "Flow-collection"),
    (60, "PIC Peer"),
    (59, "Dynamic-Flow-Capture"),
];

/// print-juniper.c, juniper_ifle_values.
const JUNIPER_IFLE_VALUES: &[(u32, &str)] = &[
    (59, "Aggregator"),
    (9, "CCC over ATM"),
    (32, "ATM CCC Cell Relay"),
    (26, "CISCO compatible NLPID"),
    (56, "Ethernet over ATM CCC"),
    (41, "Ethernet over ATM LLC"),
    (53, "Ethernet VPLS over ATM LLC"),
    (5, "ATM LLC"),
    (55, "MLPPP over ATM LLC"),
    (3, "ATM NLPID"),
    (61, "PPPoE over ATM LLC"),
    (8, "PPP over FUNI"),
    (7, "PPP over ATM LLC"),
    (6, "PPP over ATM VCMUX"),
    (2, "ATM SNAP"),
    (43, "ATM SNAP TCC"),
    (35, "ATM VCMUX TCC"),
    (4, "ATM VCMUX"),
    (18, "C-HDLC"),
    (25, "C-HDLC CCC"),
    (65, "C-HDLC via dialer"),
    (38, "C-HDLC TCC"),
    (58, "Collector"),
    (33, "Crypto"),
    (14, "Ethernet"),
    (39, "Ethernet CCC"),
    (51, "Extended VLAN VPLS"),
    (62, "PPPoE over Ethernet"),
    (45, "Ethernet TCC"),
    (50, "VLAN VPLS"),
    (49, "VPLS"),
    (42, "Extended VLAN CCC"),
    (47, "Extended VLAN TCC"),
    (13, "FR CCC"),
    (10, "FR NLPID"),
    (54, "FR CCC"),
    (12, "FR PPP"),
    (11, "FR SNAP"),
    (36, "FR TCC"),
    (34, "GGSN"),
    (22, "GRE NULL"),
    (23, "PPP over GRE"),
    (20, "IPIP"),
    (60, "LAPD"),
    (30, "LSI Null"),
    (57, "LT VLAN"),
    (48, "MFR"),
    (29, "MLFR"),
    (28, "MLPPP"),
    (44, "Monitor"),
    (24, "PIMd"),
    (21, "PIM Null"),
    (17, "PPP"),
    (63, "PPPoE"),
    (19, "PPP CCC"),
    (64, ""),
    (37, "PPP TCC"),
    (52, "General Services"),
    (27, "VLAN CCC"),
    (46, "VLAN TCC"),
    (40, "VT"),
];

/// What the Juniper header says about the packet. print-juniper.c, struct
/// juniper_l2info_t.
#[derive(Default)]
struct L2info {
    length: u32,
    caplen: u32,
    pictype: u32,
    direction: u8,
    header_len: u32,
    cookie_len: u8,
    cookie_type: u8,
    cookie: [u8; 8],
    bundle: u32,
    proto: u16,
    flags: u8,
}

impl L2info {
    /// The first two bytes of the cookie.
    fn cookie_u16(&self) -> u16 {
        u16::from_be_bytes([self.cookie[0], self.cookie[1]])
    }

    /// The first four bytes of the cookie.
    fn cookie_u32(&self) -> u32 {
        u32::from_be_bytes([
            self.cookie[0],
            self.cookie[1],
            self.cookie[2],
            self.cookie[3],
        ])
    }

    /// The bundle and the protocol in the cookie of the AS PIC.
    fn as_cookie(&mut self) {
        self.bundle = u32::from(u16::from_be_bytes([self.cookie[6], self.cookie[7]]) >> 3) & 0xfff;
        self.proto = u16::from(self.cookie[5]) & JUNIPER_LSQ_L3_PROTO_MASK;
    }

    /// Moves the start of the payload `len` bytes on.
    fn skip(&mut self, len: u32) {
        self.header_len += len;
        self.length = self.length.wrapping_sub(len);
        self.caplen = self.caplen.wrapping_sub(len);
    }
}

/// The start of every printer. Parses the header of `pictype` and returns
/// what it says, or `None` when the printer ends there.
fn start(
    ndo: &mut Netdissect,
    h: &PacketHeader,
    p: &[u8],
    protocol: &'static str,
    pictype: u32,
) -> Result<Option<L2info>, Stop> {
    ndo.protocol = protocol;
    let mut l2info = L2info {
        pictype,
        ..L2info::default()
    };
    if !juniper_parse_header(ndo, p, h, &mut l2info)? {
        done(ndo, &l2info);
        return Ok(None);
    }
    Ok(Some(l2info))
}

/// The end of every printer, which counts the header as link-layer header.
fn done(ndo: &mut Netdissect, l2info: &L2info) {
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(l2info.header_len);
}

/// The payload after the header.
fn payload<'a>(p: &'a [u8], l2info: &L2info) -> &'a [u8] {
    after(p, l2info.header_len as usize)
}

/// The payload with `before` bytes of the header in front of it, for the
/// printers that want to see the end of the cookie.
fn with_header<'a>(p: &'a [u8], l2info: &L2info, before: usize) -> &'a [u8] {
    after(p, (l2info.header_len as usize).saturating_sub(before))
}

/// The printer for `DLT_JUNIPER_GGSN`. print-juniper.c,
/// juniper_ggsn_if_print.
pub fn juniper_ggsn_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_ggsn", DLT_JUNIPER_GGSN)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    // The GGSN header is the cookie, with the protocol in its third byte
    // and the VLAN in the fifth and sixth.
    let proto = l2info.cookie[2];
    if ndo.eflag != 0 {
        let name = tok2str(JUNIPER_PROTOCOL_VALUES, proto).unwrap_or("Unknown");
        let vlan = u16::from_be_bytes([l2info.cookie[4], l2info.cookie[5]]);
        nd_print!(ndo, "proto {name} ({proto}), vlan {vlan}: ")?;
    }
    match proto {
        JUNIPER_PROTO_IPV4 => ip_print(ndo, p, l2info.length)?,
        JUNIPER_PROTO_IPV6 => ip6_print(ndo, p, l2info.length)?,
        _ if ndo.eflag == 0 => nd_print!(ndo, "unknown GGSN proto ({proto})")?,
        _ => {}
    }
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_ES`, IPsec packets of the ES PIC.
/// print-juniper.c, juniper_es_if_print.
pub fn juniper_es_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(mut l2info) = start(ndo, h, p, "juniper_es", DLT_JUNIPER_ES)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    // struct juniper_ipsec_header, 16 bytes.
    tcheck_len_longjmp(p, 0, 16)?;
    let es_type = get_u8(p, 3)?;
    let (rewrite_len, es_type_bundle) = match es_type {
        JUNIPER_IPSEC_O_ESP_ENCRYPT_ESP_AUTHEN_TYPE
        | JUNIPER_IPSEC_O_ESP_ENCRYPT_AH_AUTHEN_TYPE => (0, true),
        JUNIPER_IPSEC_O_ESP_AUTHENTICATION_TYPE
        | JUNIPER_IPSEC_O_AH_AUTHENTICATION_TYPE
        | JUNIPER_IPSEC_O_ESP_ENCRYPTION_TYPE => (16, false),
        _ => {
            let length = l2info.length;
            nd_print!(ndo, "ES Invalid type {es_type}, length {length}")?;
            done(ndo, &l2info);
            return Ok(());
        }
    };
    l2info.length = l2info.length.wrapping_sub(rewrite_len);
    if ndo.eflag != 0 {
        let sa_index = get_be_u16(p, 0)?;
        let ttl = get_u8(p, 2)?;
        let name = tok2str(JUNIPER_IPSEC_TYPE_VALUES, es_type).unwrap_or("Unknown");
        let length = l2info.length;
        nd_print!(
            ndo,
            "ES SA, index {sa_index}, ttl {ttl} type {name} ({es_type}), "
        )?;
        if !es_type_bundle {
            let spi = get_be_u32(p, 4)?;
            let src = get_ipaddr_string(ndo, p, 8)?;
            let dst = get_ipaddr_string(ndo, p, 12)?;
            nd_print!(ndo, "spi {spi}, Tunnel {src} > {dst}, ")?;
        }
        nd_print!(ndo, "length {length}\n")?;
    }
    ip_print(ndo, after(p, rewrite_len as usize), l2info.length)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_MONITOR`. print-juniper.c,
/// juniper_monitor_if_print.
pub fn juniper_monitor_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_monitor", DLT_JUNIPER_MONITOR)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    // struct juniper_monitor_header, 8 bytes.
    tcheck_len_longjmp(p, 0, 8)?;
    if ndo.eflag != 0 {
        let service_id = get_be_u32(p, 4)?;
        let iif = get_be_u16(p, 2)?;
        let pkt_type = get_u8(p, 0)?;
        nd_print!(
            ndo,
            "service-id {service_id}, iif {iif}, pkt-type {pkt_type}: "
        )?;
    }
    // Without a protocol field the first byte of an IP header tells.
    ip_heuristic_guess(ndo, p, l2info.length)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_SERVICES`. print-juniper.c,
/// juniper_services_if_print.
pub fn juniper_services_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_services", DLT_JUNIPER_SERVICES)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    // struct juniper_services_header, 8 bytes.
    tcheck_len_longjmp(p, 0, 8)?;
    if ndo.eflag != 0 {
        let svc_id = get_u8(p, 0)?;
        let flags = get_u8(p, 1)?;
        let svc_set_id = get_be_u16(p, 2)?;
        let iif = get_be_u24(p, 5)?;
        nd_print!(
            ndo,
            "service-id {svc_id} flags 0x{flags:02x} service-set-id 0x{svc_set_id:04x} iif {iif}: "
        )?;
    }
    ip_heuristic_guess(ndo, p, l2info.length)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_PPPOE`, Ethernet frames. print-juniper.c,
/// juniper_pppoe_if_print.
pub fn juniper_pppoe_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_pppoe", DLT_JUNIPER_PPPOE)? else {
        return Ok(());
    };
    ether_print(ndo, payload(p, &l2info), l2info.length, l2info.caplen)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_ETHER`. print-juniper.c,
/// juniper_ether_if_print.
pub fn juniper_ether_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_ether", DLT_JUNIPER_ETHER)? else {
        return Ok(());
    };
    let ether_len = ether_print(ndo, payload(p, &l2info), l2info.length, l2info.caplen)?;
    ndo.ll_hdr_len = ndo
        .ll_hdr_len
        .wrapping_add(l2info.header_len.wrapping_add(ether_len));
    Ok(())
}

/// The printer for `DLT_JUNIPER_PPP`. print-juniper.c, juniper_ppp_if_print.
pub fn juniper_ppp_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_ppp", DLT_JUNIPER_PPP)? else {
        return Ok(());
    };
    ppp_print(ndo, payload(p, &l2info), l2info.length)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_FRELAY`. print-juniper.c,
/// juniper_frelay_if_print.
pub fn juniper_frelay_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_frelay", DLT_JUNIPER_FRELAY)? else {
        return Ok(());
    };
    fr_print(ndo, payload(p, &l2info), l2info.length)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_CHDLC`. print-juniper.c,
/// juniper_chdlc_if_print.
pub fn juniper_chdlc_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_chdlc", DLT_JUNIPER_CHDLC)? else {
        return Ok(());
    };
    chdlc_print(ndo, payload(p, &l2info), l2info.length)?;
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_PPPOE_ATM`, PPPoE frames after an Ethernet
/// type. print-juniper.c, juniper_pppoe_atm_if_print.
pub fn juniper_pppoe_atm_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_pppoe_atm", DLT_JUNIPER_PPPOE_ATM)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    let ether_type = get_be_u16(p, 0)?;
    let type_len = u32::from(ETHERTYPE_LEN);
    let known = ethertype_print(
        ndo,
        ether_type,
        after(p, usize::from(ETHERTYPE_LEN)),
        l2info.length.wrapping_sub(type_len),
        l2info.caplen.wrapping_sub(type_len),
        None,
        None,
    )?;
    if !known {
        nd_print!(ndo, "unknown ethertype 0x{ether_type:04x}")?;
    }
    done(ndo, &l2info);
    Ok(())
}

/// Prints the payload of the link services PIC by the protocol in its
/// cookie and returns true, or returns false for another protocol.
fn lsq_print(ndo: &mut Netdissect, l2info: &L2info, p: &[u8]) -> Result<bool, Stop> {
    match l2info.proto {
        JUNIPER_LSQ_L3_PROTO_IPV4 => ip_print(ndo, p, l2info.length)?,
        JUNIPER_LSQ_L3_PROTO_IPV6 => ip6_print(ndo, p, l2info.length)?,
        JUNIPER_LSQ_L3_PROTO_MPLS => mpls_print(ndo, p, l2info.length)?,
        JUNIPER_LSQ_L3_PROTO_ISO => isoclns_print(ndo, p, l2info.length)?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// The printer for `DLT_JUNIPER_MLPPP`. print-juniper.c,
/// juniper_mlppp_if_print.
pub fn juniper_mlppp_if_print(ndo: &mut Netdissect, h: &PacketHeader, data: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, data, "juniper_mlppp", DLT_JUNIPER_MLPPP)? else {
        return Ok(());
    };
    // A cookie that looks like a protocol shows a frame of a child link,
    // which has no bundle.
    let address_control = u16::from_be_bytes([PPP_ADDRESS, PPP_CONTROL]);
    let first = l2info.cookie_u16();
    if ndo.eflag != 0 && first != PPP_OSI && first != address_control {
        let bundle = l2info.bundle;
        nd_print!(ndo, "Bundle-ID {bundle}: ")?;
    }
    let p = payload(data, &l2info);
    // Incoming IP to the routing engine has no cookie, so this is IS-IS
    // over PPP.
    if l2info.proto == JUNIPER_LSQ_L3_PROTO_IPV4
        && l2info.cookie[4] == JUNIPER_LSQ_COOKIE_RE | JUNIPER_LSQ_COOKIE_DIR
    {
        ppp_print(ndo, p, l2info.length)?;
    } else if !lsq_print(ndo, &l2info, p)? {
        if first == PPP_OSI {
            ppp_print(
                ndo,
                with_header(data, &l2info, 2),
                l2info.length.wrapping_add(2),
            )?;
        } else {
            ppp_print(ndo, p, l2info.length)?;
        }
    }
    done(ndo, &l2info);
    Ok(())
}

/// Prints `Bundle-ID` of a frame of a bundle and the payload of an MFR or
/// MLFR PIC by the protocol after the cookie.
fn fr_bundle_print(ndo: &mut Netdissect, l2info: &L2info, data: &[u8], osi: &[u16]) -> PrintResult {
    // The cookie 1 shows a frame of a child link.
    if ndo.eflag != 0 && l2info.cookie_u32() != 1 {
        let bundle = l2info.bundle;
        nd_print!(ndo, "Bundle-ID {bundle}, ")?;
    }
    let p = payload(data, l2info);
    match l2info.proto {
        proto if osi.contains(&proto) => {
            if proto == OSI_SAPS {
                tcheck_len_longjmp(p, 0, 1)?;
                isoclns_print(ndo, after(p, 1), l2info.length.wrapping_sub(1))?;
            } else {
                isoclns_print(ndo, p, l2info.length)?;
            }
        }
        // The OSI printer prints the link layer of IP too.
        UI_Q933 | UI_IP | UI_IP6 => {
            let p = with_header(data, l2info, 1);
            isoclns_print(ndo, p, l2info.length.wrapping_add(1))?;
        }
        proto => {
            let length = l2info.length;
            nd_print!(ndo, "unknown protocol 0x{proto:04x}, length {length}")?;
        }
    }
    Ok(())
}

/// The printer for `DLT_JUNIPER_MFR`. print-juniper.c, juniper_mfr_if_print.
pub fn juniper_mfr_if_print(ndo: &mut Netdissect, h: &PacketHeader, data: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, data, "juniper_mfr", DLT_JUNIPER_MFR)? else {
        return Ok(());
    };
    let p = payload(data, &l2info);
    if l2info.cookie_len == 0 {
        // A child link.
        mfr_print(ndo, p, l2info.length)?;
    } else if l2info.cookie_len == AS_PIC_COOKIE_LEN {
        lsq_print(ndo, &l2info, p)?;
    } else {
        fr_bundle_print(ndo, &l2info, data, &[OSI_SAPS])?;
    }
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_MLFR`. print-juniper.c,
/// juniper_mlfr_if_print.
pub fn juniper_mlfr_if_print(ndo: &mut Netdissect, h: &PacketHeader, data: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, data, "juniper_mlfr", DLT_JUNIPER_MLFR)? else {
        return Ok(());
    };
    fr_bundle_print(ndo, &l2info, data, &[LLC_UI, LLC_UI << 8])?;
    done(ndo, &l2info);
    Ok(())
}

/// Prints the LLC encapsulation of an ATM PIC and returns true, or
/// returns false when the payload has none.
fn atm_llc_print(ndo: &mut Netdissect, l2info: &L2info, p: &[u8]) -> Result<bool, Stop> {
    // NLPID or SNAP.
    let encaps = get_be_u24(p, 0)?;
    if encaps == 0xfefe03 || encaps == 0xaaaa03 {
        let llc = llc_print(ndo, p, l2info.length, l2info.caplen, None, None)?;
        return Ok(llc.printed && llc.len > 0);
    }
    Ok(false)
}

/// Prints the Cisco NLPID encapsulation of an ATM PIC and returns true, or
/// returns false when the payload has none.
fn cisco_nlpid_print(ndo: &mut Netdissect, l2info: &L2info, p: &[u8]) -> Result<bool, Stop> {
    if get_u8(p, 0)? != 0x03 {
        return Ok(false);
    }
    tcheck_len_longjmp(p, 0, 1)?;
    isoclns_print(ndo, after(p, 1), l2info.length.wrapping_sub(1))?;
    Ok(true)
}

/// The printer for `DLT_JUNIPER_ATM1`. print-juniper.c,
/// juniper_atm1_if_print.
pub fn juniper_atm1_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_atm1", DLT_JUNIPER_ATM1)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    if l2info.cookie[0] == 0x80 {
        // An OAM cell.
        oam_print(ndo, p, l2info.length, ATM_OAM_NOHEC)?;
    } else if !atm_llc_print(ndo, &l2info, p)? && !cisco_nlpid_print(ndo, &l2info, p)? {
        // The last try is VC multiplexing.
        ip_heuristic_guess(ndo, p, l2info.length)?;
    }
    done(ndo, &l2info);
    Ok(())
}

/// The printer for `DLT_JUNIPER_ATM2`. print-juniper.c,
/// juniper_atm2_if_print.
pub fn juniper_atm2_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let Some(l2info) = start(ndo, h, p, "juniper_atm2", DLT_JUNIPER_ATM2)? else {
        return Ok(());
    };
    let p = payload(p, &l2info);
    if l2info.cookie[7] & ATM2_PKT_TYPE_MASK != 0 {
        // An OAM cell.
        oam_print(ndo, p, l2info.length, ATM_OAM_NOHEC)?;
    } else if !atm_llc_print(ndo, &l2info, p)? {
        if l2info.direction != JUNIPER_BPF_PKT_IN && l2info.cookie_u32() & ATM2_GAP_COUNT_MASK != 0
        {
            // Ethernet over RFC 1483.
            ether_print(ndo, p, l2info.length, l2info.caplen)?;
        } else if !cisco_nlpid_print(ndo, &l2info, p)?
            && !juniper_ppp_heuristic_guess(ndo, p, l2info.length)?
        {
            // The last try is VC multiplexing.
            ip_heuristic_guess(ndo, p, l2info.length)?;
        }
    }
    done(ndo, &l2info);
    Ok(())
}

/// Prints the payload as PPP and returns true when it starts with a PPP
/// protocol that Juniper routers support, or returns false.
/// print-juniper.c, juniper_ppp_heuristic_guess.
fn juniper_ppp_heuristic_guess(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    match get_be_u16(p, 0)? {
        PPP_IP | PPP_OSI | PPP_MPLS_UCAST | PPP_MPLS_MCAST | PPP_IPCP | PPP_OSICP | PPP_MPLSCP
        | PPP_LCP | PPP_PAP | PPP_CHAP | PPP_ML | PPP_IPV6 | PPP_IPV6CP => {
            ppp_print(ndo, p, length)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Prints the payload as IPv4 or IPv6 and returns true when its first byte
/// looks like the start of one, or returns false. print-juniper.c,
/// ip_heuristic_guess.
fn ip_heuristic_guess(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<bool, Stop> {
    match get_u8(p, 0)? {
        0x45..=0x4f => ip_print(ndo, p, length)?,
        0x60..=0x6f => ip6_print(ndo, p, length)?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// The value of an extension TLV, little-endian below type 128 and
/// big-endian from there. `None` for a length over 4 and for a value of all
/// ones, which is -1 in the `int` of the original. print-juniper.c,
/// juniper_read_tlv_value.
fn juniper_read_tlv_value(p: &[u8], tlv_type: u8, tlv_len: u8) -> Result<Option<u32>, Truncated> {
    let value = match (tlv_type < 128, tlv_len) {
        (_, 1) => u32::from(get_u8(p, 0)?),
        (true, 2) => u32::from(get_le_u16(p, 0)?),
        (true, 3) => get_be_u24(p, 0)?.swap_bytes() >> 8,
        (true, 4) => get_le_u32(p, 0)?,
        (false, 2) => u32::from(get_be_u16(p, 0)?),
        (false, 3) => get_be_u24(p, 0)?,
        (false, 4) => get_be_u32(p, 0)?,
        _ => return Ok(None),
    };
    Ok((value != u32::MAX).then_some(value))
}

/// Parses and prints the Juniper header in front of the packet. Returns
/// false when the printer stops there. print-juniper.c,
/// juniper_parse_header.
fn juniper_parse_header(
    ndo: &mut Netdissect,
    p: &[u8],
    h: &PacketHeader,
    l2info: &mut L2info,
) -> Result<bool, Stop> {
    match parse_header(ndo, p, h, l2info) {
        Ok(go_on) => Ok(go_on),
        Err(Invalid::Jump) => {
            nd_print_invalid(ndo)?;
            Ok(false)
        }
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// juniper_parse_header up to its label `invalid`.
fn parse_header(
    ndo: &mut Netdissect,
    p: &[u8],
    h: &PacketHeader,
    l2info: &mut L2info,
) -> Result<bool, Invalid> {
    l2info.length = h.len;
    l2info.caplen = h.caplen;
    l2info.flags = get_u8(p, 3)?;
    l2info.direction = l2info.flags & JUNIPER_BPF_PKT_IN;
    if get_be_u24(p, 0)? != JUNIPER_MGC_NUMBER {
        nd_print!(ndo, "no magic-number found!")?;
        return Ok(false);
    }
    if ndo.eflag != 0 {
        let direction = tok2str(JUNIPER_DIRECTION_VALUES, l2info.direction).unwrap_or("---");
        nd_print!(ndo, "{direction:>3} ")?;
    }
    // The magic number and the flags.
    let mut jnx_header_len: u32 = 4;
    if ndo.vflag > 1 {
        let flags = bittok2str_or(JNX_FLAG_VALUES, l2info.flags.into(), "none");
        nd_print!(ndo, "\n\tJuniper PCAP Flags [{flags}]")?;
    }
    if l2info.flags & JUNIPER_BPF_EXT == JUNIPER_BPF_EXT {
        extensions_print(ndo, p, &mut jnx_header_len)?;
    }
    if l2info.flags & JUNIPER_BPF_NO_L2 == JUNIPER_BPF_NO_L2 {
        if ndo.eflag != 0 {
            nd_print!(ndo, "no-L2-hdr, ")?;
        }
        // Without a link layer the first byte tells IPv4 from IPv6.
        let start = jnx_header_len + 4;
        tcheck_len_longjmp(p, start as usize, 1)?;
        let length = l2info.length.wrapping_sub(start);
        if !ip_heuristic_guess(ndo, after(p, start as usize), length)? {
            nd_print!(ndo, "no IP-hdr found!")?;
        }
        l2info.header_len = start;
        return Ok(false);
    }
    l2info.skip(jnx_header_len);
    let p = after(p, jnx_header_len as usize);
    if let Some(&(_, cookie_len, name)) = JUNIPER_COOKIE_TABLE
        .iter()
        .find(|&&(pictype, _, _)| pictype == l2info.pictype)
    {
        cookie_print(ndo, p, l2info, cookie_len, name)?;
    }
    let p = after(p, usize::from(l2info.cookie_len));
    match l2info.pictype {
        DLT_JUNIPER_MLPPP => match l2info.cookie_type {
            LS_COOKIE_ID => l2info.bundle = u32::from(l2info.cookie[1]),
            AS_COOKIE_ID => l2info.as_cookie(),
            _ => l2info.bundle = u32::from(l2info.cookie[0]),
        },
        DLT_JUNIPER_MLFR | DLT_JUNIPER_MFR => match l2info.cookie_type {
            LS_COOKIE_ID => {
                l2info.bundle = u32::from(l2info.cookie[1]);
                l2info.proto = get_be_u16(p, 0)?;
                l2info.skip(2);
            }
            AS_COOKIE_ID => l2info.as_cookie(),
            _ => {
                l2info.bundle = u32::from(l2info.cookie[0]);
                if l2info.pictype == DLT_JUNIPER_MLFR {
                    l2info.skip(2);
                }
            }
        },
        DLT_JUNIPER_ATM2 => {
            tcheck_len_longjmp(p, 0, 4)?;
            // A control word of ATM cell relay.
            if l2info.cookie[7] & ATM2_PKT_TYPE_MASK != 0 {
                let control_word = get_be_u32(p, 0)?;
                // A zero word, the word before JUNOS 7.4 and the word with
                // the cell length 56 since then.
                if matches!(control_word, 0 | 0x0800_0000 | 0x0838_0000) {
                    l2info.header_len += 4;
                }
                if ndo.eflag != 0 {
                    nd_print!(ndo, "control-word 0x{control_word:08x} ")?;
                }
            }
        }
        // The other types of the printers need nothing more, and the
        // original prints an unknown type that none of them passes.
        _ => {}
    }
    if ndo.eflag != 0 {
        let header_len = l2info.header_len;
        let proto = l2info.proto;
        nd_print!(ndo, "hlen {header_len}, proto 0x{proto:04x}, ")?;
    }
    Ok(true)
}

/// Prints the extension TLVs after the flags and adds their length to
/// `jnx_header_len`. Part of print-juniper.c, juniper_parse_header.
fn extensions_print(
    ndo: &mut Netdissect,
    p: &[u8],
    jnx_header_len: &mut u32,
) -> Result<(), Invalid> {
    let mut tptr = *jnx_header_len as usize;
    let mut extension_length = u32::from(get_be_u16(p, tptr)?);
    tptr += 2;
    // The whole length counts, whatever the TLVs say.
    *jnx_header_len += 2 + extension_length;
    if ndo.vflag > 1 {
        nd_print!(ndo, ", PCAP Extension(s) total length {extension_length}")?;
    }
    tcheck_len_longjmp(p, tptr, extension_length as usize)?;
    while extension_length > JUNIPER_EXT_TLV_OVERHEAD {
        let tlv_type = get_u8(p, tptr)?;
        let tlv_len = get_u8(p, tptr + 1)?;
        tptr += 2;
        if tlv_type == 0 || tlv_len == 0 {
            break;
        }
        let tlv_size = u32::from(tlv_len) + JUNIPER_EXT_TLV_OVERHEAD;
        nd_icheckmsg_u(ndo, "extension_length", extension_length, Cmp::Lt, tlv_size)?;
        if ndo.vflag > 1 {
            let name = tok2str(JNX_EXT_TLV_VALUES, tlv_type).unwrap_or("Unknown");
            nd_print!(
                ndo,
                "\n\t  {name} Extension TLV #{tlv_type}, length {tlv_len}, value "
            )?;
        }
        let tlv_value = juniper_read_tlv_value(after(p, tptr), tlv_type, tlv_len)?;
        if let Some(value) = tlv_value
            && ndo.vflag > 1
        {
            match tlv_type {
                // The name is not printed.
                JUNIPER_EXT_TLV_IFD_NAME => {}
                JUNIPER_EXT_TLV_IFD_MEDIATYPE | JUNIPER_EXT_TLV_TTP_IFD_MEDIATYPE => {
                    let name = tok2str(JUNIPER_IFMT_VALUES, value).unwrap_or("Unknown");
                    nd_print!(ndo, "{name} ({value})")?;
                }
                JUNIPER_EXT_TLV_IFL_ENCAPS | JUNIPER_EXT_TLV_TTP_IFL_ENCAPS => {
                    let name = tok2str(JUNIPER_IFLE_VALUES, value).unwrap_or("Unknown");
                    nd_print!(ndo, "{name} ({value})")?;
                }
                _ => nd_print!(ndo, "{value}")?,
            }
        }
        tptr += usize::from(tlv_len);
        extension_length -= tlv_size;
    }
    if ndo.vflag > 1 {
        nd_print!(ndo, "\n\t-----original packet-----\n\t")?;
    }
    Ok(())
}

/// Reads and prints the cookie of a PIC with `cookie_len` bytes of cookie
/// and the name `name`, and the protocol after it. Part of
/// print-juniper.c, juniper_parse_header.
fn cookie_print(
    ndo: &mut Netdissect,
    p: &[u8],
    l2info: &mut L2info,
    cookie_len: u8,
    name: &str,
) -> Result<(), Invalid> {
    l2info.cookie_len += cookie_len;
    match get_u8(p, 0)? {
        LS_COOKIE_ID => {
            l2info.cookie_type = LS_COOKIE_ID;
            l2info.cookie_len += 2;
        }
        AS_COOKIE_ID => {
            l2info.cookie_type = AS_COOKIE_ID;
            l2info.cookie_len = 8;
        }
        _ => l2info.bundle = u32::from(l2info.cookie[0]),
    }
    // The child links of MFR have no cookie.
    if l2info.pictype == DLT_JUNIPER_MFR && get_u8(p, 0)? & MFR_BE_MASK == MFR_BE_MASK {
        l2info.cookie_len = 0;
    }
    let cookie_len = l2info.cookie_len;
    l2info.skip(cookie_len.into());
    if ndo.eflag != 0 {
        nd_print!(ndo, "{name}-PIC, cookie-len {cookie_len}")?;
    }
    if cookie_len > 8 {
        return Err(Invalid::Jump);
    }
    if cookie_len > 0 {
        tcheck_len_longjmp(p, 0, cookie_len.into())?;
        if ndo.eflag != 0 {
            nd_print!(ndo, ", cookie 0x")?;
        }
        for (idx, byte) in l2info.cookie.iter_mut().take(cookie_len.into()).enumerate() {
            *byte = get_u8(p, idx)?;
            if ndo.eflag != 0 {
                nd_print!(ndo, "{byte:02x}")?;
            }
        }
    }
    if ndo.eflag != 0 {
        nd_print!(ndo, ": ")?;
    }
    l2info.proto = get_be_u16(p, cookie_len.into())?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_enums, c_table_values, module_constants, read, values,
    };

    /// Runs `print` on `packet` and returns the output, the result and the
    /// link-layer header length.
    fn output(
        print: fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult,
        packet: &[u8],
        vflag: u32,
        eflag: u32,
    ) -> (String, PrintResult, u32) {
        let mut out = Vec::new();
        let result;
        let ll_hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.eflag = eflag;
            let h = PacketHeader {
                caplen: packet.len() as u32,
                len: packet.len() as u32,
                ..PacketHeader::default()
            };
            result = print(&mut ndo, &h, packet);
            ll_hdr_len = ndo.ll_hdr_len;
        }
        (String::from_utf8(out).expect("text"), result, ll_hdr_len)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-juniper.c");
        let dlt = read("../upstream-libpcap/pcap/dlt.h");
        let mut defines = c_constants(&[&dlt, &source]);
        defines.extend(c_enums(&source));
        let constants = module_constants(include_str!("print_juniper.rs"));
        assert_eq!(constants.len(), 53);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, c_name) in [
            (
                values(JUNIPER_IPSEC_TYPE_VALUES),
                "juniper_ipsec_type_values",
            ),
            (values(JUNIPER_DIRECTION_VALUES), "juniper_direction_values"),
            (values(JNX_EXT_TLV_VALUES), "jnx_ext_tlv_values"),
            (values(JNX_FLAG_VALUES), "jnx_flag_values"),
            (values(JUNIPER_PROTOCOL_VALUES), "juniper_protocol_values"),
            (values(JUNIPER_IFMT_VALUES), "juniper_ifmt_values"),
            (values(JUNIPER_IFLE_VALUES), "juniper_ifle_values"),
        ] {
            assert_eq!(table, c_table_values(&source, c_name, &defines), "{c_name}");
        }
        let start = source
            .find("juniper_cookie_table[] = {")
            .expect("cookie table");
        let end = start + source[start..].find("{ 0, 0, NULL }").expect("end");
        let rows: Vec<(u32, u8, &str)> = source[start..end]
            .lines()
            .filter_map(|line| line.trim().strip_prefix("{ ")?.strip_suffix("},"))
            .map(|row| {
                let fields: Vec<&str> = row.split(',').map(str::trim).collect();
                (
                    defines[fields[0]] as u32,
                    fields[1].parse().expect("length"),
                    fields[2].trim_matches('"'),
                )
            })
            .collect();
        assert_eq!(rows, JUNIPER_COOKIE_TABLE);
        // The computed protocols after an MFR or MLFR cookie.
        assert_eq!(OSI_SAPS, 0xfefe);
        assert_eq!([UI_Q933, UI_IP, UI_IP6], [0x0308, 0x03cc, 0x038e]);
    }

    #[test]
    fn cookie_without_protocol_is_truncated() {
        // juniper_atm1_oobr.out.
        let packet = [0x4d, 0x47, 0x43, 0x00, 0x30, 0x30, 0x30, 0x30];
        let (text, result, _) = output(juniper_atm1_if_print, &packet, 3, 1);
        assert_eq!(
            text,
            "Out \n\tJuniper PCAP Flags [none]ATM1-PIC, cookie-len 4, cookie 0x30303030: "
        );
        assert!(matches!(result, Err(Stop::Truncated)));
        // juniper_es_oobr.out.
        let packet = [0x4d, 0x47, 0x43, 0x00, 0x99];
        let (text, result, _) = output(juniper_es_if_print, &packet, 3, 1);
        assert_eq!(
            text,
            "Out \n\tJuniper PCAP Flags [none]ES-PIC, cookie-len 0: "
        );
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn extension_longer_than_its_total_is_invalid() {
        // juniper_header-heapoverflow.out.
        let mut packet = vec![0x4d, 0x47, 0x43, 0x80, 0x00, 0x30, 0x01, 0x30];
        packet.resize(54, 0);
        let (text, result, ll_hdr_len) = output(juniper_atm1_if_print, &packet, 1, 0);
        assert_eq!(text, " [extension_length 48 < 50] (invalid)");
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 0);
    }

    #[test]
    fn extensions_and_no_link_layer() {
        let mut packet = vec![0x4d, 0x47, 0x43, 0x82, 0x00, 20];
        packet.extend([3, 1, 1]);
        packet.extend([6, 1, 2]);
        // Little-endian below type 128 and big-endian from there.
        packet.extend([4, 2, 0x01, 0x02]);
        packet.extend([130, 2, 0x01, 0x02]);
        // All ones are -1 in the original, which prints no value.
        packet.extend([5, 4, 0xff, 0xff, 0xff, 0xff]);
        // Four bytes after the extensions, then a byte of no IP header.
        packet.extend([0, 0, 0, 0, 0]);
        let (text, result, ll_hdr_len) = output(juniper_ether_if_print, &packet, 2, 1);
        assert_eq!(
            text,
            "Out \n\tJuniper PCAP Flags [Ext, no-L2], PCAP Extension(s) total length 20\
             \n\t  Device Media Type Extension TLV #3, length 1, value Ethernet (1)\
             \n\t  Logical Interface Encapsulation Extension TLV #6, length 1, value ATM SNAP (2)\
             \n\t  Logical Interface Index Extension TLV #4, length 2, value 513\
             \n\t  Unknown Extension TLV #130, length 2, value 258\
             \n\t  Logical Unit Number Extension TLV #5, length 4, value \
             \n\t-----original packet-----\n\tno-L2-hdr, no IP-hdr found!"
        );
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 30);
    }

    #[test]
    fn header_without_magic_or_flags() {
        let (text, result, ll_hdr_len) = output(juniper_ppp_if_print, &[0, 0, 0, 0], 0, 1);
        assert_eq!(text, "no magic-number found!");
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 0);
        let (text, result, _) = output(juniper_ppp_if_print, &[0x4d], 0, 1);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn ggsn_protocol_and_vlan() {
        let mut packet = vec![0x4d, 0x47, 0x43, 0x00];
        packet.extend([0x00, 0x00, 0x01, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00]);
        let (text, result, ll_hdr_len) = output(juniper_ggsn_if_print, &packet, 0, 1);
        assert_eq!(
            text,
            "Out GGSN-PIC, cookie-len 8, cookie 0x0000010000070000: hlen 12, proto 0x0000, \
             proto Null (1), vlan 7: "
        );
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 12);
        packet[6] = 99;
        let (text, _, _) = output(juniper_ggsn_if_print, &packet, 0, 0);
        assert_eq!(text, "unknown GGSN proto (99)");
    }

    #[test]
    fn mfr_bundle_with_unknown_protocol() {
        let packet = [0x4d, 0x47, 0x43, 0x01, 0x00, 0x00, 0x00, 0x05, 0x12, 0x34];
        let (text, result, ll_hdr_len) = output(juniper_mfr_if_print, &packet, 0, 1);
        assert_eq!(
            text,
            " In MFR-PIC, cookie-len 4, cookie 0x00000005: hlen 8, proto 0x1234, \
             Bundle-ID 0, unknown protocol 0x1234, length 2"
        );
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 8);
    }
}
