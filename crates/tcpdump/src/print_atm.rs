// Copyright (c) 1994, 1995, 1996, 1997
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

//! ATM, its LLC encapsulation, Q.2931 signalling and OAM cells.
//! print-atm.c.

#![deny(clippy::indexing_slicing)]

use crate::checksum::verify_crc10_cksum;
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::llc::{LLC_UI, LLCSAP_IP, LLCSAP_ISONS, LLCSAP_SNAP};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_isoclns::isoclns_print;
use crate::print_lane::lane_print;
use crate::print_llc::llc_print;
use crate::print_snmp::snmp_print;
use crate::util_print::tok2str;

// The traffic types and OAM header sizes of atm.h.
pub const ATM_UNKNOWN: u32 = 0;
pub const ATM_LANE: u32 = 1;
pub const ATM_LLC: u32 = 2;
/// The OAM cells of Juniper captures have no HEC byte.
pub const ATM_OAM_NOHEC: u32 = 0;
pub const ATM_OAM_HEC: u32 = 1;
const ATM_HDR_LEN_NOHEC: u32 = 4;

// The traffic types of VPI 0 by VCI, after atmuni31.h of the original.
const VCI_PPC: u32 = 0x05;
const VCI_BCC: u32 = 0x02;
const VCI_OAMF4SC: u16 = 0x03;
const VCI_OAMF4EC: u16 = 0x04;
const VCI_METAC: u32 = 0x01;
const VCI_ILMIC: u32 = 0x10;

// Q.2931 signalling messages.
const CALL_PROCEED: u8 = 0x02;
const CONNECT: u8 = 0x07;
const CONNECT_ACK: u8 = 0x0f;
const SETUP: u8 = 0x05;
const RELEASE: u8 = 0x4d;
const RELEASE_DONE: u8 = 0x5a;
const RESTART: u8 = 0x46;
const RESTART_ACK: u8 = 0x4e;
const STATUS: u8 = 0x7d;
const STATUS_ENQ: u8 = 0x75;
const ADD_PARTY: u8 = 0x80;
const ADD_PARTY_ACK: u8 = 0x81;
const ADD_PARTY_REJ: u8 = 0x82;
const DROP_PARTY: u8 = 0x83;
const DROP_PARTY_ACK: u8 = 0x84;

const Q2931: u8 = 0x09;

// The offsets in a Q.2931 message.
const PROTO_POS: usize = 0;
const CALL_REF_POS: usize = 2;
const MSG_TYPE_POS: usize = 5;

const OAM_CRC10_MASK: u16 = 0x3ff;
const OAM_PAYLOAD_LEN: usize = 48;
/// The size without the CRC and the byte of the cell and function types.
const OAM_FUNCTION_SPECIFIC_LEN: usize = 45;
const OAM_CELLTYPE_FUNCTYPE_LEN: usize = 1;

/// The size of struct oam_fm_loopback_t.
const OAM_FM_LOOPBACK_LEN: usize = 45;
/// The size of struct oam_fm_ais_rdi_t.
const OAM_FM_AIS_RDI_LEN: usize = 45;

const OAM_F_VALUES: &[(u16, &str)] = &[
    (VCI_OAMF4SC, "OAM F4 (segment)"),
    (VCI_OAMF4EC, "OAM F4 (end)"),
];

const ATM_PTY_VALUES: &[(u8, &str)] = &[
    (0x0, "user data, uncongested, SDU 0"),
    (0x1, "user data, uncongested, SDU 1"),
    (0x2, "user data, congested, SDU 0"),
    (0x3, "user data, congested, SDU 1"),
    (0x4, "VCC OAM F5 flow segment"),
    (0x5, "VCC OAM F5 flow end-to-end"),
    (0x6, "Traffic Control and resource Mgmt"),
];

const OAM_CELLTYPE_FM: u8 = 0x1;
const OAM_CELLTYPE_PM: u8 = 0x2;
const OAM_CELLTYPE_AD: u8 = 0x8;
const OAM_CELLTYPE_SM: u8 = 0xf;

const OAM_CELLTYPE_VALUES: &[(u8, &str)] = &[
    (OAM_CELLTYPE_FM, "Fault Management"),
    (OAM_CELLTYPE_PM, "Performance Management"),
    (OAM_CELLTYPE_AD, "activate/deactivate"),
    (OAM_CELLTYPE_SM, "System Management"),
];

const OAM_FM_FUNCTYPE_AIS: u8 = 0x0;
const OAM_FM_FUNCTYPE_RDI: u8 = 0x1;
const OAM_FM_FUNCTYPE_CONTCHECK: u8 = 0x4;
const OAM_FM_FUNCTYPE_LOOPBACK: u8 = 0x8;

const OAM_FM_FUNCTYPE_VALUES: &[(u8, &str)] = &[
    (OAM_FM_FUNCTYPE_AIS, "AIS"),
    (OAM_FM_FUNCTYPE_RDI, "RDI"),
    (OAM_FM_FUNCTYPE_CONTCHECK, "Continuity Check"),
    (OAM_FM_FUNCTYPE_LOOPBACK, "Loopback"),
];

const OAM_PM_FUNCTYPE_VALUES: &[(u8, &str)] = &[
    (0x0, "Forward Monitoring"),
    (0x1, "Backward Reporting"),
    (0x2, "Monitoring and Reporting"),
];

const OAM_AD_FUNCTYPE_VALUES: &[(u8, &str)] =
    &[(0x0, "Performance Monitoring"), (0x1, "Continuity Check")];

const OAM_FM_LOOPBACK_INDICATOR_MASK: u8 = 0x1;

const OAM_FM_LOOPBACK_INDICATOR_VALUES: &[(u8, &str)] = &[(0x0, "Reply"), (0x1, "Request")];

/// The function types by cell type, oam_celltype2tokary of the original.
const OAM_CELLTYPE2TOKARY: &[(u8, &[(u8, &str)])] = &[
    (OAM_CELLTYPE_FM, OAM_FM_FUNCTYPE_VALUES),
    (OAM_CELLTYPE_PM, OAM_PM_FUNCTYPE_VALUES),
    (OAM_CELLTYPE_AD, OAM_AD_FUNCTYPE_VALUES),
];

const MSGTYPE2STR: &[(u8, &str)] = &[
    (CALL_PROCEED, "Call_proceeding"),
    (CONNECT, "Connect"),
    (CONNECT_ACK, "Connect_ack"),
    (SETUP, "Setup"),
    (RELEASE, "Release"),
    (RELEASE_DONE, "Release_complete"),
    (RESTART, "Restart"),
    (RESTART_ACK, "Restart_ack"),
    (STATUS, "Status"),
    (STATUS_ENQ, "Status_enquiry"),
    (ADD_PARTY, "Add_party"),
    (ADD_PARTY_ACK, "Add_party_ack"),
    (ADD_PARTY_REJ, "Add_party_reject"),
    (DROP_PARTY, "Drop_party"),
    (DROP_PARTY_ACK, "Drop_party_ack"),
];

/// Prints an RFC 1483 frame in LLC and dumps it when no printer knows it.
/// Returns the length of the LLC header. print-atm.c, atm_llc_print.
fn atm_llc_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> Result<u32, Stop> {
    let llc = llc_print(ndo, p, length, caplen, None, None)?;
    if !llc.printed && ndo.suppress_default_print == 0 {
        nd_default_print(ndo, p, caplen)?;
    }
    Ok(llc.len)
}

/// The LLC header of a UI frame with `sap` as both SAPs. print-atm.c,
/// LLC_UI_HDR.
fn llc_ui_hdr(sap: u8) -> u32 {
    (u32::from(sap) << 16) | (u32::from(sap) << 8) | u32::from(LLC_UI)
}

/// The printer for `DLT_ATM_RFC1483`, frames that begin with the LLC
/// header. print-atm.c, atm_if_print.
pub fn atm_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "atm";
    let (mut length, mut caplen) = (h.len, h.caplen);
    // The NLPID style of Cisco.
    if u16::from(get_u8(p, 0)?) == LLC_UI {
        if ndo.eflag != 0 {
            nd_print!(ndo, "CNLPID ")?;
        }
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(1);
        return isoclns_print(ndo, after(p, 1), length.wrapping_sub(1));
    }
    // A header that is neither SNAP, nor a routed NLPID PDU of RFC 2684,
    // nor IP over 802.2 is taken for the 802.6 MAC header of the Fore
    // driver.
    let llchdr = get_be_u24(p, 0)?;
    let mut p = p;
    let mut hdrlen = 0;
    if llchdr != llc_ui_hdr(LLCSAP_SNAP)
        && llchdr != llc_ui_hdr(LLCSAP_ISONS)
        && llchdr != llc_ui_hdr(LLCSAP_IP)
    {
        if ndo.eflag != 0 {
            let words = [
                get_be_u32(p, 0)?,
                get_be_u32(p, 4)?,
                get_be_u32(p, 8)?,
                get_be_u32(p, 12)?,
            ];
            nd_print!(
                ndo,
                "{:08x}{:08x} {:08x}{:08x} ",
                words[0],
                words[1],
                words[2],
                words[3]
            )?;
        }
        // The whole header is checked.
        tcheck_len_longjmp(p, 0, 20)?;
        p = after(p, 20);
        length = length.wrapping_sub(20);
        caplen = caplen.wrapping_sub(20);
        hdrlen = 20;
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    let llc_len = atm_llc_print(ndo, p, length, caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(llc_len);
    Ok(())
}

/// Prints a signalling message. print-atm.c, sig_print.
fn sig_print(ndo: &mut Netdissect, p: &[u8]) -> PrintResult {
    let proto = get_u8(p, PROTO_POS)?;
    if proto != Q2931 {
        // SSCOP with an unknown protocol over it.
        return nd_print!(ndo, "SSCOP, proto {proto} ");
    }
    // Q.2931 for the signalling of UNI 3.1.
    nd_print!(ndo, "Q.2931")?;
    let msgtype = get_u8(p, MSG_TYPE_POS)?;
    match tok2str(MSGTYPE2STR, msgtype) {
        Some(name) => nd_print!(ndo, ":{name} ")?,
        None => nd_print!(ndo, ":msgtype#{msgtype} ")?,
    }
    let call_ref = get_be_u24(p, CALL_REF_POS)?;
    nd_print!(ndo, "CALL_REF:0x{call_ref:06x}")
}

/// Prints an ATM PDU, such as an AAL5 PDU, of the circuit `vpi`/`vci`.
/// print-atm.c, atm_print.
pub fn atm_print(
    ndo: &mut Netdissect,
    vpi: u32,
    vci: u32,
    traftype: u32,
    p: &[u8],
    length: u32,
    caplen: u32,
) -> PrintResult {
    ndo.protocol = "atm";
    if ndo.eflag != 0 {
        nd_print!(ndo, "VPI:{vpi} VCI:{vci} ")?;
    }
    if vpi == 0 {
        match vci {
            VCI_PPC => return sig_print(ndo, p),
            VCI_BCC => return nd_print!(ndo, "broadcast sig: "),
            _ if vci == u32::from(VCI_OAMF4SC) || vci == u32::from(VCI_OAMF4EC) => {
                return oam_print(ndo, p, length, ATM_OAM_HEC);
            }
            VCI_METAC => return nd_print!(ndo, "meta: "),
            VCI_ILMIC => {
                nd_print!(ndo, "ilmi: ")?;
                return snmp_print(ndo, p, length);
            }
            _ => {}
        }
    }
    // Unknown traffic is taken for LLC.
    if traftype == ATM_LANE {
        return lane_print(ndo, p, length, caplen);
    }
    atm_llc_print(ndo, p, length, caplen)?;
    Ok(())
}

/// Prints the OAM cell at `p`, after its HEC byte when `hec` is 1.
/// print-atm.c, oam_print.
pub fn oam_print(ndo: &mut Netdissect, p: &[u8], length: u32, hec: u32) -> PrintResult {
    ndo.protocol = "oam";
    let hec = hec as usize;
    let cell_header = get_be_u32(p, hec)?;
    let types = get_u8(p, ATM_HDR_LEN_NOHEC as usize + hec)?;
    let (cell_type, func_type) = ((types >> 4) & 0x0f, types & 0x0f);
    let vpi = (cell_header >> 20) & 0xff;
    let vci = ((cell_header >> 4) & 0xffff) as u16;
    let payload = ((cell_header >> 1) & 0x7) as u8;
    let clp = cell_header & 0x1;
    let flow = tok2str(OAM_F_VALUES, vci).unwrap_or("OAM F5");
    let payload = tok2str(ATM_PTY_VALUES, payload).unwrap_or("Unknown");
    nd_print!(
        ndo,
        "{flow}, vpi {vpi}, vci {vci}, payload [ {payload} ], clp {clp}, length {length}"
    )?;
    if ndo.vflag == 0 {
        return Ok(());
    }
    let cell_name = tok2str(OAM_CELLTYPE_VALUES, cell_type).unwrap_or("unknown");
    nd_print!(ndo, "\n\tcell-type {cell_name} ({cell_type})")?;
    let functypes = OAM_CELLTYPE2TOKARY
        .iter()
        .find(|&&(value, _)| value == cell_type)
        .map(|&(_, table)| table);
    match functypes {
        Some(table) => {
            let name = tok2str(table, func_type).unwrap_or("none");
            nd_print!(ndo, ", func-type {name} ({func_type})")?;
        }
        None => nd_print!(ndo, ", func-type unknown ({func_type})")?,
    }
    let p = after(p, ATM_HDR_LEN_NOHEC as usize + hec);
    // The function specific fields after the byte of the types.
    let fields = after(p, OAM_CELLTYPE_FUNCTYPE_LEN);
    if cell_type == OAM_CELLTYPE_FM && func_type == OAM_FM_FUNCTYPE_LOOPBACK {
        tcheck_len_longjmp(fields, 0, OAM_FM_LOOPBACK_LEN)?;
        let indicator = get_u8(fields, 0)? & OAM_FM_LOOPBACK_INDICATOR_MASK;
        let indicator = tok2str(OAM_FM_LOOPBACK_INDICATOR_VALUES, indicator).unwrap_or("Unknown");
        let tag = get_be_u32(fields, 1)?;
        nd_print!(
            ndo,
            "\n\tLoopback-Indicator {indicator}, Correlation-Tag 0x{tag:08x}"
        )?;
        nd_print!(ndo, "\n\tLocation-ID ")?;
        id_print(ndo, fields, 5, 12)?;
        nd_print!(ndo, "\n\tSource-ID   ")?;
        id_print(ndo, fields, 17, 12)?;
    } else if cell_type == OAM_CELLTYPE_FM
        && (func_type == OAM_FM_FUNCTYPE_AIS || func_type == OAM_FM_FUNCTYPE_RDI)
    {
        tcheck_len_longjmp(fields, 0, OAM_FM_AIS_RDI_LEN)?;
        nd_print!(ndo, "\n\tFailure-type 0x{:02x}", get_u8(fields, 0)?)?;
        nd_print!(ndo, "\n\tLocation-ID ")?;
        id_print(ndo, fields, 1, 16)?;
    }
    // The CRC-10 is in the last ten bits of the payload.
    let cksum =
        get_be_u16(p, OAM_CELLTYPE_FUNCTYPE_LEN + OAM_FUNCTION_SPECIFIC_LEN)? & OAM_CRC10_MASK;
    let cksum_shouldbe = verify_crc10_cksum(0, p.get(..OAM_PAYLOAD_LEN).unwrap_or(p));
    let prefix = if cksum_shouldbe == 0 { "" } else { "in" };
    nd_print!(ndo, "\n\tcksum 0x{cksum:03x} ({prefix}correct)")
}

/// Prints an identifier of `len` bytes at `offset` the way of the
/// original, a 16-bit word at each odd index. The last word takes a byte
/// past the identifier. print-atm.c, oam_print.
fn id_print(ndo: &mut Netdissect, fields: &[u8], offset: usize, len: usize) -> PrintResult {
    for idx in (1..len).step_by(2) {
        nd_print!(ndo, "{:04x} ", get_be_u16(fields, offset + idx)?)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn output(
        run: impl FnOnce(&mut Netdissect) -> PrintResult,
        vflag: u32,
        eflag: u32,
    ) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.eflag = eflag;
            result = run(&mut ndo);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-atm.c");
        let header = read("atm.h");
        let defines = c_constants(&[&source, &header]);
        let sizes = ["OAM_FM_LOOPBACK_LEN", "OAM_FM_AIS_RDI_LEN"];
        let constants = module_constants(include_str!("print_atm.rs"));
        assert_eq!(constants.len(), 46);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        for (table, c_name) in [
            (values(ATM_PTY_VALUES), "atm_pty_values"),
            (values(OAM_CELLTYPE_VALUES), "oam_celltype_values"),
            (values(OAM_FM_FUNCTYPE_VALUES), "oam_fm_functype_values"),
            (values(OAM_PM_FUNCTYPE_VALUES), "oam_pm_functype_values"),
            (values(OAM_AD_FUNCTYPE_VALUES), "oam_ad_functype_values"),
            (
                values(OAM_FM_LOOPBACK_INDICATOR_VALUES),
                "oam_fm_loopback_indicator_values",
            ),
            (values(MSGTYPE2STR), "msgtype2str"),
        ] {
            assert_eq!(table, c_table_values(&source, c_name, &defines), "{c_name}");
        }
        assert_eq!(
            values(OAM_F_VALUES),
            c_table_values(&source, "oam_f_values", &defines)
        );
    }

    /// An OAM cell with a correct CRC.
    fn oam_cell(types: u8, fields: &[u8]) -> Vec<u8> {
        // A HEC byte, then VPI 0, VCI 3, payload type 5 and CLP 1.
        let mut cell = vec![0x00, 0x00, 0x00, 0x00, 0x3b, types];
        cell.extend(fields);
        cell.resize(6 + 47, 0);
        let crc = verify_crc10_cksum(0, &cell[5..]);
        let end = cell.len();
        cell[end - 2] = (crc >> 8) as u8;
        cell[end - 1] = crc as u8;
        cell
    }

    #[test]
    fn oam_cells() {
        let mut fields = vec![1, 0xde, 0xad, 0xbe, 0xef];
        fields.extend(1..=24u8);
        let cell = oam_cell(0x18, &fields);
        let crc = u16::from_be_bytes([cell[51], cell[52]]);
        let (text, result) = output(|ndo| oam_print(ndo, &cell, 53, 1), 1, 0);
        assert!(result.is_ok());
        assert_eq!(
            text,
            format!(
                "OAM F4 (segment), vpi 0, vci 3, payload [ VCC OAM F5 flow end-to-end ], \
                 clp 1, length 53\n\tcell-type Fault Management (1), func-type Loopback \
                 (8)\n\tLoopback-Indicator Request, Correlation-Tag 0xdeadbeef\n\t\
                 Location-ID 0203 0405 0607 0809 0a0b 0c0d \n\tSource-ID   0e0f 1011 1213 \
                 1415 1617 1800 \n\tcksum 0x{crc:03x} (correct)"
            )
        );
        let mut cell = oam_cell(0x11, &[0x42, 0, 1, 0, 2]);
        cell[20] ^= 1;
        let (text, _) = output(|ndo| oam_print(ndo, &cell, 53, 1), 1, 0);
        assert!(
            text.contains("func-type RDI (1)\n\tFailure-type 0x42\n\tLocation-ID 0100 0200 0000 "),
            "{text}"
        );
        assert!(text.ends_with("(incorrect)"), "{text}");
        let cell = oam_cell(0x35, &[]);
        let (text, _) = output(|ndo| oam_print(ndo, &cell, 53, 1), 1, 0);
        assert!(
            text.contains("cell-type unknown (3), func-type unknown (5)\n\tcksum"),
            "{text}"
        );
        let (text, _) = output(|ndo| oam_print(ndo, &cell, 53, 1), 0, 0);
        assert!(text.ends_with("length 53"), "{text}");
        let (text, result) = output(|ndo| oam_print(ndo, &cell[..40], 53, 1), 1, 0);
        assert!(text.ends_with("func-type unknown (5)"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result) = output(|ndo| oam_print(ndo, &cell[..4], 53, 1), 1, 0);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn signalling() {
        let message = [Q2931, 3, 0x12, 0x34, 0x56, SETUP];
        let (text, _) = output(|ndo| atm_print(ndo, 0, 5, ATM_LLC, &message, 6, 6), 0, 1);
        assert_eq!(text, "VPI:0 VCI:5 Q.2931:Setup CALL_REF:0x123456");
        let message = [Q2931, 3, 0, 0, 1, 0x99];
        let (text, _) = output(|ndo| atm_print(ndo, 0, 5, ATM_LLC, &message, 6, 6), 0, 0);
        assert_eq!(text, "Q.2931:msgtype#153 CALL_REF:0x000001");
        let (text, _) = output(|ndo| atm_print(ndo, 0, 5, ATM_LLC, &[7], 1, 1), 0, 0);
        assert_eq!(text, "SSCOP, proto 7 ");
        let (text, _) = output(|ndo| atm_print(ndo, 0, 2, ATM_LLC, &[], 0, 0), 0, 0);
        assert_eq!(text, "broadcast sig: ");
        let (text, _) = output(|ndo| atm_print(ndo, 0, 1, ATM_LLC, &[], 0, 0), 0, 0);
        assert_eq!(text, "meta: ");
        let (text, result) = output(|ndo| atm_print(ndo, 0, 5, ATM_LLC, &[], 0, 0), 0, 1);
        assert_eq!(text, "VPI:0 VCI:5 ");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn frames_of_the_fore_driver() {
        let mut data: Vec<u8> = (0..20).collect();
        data.extend([0xaa, 0xaa, 0x03, 0, 0, 0, 0x12, 0x34, 0xab]);
        let h = PacketHeader {
            caplen: data.len() as u32,
            len: data.len() as u32,
            ..PacketHeader::default()
        };
        let (text, _) = output(|ndo| atm_if_print(ndo, &h, &data), 0, 1);
        assert!(
            text.starts_with("0001020304050607 08090a0b0c0d0e0f "),
            "{text}"
        );
        let (text, result) = output(|ndo| atm_if_print(ndo, &h, &data[..19]), 0, 0);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
