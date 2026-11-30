// Copyright (c) 1998-2007 The TCPDUMP project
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
// Original code ode by Carles Kishimoto <carles.kishimoto@gmail.com>

//! Cisco VLAN Trunking Protocol (VTP). print-vtp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Invalid, Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{nd_print_invalid, nd_printjnp, print_unknown_data, tok2str};

const VTP_HEADER_LEN: u32 = 36;
const VTP_DOMAIN_NAME_LEN: u8 = 32;
const VTP_MD5_DIGEST_LEN: usize = 16;
const VTP_UPDATE_TIMESTAMP_LEN: usize = 12;
const VTP_VLAN_INFO_FIXED_PART_LEN: u32 = 12;

const VTP_SUMMARY_ADV: u8 = 0x01;
const VTP_SUBSET_ADV: u8 = 0x02;
const VTP_ADV_REQUEST: u8 = 0x03;
const VTP_JOIN_MESSAGE: u8 = 0x04;

const VTP_MESSAGE_TYPE_VALUES: &[(u8, &str)] = &[
    (VTP_SUMMARY_ADV, "Summary advertisement"),
    (VTP_SUBSET_ADV, "Subset advertisement"),
    (VTP_ADV_REQUEST, "Advertisement request"),
    (VTP_JOIN_MESSAGE, "Join message"),
];

/// The meaning of the third byte of the header in each message type.
const VTP_HEADER_VALUES: &[(u8, &str)] = &[
    (0x01, "Followers"),
    (0x02, "Seq number"),
    (0x03, "Rsvd"),
    (0x04, "Rsvd"),
];

const VTP_VLAN_TYPE_VALUES: &[(u8, &str)] = &[
    (0x01, "Ethernet"),
    (0x02, "FDDI"),
    (0x03, "TrCRF"),
    (0x04, "FDDI-net"),
    (0x05, "TrBRF"),
];

const VTP_VLAN_STATUS: &[(u8, &str)] = &[(0x00, "Operational"), (0x01, "Suspended")];

const VTP_VLAN_SOURCE_ROUTING_RING_NUMBER: u8 = 0x01;
const VTP_VLAN_SOURCE_ROUTING_BRIDGE_NUMBER: u8 = 0x02;
const VTP_VLAN_STP_TYPE: u8 = 0x03;
const VTP_VLAN_PARENT_VLAN: u8 = 0x04;
const VTP_VLAN_TRANS_BRIDGED_VLAN: u8 = 0x05;
const VTP_VLAN_PRUNING: u8 = 0x06;
const VTP_VLAN_BRIDGE_TYPE: u8 = 0x07;
const VTP_VLAN_ARP_HOP_COUNT: u8 = 0x08;
const VTP_VLAN_STE_HOP_COUNT: u8 = 0x09;
const VTP_VLAN_BACKUP_CRF_MODE: u8 = 0x0A;

const VTP_VLAN_TLV_VALUES: &[(u8, &str)] = &[
    (
        VTP_VLAN_SOURCE_ROUTING_RING_NUMBER,
        "Source-Routing Ring Number TLV",
    ),
    (
        VTP_VLAN_SOURCE_ROUTING_BRIDGE_NUMBER,
        "Source-Routing Bridge Number TLV",
    ),
    (VTP_VLAN_STP_TYPE, "STP type TLV"),
    (VTP_VLAN_PARENT_VLAN, "Parent VLAN TLV"),
    (
        VTP_VLAN_TRANS_BRIDGED_VLAN,
        "Translationally bridged VLANs TLV",
    ),
    (VTP_VLAN_PRUNING, "Pruning TLV"),
    (VTP_VLAN_BRIDGE_TYPE, "Bridge Type TLV"),
    (VTP_VLAN_ARP_HOP_COUNT, "Max ARP Hop Count TLV"),
    (VTP_VLAN_STE_HOP_COUNT, "Max STE Hop Count TLV"),
    (VTP_VLAN_BACKUP_CRF_MODE, "Backup CRF Mode TLV"),
];

const VTP_STP_TYPE_VALUES: &[(u16, &str)] = &[(1, "SRT"), (2, "SRB"), (3, "Auto")];

/// Prints the VTP message of `length` bytes at `pptr`. print-vtp.c,
/// vtp_print.
pub fn vtp_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "vtp";
    match message_print(ndo, pptr, length) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(Invalid::Jump) => nd_print_invalid(ndo)?,
        Err(Invalid::Stop(stop)) => return Err(stop),
    }
    // The label `tcheck_full_packet` of the original.
    Ok(tcheck_len_longjmp(pptr, 0, length as usize)?)
}

/// Returns false where the original goes on to check that the whole
/// message was captured.
fn message_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> Result<bool, Invalid> {
    if length < VTP_HEADER_LEN {
        return Err(Invalid::Jump);
    }
    tcheck_len_longjmp(pptr, 0, VTP_HEADER_LEN as usize)?;
    let msg_type = get_u8(pptr, 1)?;
    nd_print!(
        ndo,
        "VTPv{}, Message {} (0x{msg_type:02x}), length {length}",
        get_u8(pptr, 0)?,
        tok2str(VTP_MESSAGE_TYPE_VALUES, msg_type).unwrap_or("Unknown message type")
    )?;
    if ndo.vflag < 1 {
        return Ok(false);
    }
    nd_print!(ndo, "\n\tDomain name: ")?;
    let mgmtd_len = get_u8(pptr, 3)?;
    if !(1..=VTP_DOMAIN_NAME_LEN).contains(&mgmtd_len) {
        nd_print!(ndo, " [MgmtD Len {mgmtd_len}]")?;
        return Err(Invalid::Jump);
    }
    nd_printjnp(ndo, pptr, 4, u32::from(mgmtd_len))?;
    nd_print!(
        ndo,
        ", {}: {}",
        tok2str(VTP_HEADER_VALUES, msg_type).unwrap_or("Unknown"),
        get_u8(pptr, 2)?
    )?;
    let tptr = VTP_HEADER_LEN as usize;
    match msg_type {
        VTP_SUMMARY_ADV => {
            let revision = get_be_u32(pptr, tptr)?;
            let updater = get_ipaddr_string(ndo, pptr, tptr + 4)?;
            nd_print!(ndo, "\n\t  Config Rev {revision:x}, Updater {updater}")?;
            let stamp: Vec<String> = words(pptr, tptr + 8, VTP_UPDATE_TIMESTAMP_LEN)?
                .iter()
                .map(|word| format!("0x{word:08x}"))
                .collect();
            nd_print!(ndo, ", Timestamp {}", stamp.join(" "))?;
            let digest: String = words(
                pptr,
                tptr + 8 + VTP_UPDATE_TIMESTAMP_LEN,
                VTP_MD5_DIGEST_LEN,
            )?
            .iter()
            .map(|word| format!("{word:08x}"))
            .collect();
            nd_print!(ndo, ", MD5 digest: {digest}")?;
        }
        VTP_SUBSET_ADV => {
            nd_print!(ndo, ", Config Rev {:x}", get_be_u32(pptr, tptr)?)?;
            subset_print(ndo, pptr, tptr + 4, length)?;
        }
        VTP_ADV_REQUEST => {
            nd_print!(ndo, "\n\tStart value: {}", get_be_u32(pptr, tptr)?)?;
        }
        // The original knows no format of the join message.
        _ => {}
    }
    Ok(true)
}

/// The big-endian 32-bit words of `len` bytes from `offset` on, read
/// before anything prints like the arguments of one ND_PRINT.
fn words(data: &[u8], offset: usize, len: usize) -> Result<Vec<u32>, Stop> {
    (0..len / 4)
        .map(|i| Ok(get_be_u32(data, offset + 4 * i)?))
        .collect()
}

/// The VLAN info fields of a subset advertisement from `tptr` to the end
/// of the message. print-vtp.c, vtp_print.
fn subset_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut tptr: usize,
    length: u32,
) -> Result<(), Invalid> {
    while tptr < length as usize {
        let mut len = u32::from(get_u8(pptr, tptr)?);
        if len == 0 {
            break;
        }
        tcheck_len_longjmp(pptr, tptr, len as usize)?;
        if len < VTP_VLAN_INFO_FIXED_PART_LEN {
            return Err(Invalid::Jump);
        }
        let status = get_u8(pptr, tptr + 1)?;
        let vlan_type = get_u8(pptr, tptr + 2)?;
        let name_len = u32::from(get_u8(pptr, tptr + 3)?);
        nd_print!(
            ndo,
            "\n\tVLAN info status {}, type {}, VLAN-id {}, MTU {}, SAID 0x{:08x}, Name ",
            tok2str(VTP_VLAN_STATUS, status).unwrap_or("Unknown"),
            tok2str(VTP_VLAN_TYPE_VALUES, vlan_type).unwrap_or("Unknown"),
            get_be_u16(pptr, tptr + 4)?,
            get_be_u16(pptr, tptr + 6)?,
            get_be_u32(pptr, tptr + 8)?
        )?;
        len -= VTP_VLAN_INFO_FIXED_PART_LEN;
        tptr += VTP_VLAN_INFO_FIXED_PART_LEN as usize;
        // VLAN names are aligned to 32-bit boundaries.
        let padded = 4 * name_len.div_ceil(4);
        if len < padded {
            return Err(Invalid::Jump);
        }
        nd_printjnp(ndo, pptr, tptr, name_len)?;
        len -= padded;
        tptr += padded as usize;
        while len > 0 {
            // The Cisco documents give 2 bytes each to the type and the
            // length, and packets on the wire have 1 byte each.
            if len < 2 {
                return Err(Invalid::Jump);
            }
            let tlv_type = get_u8(pptr, tptr)?;
            // The length counts 16-bit words.
            let tlv_len = u32::from(get_u8(pptr, tptr + 1)?);
            nd_print!(
                ndo,
                "\n\t\t{} (0x{tlv_type:04x}) TLV",
                tok2str(VTP_VLAN_TLV_VALUES, tlv_type).unwrap_or("Unknown")
            )?;
            let tlv_size = tlv_len * 2 + 2;
            if len < tlv_size {
                nd_print!(ndo, " (TLV goes past the end of the packet)")?;
                return Err(Invalid::Jump);
            }
            tcheck_len_longjmp(pptr, tptr, tlv_size as usize)?;
            if tlv_len != 1 {
                nd_print!(ndo, " [TLV length {tlv_len} != 1]")?;
                return Err(Invalid::Jump);
            }
            let value = get_be_u16(pptr, tptr + 2)?;
            let pick = |set: bool, yes: &'static str, no: &'static str| if set { yes } else { no };
            match tlv_type {
                VTP_VLAN_STE_HOP_COUNT => nd_print!(ndo, ", {value}")?,
                VTP_VLAN_PRUNING => nd_print!(
                    ndo,
                    ", {} ({value})",
                    pick(value == 1, "Enabled", "Disabled")
                )?,
                VTP_VLAN_STP_TYPE => nd_print!(
                    ndo,
                    ", {} ({value})",
                    tok2str(VTP_STP_TYPE_VALUES, value).unwrap_or("Unknown")
                )?,
                VTP_VLAN_BRIDGE_TYPE => {
                    nd_print!(ndo, ", {} ({value})", pick(value == 1, "SRB", "SRT"))?;
                }
                VTP_VLAN_BACKUP_CRF_MODE => nd_print!(
                    ndo,
                    ", {} ({value})",
                    pick(value == 1, "Backup", "Not backup")
                )?,
                // The other TLVs have no decoder in the original.
                _ => {
                    print_unknown_data(ndo, pptr, tptr, "\n\t\t  ", tlv_size)?;
                }
            }
            len -= tlv_size;
            tptr += tlv_size as usize;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            result = vtp_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32, 1);
        assert!(result.is_ok(), "{text}");
        text
    }

    fn header(msg_type: u8, third: u8, domain: &[u8]) -> Vec<u8> {
        let mut data = vec![1, msg_type, third, domain.len() as u8];
        data.extend(domain);
        data.resize(36, 0);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-vtp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_vtp.rs"));
        assert_eq!(constants.len(), 19);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(VTP_MESSAGE_TYPE_VALUES), "vtp_message_type_values"),
            (values(VTP_HEADER_VALUES), "vtp_header_values"),
            (values(VTP_VLAN_TYPE_VALUES), "vtp_vlan_type_values"),
            (values(VTP_VLAN_STATUS), "vtp_vlan_status"),
            (values(VTP_VLAN_TLV_VALUES), "vtp_vlan_tlv_values"),
            (values(VTP_STP_TYPE_VALUES), "vtp_stp_type_values"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    #[test]
    fn summary_and_request() {
        let mut data = header(1, 2, b"lab");
        data.extend(0x1au32.to_be_bytes());
        data.extend([10, 0, 0, 1]);
        data.extend((1..=28).collect::<Vec<u8>>());
        assert_eq!(
            print(&data),
            "VTPv1, Message Summary advertisement (0x01), length 72\
             \n\tDomain name: lab, Followers: 2\
             \n\t  Config Rev 1a, Updater 10.0.0.1\
             , Timestamp 0x01020304 0x05060708 0x090a0b0c\
             , MD5 digest: 0d0e0f101112131415161718191a1b1c"
        );
        let mut data = header(3, 0, b"lab");
        data.extend(9u32.to_be_bytes());
        assert_eq!(
            print(&data),
            "VTPv1, Message Advertisement request (0x03), length 40\
             \n\tDomain name: lab, Rsvd: 0\n\tStart value: 9"
        );
        assert_eq!(
            print_with(&data, 40, 0).0,
            "VTPv1, Message Advertisement request (0x03), length 40"
        );
    }

    #[test]
    fn subset_with_tlvs() {
        let mut data = header(2, 5, b"lab");
        data.extend(3u32.to_be_bytes());
        let mut vlan = vec![0, 0, 1, 2, 0, 10, 0x05, 0xdc, 0, 1, 0x86, 0xaa];
        vlan.extend(b"v1\0\0");
        vlan.extend([6, 1, 0, 1, 3, 1, 0, 2, 1, 1, 0, 7]);
        vlan[0] = vlan.len() as u8;
        data.extend(&vlan);
        data.push(0);
        assert_eq!(
            print(&data),
            "VTPv1, Message Subset advertisement (0x02), length 69\
             \n\tDomain name: lab, Seq number: 5, Config Rev 3\
             \n\tVLAN info status Operational, type Ethernet, VLAN-id 10, MTU 1500, \
             SAID 0x000186aa, Name v1\
             \n\t\tPruning TLV (0x0006) TLV, Enabled (1)\
             \n\t\tSTP type TLV (0x0003) TLV, SRB (2)\
             \n\t\tSource-Routing Ring Number TLV (0x0001) TLV\n\t\t  0x0000:  0101 0007"
        );
    }

    #[test]
    fn invalid_messages() {
        assert_eq!(print(&[1, 2, 3]), " (invalid)");
        let data = header(1, 0, b"");
        assert_eq!(
            print(&data),
            "VTPv1, Message Summary advertisement (0x01), length 36\
             \n\tDomain name:  [MgmtD Len 0] (invalid)"
        );
        let mut data = header(2, 0, b"x");
        data.extend([0, 0, 0, 1, 14, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 2]);
        let start = "VTPv1, Message Subset advertisement (0x02), length 54\
             \n\tDomain name: x, Seq number: 0, Config Rev 1\
             \n\tVLAN info status Operational, type Ethernet, VLAN-id 1, MTU 0, \
             SAID 0x00000000, Name \n\t\tBridge Type TLV (0x0007) TLV";
        assert_eq!(
            print(&data),
            format!("{start} (TLV goes past the end of the packet) (invalid)")
        );
        data[53] = 0;
        assert_eq!(
            print(&data),
            format!("{start} [TLV length 0 != 1] (invalid)")
        );
    }

    #[test]
    fn the_end_of_the_capture_stops_the_packet() {
        let mut data = header(1, 2, b"lab");
        data.extend([0; 36]);
        for end in 0..data.len() {
            let (text, result) = print_with(&data[..end], 72, 1);
            assert!(matches!(result, Err(Stop::Truncated)), "{end} {text}");
        }
        // Without -v the whole message is checked after the header.
        let (text, result) = print_with(&data[..40], 72, 0);
        assert!(text.ends_with("length 72"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
