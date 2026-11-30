// Copyright (c) 2013 The TCPDUMP project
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
// Original code by Ola Martin Lykkja (ola.lykkja@q-free.com)

//! ETSI GeoNetworking with the Basic Transport Protocol. print-geonet.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{LinkAddr, get_linkaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, nd_print};
use crate::print::nd_default_print;
use crate::util_print::{nd_print_invalid, tok2str};

const GEONET_ADDR_LEN: usize = 8;
/// The length of the common header.
const COMMON_HDR_LEN: u32 = 36;

const MSG_TYPE_VALUES: &[(u8, &str)] = &[
    (0, "CAM"),
    (1, "DENM"),
    (101, "TPEGM"),
    (102, "TSPDM"),
    (103, "VPM"),
    (104, "SRM"),
    (105, "SLAM"),
    (106, "ecoCAM"),
    (107, "ITM"),
    (150, "SA"),
];

/// print-geonet.c, print_btp_body.
fn print_btp_body(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    // The original assumes an ItsPduHeader.
    let version = get_u8(bp, 0)?;
    nd_print!(ndo, "; ItsPduHeader v:{version}")?;
    let msg_type = get_u8(bp, 1)?;
    match tok2str(MSG_TYPE_VALUES, msg_type) {
        Some(name) => nd_print!(ndo, " t:{msg_type}-{name}"),
        None => nd_print!(ndo, " t:{msg_type}-unknown ({msg_type})"),
    }
}

/// The BTP-A header of EN 302 636-5-1, section 7.2. print-geonet.c,
/// print_btp.
fn print_btp(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let dst = get_be_u16(bp, 0)?;
    nd_print!(ndo, "; BTP Dst:{dst}")?;
    let src = get_be_u16(bp, 2)?;
    nd_print!(ndo, " Src:{src}")
}

/// print-geonet.c, print_long_pos_vector.
fn print_long_pos_vector(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let addr = get_linkaddr_string(ndo, bp, 0, LinkAddr::Other, GEONET_ADDR_LEN)?;
    nd_print!(ndo, "GN_ADDR:{addr} ")?;
    let lat = get_be_u32(bp, 12)?;
    nd_print!(ndo, "lat:{lat} ")?;
    let lon = get_be_u32(bp, 16)?;
    nd_print!(ndo, "lon:{lon}")
}

/// The name of the header type and subtype. print-geonet.c, geonet_print.
fn hdr_type_txt(hdr_type: u8, hdr_subtype: u8) -> &'static str {
    match (hdr_type, hdr_subtype) {
        (0, _) => "Any",
        (1, _) => "Beacon",
        (2, _) => "GeoUnicast",
        (3, 0) => "GeoAnycastCircle",
        (3, 1) => "GeoAnycastRect",
        (3, 2) => "GeoAnycastElipse",
        (4, 0) => "GeoBroadcastCircle",
        (4, 1) => "GeoBroadcastRect",
        (4, 2) => "GeoBroadcastElipse",
        (5, 0) => "TopoScopeBcast-SH",
        (5, 1) => "TopoScopeBcast-MH",
        (6, 0) => "LocService-Request",
        (6, 1) => "LocService-Reply",
        _ => "Unknown",
    }
}

/// The size of the extended header for the types that the original knows
/// how to skip. print-geonet.c, geonet_print.
fn extended_hdr_size(hdr_type: u8, hdr_subtype: u8) -> Option<u32> {
    match (hdr_type, hdr_subtype) {
        (0 | 1, _) | (5, 0) => Some(0),
        (5, 1) => Some(68 - COMMON_HDR_LEN),
        _ => None,
    }
}

/// Prints the GeoNetworking packet of `length` bytes at `bp`, sent from
/// the link-layer address `src`. print-geonet.c, geonet_print.
pub fn geonet_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    src: Option<&LladdrInfo>,
) -> PrintResult {
    ndo.protocol = "geonet";
    nd_print!(ndo, "GeoNet ")?;
    if let Some(src) = src {
        let src = src.string(ndo)?;
        nd_print!(ndo, "src:{src}")?;
    }
    nd_print!(ndo, "; ")?;

    // The common header.
    if length < COMMON_HDR_LEN {
        nd_print!(ndo, " (common header length {length} < 36)")?;
        return nd_print_invalid(ndo);
    }
    let first = get_u8(bp, 0)?;
    let (version, next_hdr) = (first >> 4, first & 0x0f);
    let second = get_u8(bp, 1)?;
    let (hdr_type, hdr_subtype) = (second >> 4, second & 0x0f);
    let payload_length = get_be_u16(bp, 4)?;
    let hop_limit = get_u8(bp, 7)?;
    let next_hdr_txt = match next_hdr {
        0 => "Any",
        1 => "BTP-A",
        2 => "BTP-B",
        3 => "IPv6",
        _ => "Unknown",
    };
    nd_print!(ndo, "v:{version} ")?;
    nd_print!(ndo, "NH:{next_hdr}-{next_hdr_txt} ")?;
    let name = hdr_type_txt(hdr_type, hdr_subtype);
    nd_print!(ndo, "HT:{hdr_type}-{hdr_subtype}-{name} ")?;
    nd_print!(ndo, "HopLim:{hop_limit} ")?;
    nd_print!(ndo, "Payload:{payload_length} ")?;
    print_long_pos_vector(ndo, after(bp, 8))?;
    tcheck_len_longjmp(bp, 0, COMMON_HDR_LEN as usize)?;
    let mut length = length - COMMON_HDR_LEN;
    let mut bp = after(bp, COMMON_HDR_LEN as usize);

    // The extended headers, which the original skips only for some types.
    if let Some(hdr_size) = extended_hdr_size(hdr_type, hdr_subtype) {
        if length < hdr_size {
            nd_print!(ndo, " (header size {hdr_size} > {length})")?;
            return nd_print_invalid(ndo);
        }
        tcheck_len_longjmp(bp, 0, hdr_size as usize)?;
        length -= hdr_size;
        bp = after(bp, hdr_size as usize);
        if let 1 | 2 = next_hdr {
            // BTP-A or BTP-B.
            if length < 4 {
                nd_print!(ndo, " (BTP length {length} < 4)")?;
                return nd_print_invalid(ndo);
            }
            print_btp(ndo, bp)?;
            length -= 4;
            bp = after(bp, 4);
            if length >= 2 {
                print_btp_body(ndo, bp)?;
            }
        }
    }

    // The user data.
    if ndo.vflag != 0 {
        nd_default_print(ndo, bp, length)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::addrtoname::get_etheraddr_string;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, read, values};

    const MAC: [u8; 6] = [0, 1, 2, 3, 4, 5];

    fn print(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let src = LladdrInfo {
                addr_string: get_etheraddr_string,
                addr: &MAC,
            };
            result = geonet_print(&mut ndo, data, length, Some(&src));
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// A common header of the given types with a BTP-A header after it.
    fn packet(types: u8) -> Vec<u8> {
        let mut data = vec![0x11, types, 0, 0, 0, 9, 0, 1];
        data.extend([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);
        data.extend([0; 4]);
        data.extend(5u32.to_be_bytes());
        data.extend(6u32.to_be_bytes());
        data.resize(36, 0);
        data.extend([0x07, 0xd1, 0x00, 0x00, 1, 0]);
        data
    }

    #[test]
    fn tables_match_the_original() {
        let source = read("print-geonet.c");
        let defines = c_constants(&[&source]);
        assert_eq!(
            defines.get("GEONET_ADDR_LEN"),
            Some(&(GEONET_ADDR_LEN as u64))
        );
        assert_eq!(
            values(MSG_TYPE_VALUES),
            c_table_values(&source, "msg_type_values", &defines)
        );
    }

    #[test]
    fn packets() {
        let data = packet(0x10);
        let (text, result) = print(&data, 42, 0);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "GeoNet src:00:01:02:03:04:05; v:1 NH:1-BTP-A HT:1-0-Beacon HopLim:1 \
             Payload:9 GN_ADDR:aa:bb:cc:dd:ee:ff:01:02 lat:5 lon:6; BTP Dst:2001 \
             Src:0; ItsPduHeader v:1 t:0-CAM"
        );
        // A message type the original does not know, and the data after it.
        let mut data = packet(0x50);
        data[41] = 7;
        data.push(0xab);
        let (text, result) = print(&data, 43, 1);
        assert!(result.is_ok());
        assert!(
            text.contains("HT:5-0-TopoScopeBcast-SH ")
                && text.contains("t:7-unknown (7)\n\t0x0000:  0107 ab"),
            "{text}"
        );
        // A unicast header is not skipped, so no BTP header is printed.
        let (text, _) = print(&packet(0x20), 42, 0);
        assert!(
            text.ends_with(
                "HT:2-0-GeoUnicast HopLim:1 Payload:9 GN_ADDR:aa:bb:cc:dd:ee:ff:01:02 lat:5 lon:6"
            ),
            "{text}"
        );
    }

    #[test]
    fn invalid_packets() {
        let (text, result) = print(&[0; 10], 35, 0);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "GeoNet src:00:01:02:03:04:05;  (common header length 35 < 36) (invalid)"
        );
        // The multi-hop broadcast has 32 more bytes of header.
        let (text, _) = print(&packet(0x51), 42, 0);
        assert!(
            text.ends_with(" lon:6 (header size 32 > 6) (invalid)"),
            "{text}"
        );
        let (text, _) = print(&packet(0x10)[..39], 39, 0);
        assert!(
            text.ends_with(" lon:6 (BTP length 3 < 4) (invalid)"),
            "{text}"
        );
        let (text, result) = print(&packet(0x10)[..30], 42, 0);
        assert!(text.ends_with(" lon:6"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
