// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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
// Original code by Greg Stark <gsstark@mit.edu>

//! PPP over Ethernet (PPPoE). print-pppoe.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_bytes, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print_ppp::ppp_print;
use crate::util_print::{nd_print_invalid, tok2str};

const PPPOE_PADI: u8 = 0x09;
const PPPOE_PADO: u8 = 0x07;
const PPPOE_PADR: u8 = 0x19;
const PPPOE_PADS: u8 = 0x65;
const PPPOE_PADT: u8 = 0xa7;

/// Code 0 is PPP data, with an empty name.
const PPPOECODE2STR: &[(u8, &str)] = &[
    (PPPOE_PADI, "PADI"),
    (PPPOE_PADO, "PADO"),
    (PPPOE_PADR, "PADR"),
    (PPPOE_PADS, "PADS"),
    (PPPOE_PADT, "PADT"),
    (0, ""),
];

const PPPOE_EOL: u16 = 0;
const PPPOE_SERVICE_NAME: u16 = 0x0101;
const PPPOE_AC_NAME: u16 = 0x0102;
const PPPOE_HOST_UNIQ: u16 = 0x0103;
const PPPOE_AC_COOKIE: u16 = 0x0104;
const PPPOE_VENDOR: u16 = 0x0105;
const PPPOE_RELAY_SID: u16 = 0x0110;
const PPPOE_MAX_PAYLOAD: u16 = 0x0120;
const PPPOE_SERVICE_NAME_ERROR: u16 = 0x0201;
const PPPOE_AC_SYSTEM_ERROR: u16 = 0x0202;
const PPPOE_GENERIC_ERROR: u16 = 0x0203;

const PPPOETAG2STR: &[(u16, &str)] = &[
    (PPPOE_EOL, "EOL"),
    (PPPOE_SERVICE_NAME, "Service-Name"),
    (PPPOE_AC_NAME, "AC-Name"),
    (PPPOE_HOST_UNIQ, "Host-Uniq"),
    (PPPOE_AC_COOKIE, "AC-Cookie"),
    (PPPOE_VENDOR, "Vendor-Specific"),
    (PPPOE_RELAY_SID, "Relay-Session-ID"),
    (PPPOE_MAX_PAYLOAD, "PPP-Max-Payload"),
    (PPPOE_SERVICE_NAME_ERROR, "Service-Name-Error"),
    (PPPOE_AC_SYSTEM_ERROR, "AC-System-Error"),
    (PPPOE_GENERIC_ERROR, "Generic-Error"),
];

const PPPOE_HDRLEN: u32 = 6;
/// The size of the buffer of a tag value printed as text, with its NUL.
const MAXTAGPRINT: usize = 80;

/// The printer for `DLT_PPP_ETHER`. print-pppoe.c, pppoe_if_print.
pub fn pppoe_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "pppoe";
    let hdrlen = pppoe_print(ndo, p, h.len)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

fn tag_name(tag_type: u16) -> String {
    match tok2str(PPPOETAG2STR, tag_type) {
        Some(name) => name.to_string(),
        None => format!("TAG-0x{tag_type:x}"),
    }
}

/// Prints the PPPoE packet of `length` bytes at `bp` and returns the
/// length of its headers. print-pppoe.c, pppoe_print.
pub fn pppoe_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<u32, Stop> {
    ndo.protocol = "pppoe";
    if length < PPPOE_HDRLEN {
        nd_print!(ndo, " (length {length} < {PPPOE_HDRLEN})")?;
        nd_print_invalid(ndo)?;
        return Ok(0);
    }
    let length = length - PPPOE_HDRLEN;
    tcheck_len_longjmp(bp, 0, PPPOE_HDRLEN as usize)?;
    let first = get_u8(bp, 0)?;
    let pppoe_ver = first >> 4;
    let pppoe_type = first & 0x0f;
    let pppoe_code = get_u8(bp, 1)?;
    let pppoe_sessionid = get_be_u16(bp, 2)?;
    let mut pppoe_length = u32::from(get_be_u16(bp, 4)?);
    let payload = after(bp, PPPOE_HDRLEN as usize);
    if pppoe_ver != 1 {
        nd_print!(ndo, " [ver {pppoe_ver}]")?;
    }
    if pppoe_type != 1 {
        nd_print!(ndo, " [type {pppoe_type}]")?;
    }
    match tok2str(PPPOECODE2STR, pppoe_code) {
        Some(name) => nd_print!(ndo, "PPPoE {name}")?,
        None => nd_print!(ndo, "PPPoE PAD-{pppoe_code:x}")?,
    }
    if pppoe_code == PPPOE_PADI && pppoe_length > 1484 - PPPOE_HDRLEN {
        nd_print!(ndo, " [len {pppoe_length}!]")?;
    }
    if pppoe_length > length {
        nd_print!(ndo, " [len {pppoe_length} > {length}!]")?;
        pppoe_length = length;
    }
    if pppoe_sessionid != 0 {
        nd_print!(ndo, " [ses 0x{pppoe_sessionid:x}]")?;
    }
    if pppoe_code == 0 {
        nd_print!(ndo, " ")?;
        return Ok(PPPOE_HDRLEN + ppp_print(ndo, payload, pppoe_length)?);
    }
    // PPP session packets have no tags. The loop ends after an EOL tag.
    let mut tag_type = 0xffff;
    let mut p = 0usize;
    while tag_type != 0 && p < pppoe_length as usize {
        tag_type = get_be_u16(payload, p)?;
        let tag_len = usize::from(get_be_u16(payload, p + 2)?);
        p += 4;
        if tag_len == 0 {
            nd_print!(ndo, " [{}]", tag_name(tag_type))?;
            continue;
        }
        let value = get_bytes(payload, p, tag_len)?;
        let shown = value.get(..MAXTAGPRINT - 1).unwrap_or(value);
        let printable = shown.iter().filter(|&&c| c == b' ' || c.is_ascii_graphic());
        let ascii_count = printable.count();
        if ascii_count > shown.len() - ascii_count {
            let text: String = shown
                .iter()
                .map(|&c| {
                    if c == b' ' || c.is_ascii_graphic() {
                        char::from(c)
                    } else {
                        '.'
                    }
                })
                .collect();
            nd_print!(ndo, " [{} \"{text}\"]", tag_name(tag_type))?;
        } else {
            nd_print!(ndo, " [{} 0x", tag_name(tag_type))?;
            for c in value {
                nd_print!(ndo, "{c:02X}")?;
            }
            nd_print!(ndo, "]")?;
        }
        p += tag_len;
    }
    Ok(PPPOE_HDRLEN)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_enums, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], length: u32) -> (String, Result<u32, Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            result = pppoe_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32);
        assert!(result.is_ok(), "{text}");
        text
    }

    fn packet(first: u8, code: u8, session: u16, tags: &[u8]) -> Vec<u8> {
        let mut data = vec![first, code];
        data.extend(session.to_be_bytes());
        data.extend((tags.len() as u16).to_be_bytes());
        data.extend(tags);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-pppoe.c");
        let mut defines = crate::upstream_test::c_constants(&[&source]);
        defines.extend(c_enums(&source));
        let constants = module_constants(include_str!("print_pppoe.rs"));
        assert_eq!(constants.len(), 18);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(PPPOECODE2STR),
            c_table_values(&source, "pppoecode2str", &defines)
        );
        assert_eq!(
            values(PPPOETAG2STR),
            c_table_values(&source, "pppoetag2str", &defines)
        );
    }

    #[test]
    fn discovery_tags() {
        let mut tags = vec![0x01, 0x01, 0, 0, 0x01, 0x02, 0, 3];
        tags.extend(b"isp");
        tags.extend([0x01, 0x03, 0, 3, 1, 2, b'a', 0x09, 0x99, 0, 0]);
        tags.extend([0, 0, 0, 0, 0x01, 0x01, 0, 0]);
        assert_eq!(
            print(&packet(0x11, PPPOE_PADO, 0, &tags)),
            "PPPoE PADO [Service-Name] [AC-Name \"isp\"] [Host-Uniq 0x010261] \
             [TAG-0x999] [EOL]"
        );
        let mut long = vec![0x01, 0x01, 0, 100];
        long.extend([b'x'; 100]);
        let text = print(&packet(0x11, PPPOE_PADI, 0, &long));
        assert_eq!(
            text,
            format!("PPPoE PADI [Service-Name \"{}\"]", "x".repeat(79))
        );
    }

    #[test]
    fn header_oddities() {
        let mut data = packet(0x22, 0x33, 0x1234, &[]);
        data[4] = 0x09;
        assert_eq!(
            print(&data),
            " [ver 2] [type 2]PPPoE PAD-33 [len 2304 > 0!] [ses 0x1234]"
        );
        let mut data = packet(0x11, PPPOE_PADI, 0, &[]);
        data[4..6].copy_from_slice(&1479u16.to_be_bytes());
        assert!(print(&data).starts_with("PPPoE PADI [len 1479!] [len 1479 > 0!]"));
        let (text, result) = print_with(&[0x11], 5);
        assert_eq!(text, " (length 5 < 6) (invalid)");
        assert_eq!(result.ok(), Some(0));
    }

    #[test]
    fn the_end_of_the_capture_stops_the_packet() {
        let mut tags = vec![0x01, 0x02, 0, 3];
        tags.extend(b"isp");
        let data = packet(0x11, PPPOE_PADO, 0, &tags);
        for end in 0..data.len() {
            let (text, result) = print_with(&data[..end], data.len() as u32);
            assert!(matches!(result, Err(Stop::Truncated)), "{end} {text}");
            assert!(!text.contains("isp"), "{text}");
        }
    }
}
