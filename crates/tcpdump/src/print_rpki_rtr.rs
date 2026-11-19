// Copyright (c) 1998-2011 The TCPDUMP project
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

//! Resource Public Key Infrastructure (RPKI) to Router Protocol, RFC 6810.
//! print-rpki-rtr.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{nd_print_invalid, nd_printn, print_unknown_data, tok2str};

const RPKI_RTR_SERIAL_NOTIFY_PDU: u8 = 0;
const RPKI_RTR_SERIAL_QUERY_PDU: u8 = 1;
const RPKI_RTR_RESET_QUERY_PDU: u8 = 2;
const RPKI_RTR_CACHE_RESPONSE_PDU: u8 = 3;
const RPKI_RTR_IPV4_PREFIX_PDU: u8 = 4;
const RPKI_RTR_IPV6_PREFIX_PDU: u8 = 6;
const RPKI_RTR_END_OF_DATA_PDU: u8 = 7;
const RPKI_RTR_CACHE_RESET_PDU: u8 = 8;
const RPKI_RTR_ERROR_REPORT_PDU: u8 = 10;

const RPKI_RTR_PDU_VALUES: &[(u8, &str)] = &[
    (RPKI_RTR_SERIAL_NOTIFY_PDU, "Serial Notify"),
    (RPKI_RTR_SERIAL_QUERY_PDU, "Serial Query"),
    (RPKI_RTR_RESET_QUERY_PDU, "Reset Query"),
    (RPKI_RTR_CACHE_RESPONSE_PDU, "Cache Response"),
    (RPKI_RTR_IPV4_PREFIX_PDU, "IPV4 Prefix"),
    (RPKI_RTR_IPV6_PREFIX_PDU, "IPV6 Prefix"),
    (RPKI_RTR_END_OF_DATA_PDU, "End of Data"),
    (RPKI_RTR_CACHE_RESET_PDU, "Cache Reset"),
    (RPKI_RTR_ERROR_REPORT_PDU, "Error Report"),
];

const RPKI_RTR_ERROR_CODES: &[(u16, &str)] = &[
    (0, "Corrupt Data"),
    (1, "Internal Error"),
    (2, "No Data Available"),
    (3, "Invalid Request"),
    (4, "Unsupported Protocol Version"),
    (5, "Unsupported PDU Type"),
    (6, "Withdrawal of Unknown Record"),
    (7, "Duplicate Announcement Received"),
];

/// The sizes of the PDU header, of the prefix PDUs and of the start of
/// the error report, after the structures of print-rpki-rtr.c.
const PDU_HEADER_LEN: u32 = 8;
const IPV4_PREFIX_PDU_LEN: u32 = 20;
const IPV6_PREFIX_PDU_LEN: u32 = 32;

/// A newline, a tab for each 8 of `indent` and a space for the rest.
/// print-rpki-rtr.c, indent_string.
fn indent_string(indent: u32) -> String {
    // The original builds the string in a buffer of 20 bytes and returns
    // it empty when it does not fit.
    if 20 < indent / 8 + indent % 8 + 2 {
        return String::new();
    }
    let mut text = String::from("\n");
    text.extend(std::iter::repeat_n('\t', (indent / 8) as usize));
    text.extend(std::iter::repeat_n(' ', (indent % 8) as usize));
    text
}

/// Why a PDU ends early. `Invalid` is the label `invalid` of the
/// original.
enum Fail {
    Invalid,
    Stop(Stop),
}

impl From<Stop> for Fail {
    fn from(stop: Stop) -> Self {
        Fail::Stop(stop)
    }
}

impl From<crate::netdissect::Truncated> for Fail {
    fn from(truncated: crate::netdissect::Truncated) -> Self {
        Fail::Stop(truncated.into())
    }
}

/// `ND_TCHECK_LEN` for a length of the PDU, which stops the packet.
fn tcheck(tptr: &[u8], len: u32) -> Result<(), Stop> {
    Ok(tcheck_len(
        tptr,
        0,
        usize::try_from(len).unwrap_or(usize::MAX),
    )?)
}

/// Prints a single PDU from the `len` bytes at `tptr` and returns how
/// many it took. print-rpki-rtr.c, rpki_rtr_pdu_print.
fn rpki_rtr_pdu_print(
    ndo: &mut Netdissect,
    tptr: &[u8],
    len: u32,
    recurse: bool,
    indent: u32,
) -> Result<u32, Stop> {
    match pdu_print(ndo, tptr, len, recurse, indent) {
        Ok(pdu_len) => Ok(pdu_len),
        Err(Fail::Invalid) => {
            nd_print_invalid(ndo)?;
            tcheck(tptr, len)?;
            Ok(len)
        }
        Err(Fail::Stop(stop)) => Err(stop),
    }
}

fn pdu_print(
    ndo: &mut Netdissect,
    tptr: &[u8],
    len: u32,
    recurse: bool,
    indent: u32,
) -> Result<u32, Fail> {
    if len < PDU_HEADER_LEN {
        nd_print!(ndo, "({len} bytes is too few to decode)")?;
        return Err(Fail::Invalid);
    }
    let pdu_ver = get_u8(tptr, 0)?;
    if pdu_ver != 0 {
        // A PDU of another version has no known length, and the rest of
        // the data goes with it.
        nd_print!(ndo, "{}RPKI-RTRv{pdu_ver} (unknown)", indent_string(8))?;
        return Ok(len);
    }
    let pdu_type = get_u8(tptr, 1)?;
    let pdu_len = get_be_u32(tptr, 4)?;
    // The cases check the bounds with `pdu_len`, so that the start of a
    // cut error report or encapsulated PDU prints.
    nd_print!(
        ndo,
        "{}RPKI-RTRv{pdu_ver}, {} PDU ({pdu_type}), length: {pdu_len}",
        indent_string(8),
        tok2str(RPKI_RTR_PDU_VALUES, pdu_type).unwrap_or("Unknown")
    )?;
    if pdu_len < PDU_HEADER_LEN || pdu_len > len {
        return Err(Fail::Invalid);
    }
    let mut hexdump = false;
    match pdu_type {
        RPKI_RTR_SERIAL_NOTIFY_PDU | RPKI_RTR_SERIAL_QUERY_PDU | RPKI_RTR_END_OF_DATA_PDU => {
            if pdu_len != PDU_HEADER_LEN + 4 {
                return Err(Fail::Invalid);
            }
            let session_id = get_be_u16(tptr, 2)?;
            let serial = get_be_u32(tptr, 8)?;
            nd_print!(
                ndo,
                "{}Session ID: 0x{session_id:04x}, Serial: {serial}",
                indent_string(indent + 2)
            )?;
        }
        RPKI_RTR_RESET_QUERY_PDU | RPKI_RTR_CACHE_RESET_PDU => {
            if pdu_len != PDU_HEADER_LEN {
                return Err(Fail::Invalid);
            }
        }
        RPKI_RTR_CACHE_RESPONSE_PDU => {
            if pdu_len != PDU_HEADER_LEN {
                return Err(Fail::Invalid);
            }
            let session_id = get_be_u16(tptr, 2)?;
            nd_print!(
                ndo,
                "{}Session ID: 0x{session_id:04x}",
                indent_string(indent + 2)
            )?;
        }
        RPKI_RTR_IPV4_PREFIX_PDU | RPKI_RTR_IPV6_PREFIX_PDU => {
            let (want, family, prefix) = if pdu_type == RPKI_RTR_IPV4_PREFIX_PDU {
                (
                    IPV4_PREFIX_PDU_LEN,
                    "IPv4",
                    get_ipaddr_string(ndo, tptr, 12),
                )
            } else {
                (
                    IPV6_PREFIX_PDU_LEN,
                    "IPv6",
                    get_ip6addr_string(ndo, tptr, 12),
                )
            };
            if pdu_len != want {
                return Err(Fail::Invalid);
            }
            let prefix = prefix?;
            let prefix_length = get_u8(tptr, 9)?;
            let max_length = get_u8(tptr, 10)?;
            let origin_as = get_be_u32(tptr, want as usize - 4)?;
            let flags = get_u8(tptr, 8)?;
            nd_print!(
                ndo,
                "{}{family} Prefix {prefix}/{prefix_length}-{max_length}, \
                 origin-as {origin_as}, flags 0x{flags:02x}",
                indent_string(indent + 2)
            )?;
        }
        RPKI_RTR_ERROR_REPORT_PDU => error_report_print(ndo, tptr, pdu_len, recurse, indent)?,
        _ => {
            tcheck(tptr, pdu_len)?;
            hexdump = true;
        }
    }
    if ndo.vflag > 1 || (ndo.vflag != 0 && hexdump) {
        print_unknown_data(ndo, tptr, 0, "\n\t  ", pdu_len)?;
    }
    Ok(pdu_len)
}

/// The error code, the PDU in error and the text of an error report.
/// print-rpki-rtr.c, rpki_rtr_pdu_print.
fn error_report_print(
    ndo: &mut Netdissect,
    tptr: &[u8],
    pdu_len: u32,
    recurse: bool,
    indent: u32,
) -> Result<(), Fail> {
    // The lengths add up in unsigned arithmetic like in the original.
    let mut tlen = PDU_HEADER_LEN;
    if pdu_len < tlen + 4 {
        return Err(Fail::Invalid);
    }
    let encapsulated_pdu_length = get_be_u32(tptr, 8)?;
    tlen += 4;
    let error_code = get_be_u16(tptr, 2)?;
    nd_print!(
        ndo,
        "{}Error code: {} ({error_code}), Encapsulated PDU length: {encapsulated_pdu_length}",
        indent_string(indent + 2),
        tok2str(RPKI_RTR_ERROR_CODES, error_code).unwrap_or("Unknown")
    )?;
    if encapsulated_pdu_length != 0 {
        // Error reports may nest, and only the two outermost layers print.
        if pdu_len < tlen.wrapping_add(encapsulated_pdu_length) {
            return Err(Fail::Invalid);
        }
        if !recurse {
            tcheck(tptr, tlen.wrapping_add(encapsulated_pdu_length))?;
        } else {
            nd_print!(
                ndo,
                "{}-----encapsulated PDU-----",
                indent_string(indent + 4)
            )?;
            rpki_rtr_pdu_print(
                ndo,
                after(tptr, tlen as usize),
                encapsulated_pdu_length,
                false,
                indent + 2,
            )?;
        }
        tlen = tlen.wrapping_add(encapsulated_pdu_length);
    }
    if pdu_len < tlen.wrapping_add(4) {
        return Err(Fail::Invalid);
    }
    let text_length = get_be_u32(tptr, tlen as usize)?;
    tlen = tlen.wrapping_add(4);
    if text_length != 0 {
        if pdu_len < tlen.wrapping_add(text_length) {
            return Err(Fail::Invalid);
        }
        nd_print!(ndo, "{}Error text: ", indent_string(indent + 2))?;
        nd_printn(ndo, tptr, tlen as usize, text_length)?;
    }
    Ok(())
}

/// Prints the PDUs of `len` bytes at `pptr`. print-rpki-rtr.c,
/// rpki_rtr_print.
pub fn rpki_rtr_print(ndo: &mut Netdissect, pptr: &[u8], mut len: u32) -> PrintResult {
    ndo.protocol = "rpki_rtr";
    if ndo.vflag == 0 {
        return nd_print!(ndo, ", RPKI-RTR");
    }
    let mut pptr = pptr;
    while len != 0 {
        let pdu_len = rpki_rtr_pdu_print(ndo, pptr, len, true, 8)?;
        len -= pdu_len;
        pptr = after(pptr, pdu_len as usize);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], len: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            result = rpki_rtr_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32, 1);
        assert!(result.is_ok(), "{text}");
        text
    }

    fn pdu(pdu_type: u8, word: u16, body: &[u8]) -> Vec<u8> {
        let mut data = vec![0, pdu_type];
        data.extend(word.to_be_bytes());
        data.extend((8 + body.len() as u32).to_be_bytes());
        data.extend(body);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-rpki-rtr.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_rpki_rtr.rs"));
        let sizes = [
            "PDU_HEADER_LEN",
            "IPV4_PREFIX_PDU_LEN",
            "IPV6_PREFIX_PDU_LEN",
        ];
        assert_eq!(constants.len(), 9 + sizes.len());
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        assert_eq!(
            values(RPKI_RTR_PDU_VALUES),
            c_table_values(&source, "rpki_rtr_pdu_values", &defines)
        );
        assert_eq!(
            values(RPKI_RTR_ERROR_CODES),
            c_table_values(&source, "rpki_rtr_error_codes", &defines)
        );
    }

    #[test]
    fn indents() {
        assert_eq!(indent_string(8), "\n\t");
        assert_eq!(indent_string(10), "\n\t  ");
        assert_eq!(indent_string(12), "\n\t    ");
        assert_eq!(indent_string(0), "\n");
        assert_eq!(indent_string(150), "");
    }

    #[test]
    fn every_kind_of_pdu() {
        let mut data = pdu(0, 0x1234, &7u32.to_be_bytes());
        data.extend(pdu(2, 0, &[]));
        data.extend(pdu(3, 0xabcd, &[]));
        data.extend(pdu(4, 0, &[1, 24, 32, 0, 10, 0, 0, 0, 0, 0, 0xfd, 0xe8]));
        let mut v6 = vec![0, 48, 64, 0, 0x20, 0x01, 0x0d, 0xb8];
        v6.extend([0; 12]);
        v6.extend(65000u32.to_be_bytes());
        data.extend(pdu(6, 0, &v6));
        data.extend(pdu(9, 0, &[0xaa]));
        assert_eq!(
            print(&data),
            "\n\tRPKI-RTRv0, Serial Notify PDU (0), length: 12\n\t  Session ID: 0x1234, Serial: 7\
             \n\tRPKI-RTRv0, Reset Query PDU (2), length: 8\
             \n\tRPKI-RTRv0, Cache Response PDU (3), length: 8\n\t  Session ID: 0xabcd\
             \n\tRPKI-RTRv0, IPV4 Prefix PDU (4), length: 20\
             \n\t  IPv4 Prefix 10.0.0.0/24-32, origin-as 65000, flags 0x01\
             \n\tRPKI-RTRv0, IPV6 Prefix PDU (6), length: 32\
             \n\t  IPv6 Prefix 2001:db8::/48-64, origin-as 65000, flags 0x00\
             \n\tRPKI-RTRv0, Unknown PDU (9), length: 9\n\t  0x0000:  0009 0000 0000 0009 aa"
        );
        assert_eq!(print_with(&data, 12, 0).0, ", RPKI-RTR");
    }

    #[test]
    fn error_reports_nest_two_layers() {
        let inner = pdu(10, 1, &[0, 0, 0, 0, 0, 0, 0, 0]);
        let mut body = (inner.len() as u32).to_be_bytes().to_vec();
        body.extend(&inner);
        body.extend(3u32.to_be_bytes());
        body.extend(b"bad");
        assert_eq!(
            print(&pdu(10, 7, &body)),
            "\n\tRPKI-RTRv0, Error Report PDU (10), length: 35\
             \n\t  Error code: Duplicate Announcement Received (7), Encapsulated PDU length: 16\
             \n\t    -----encapsulated PDU-----\
             \n\tRPKI-RTRv0, Error Report PDU (10), length: 16\
             \n\t    Error code: Internal Error (1), Encapsulated PDU length: 0\
             \n\t  Error text: bad"
        );
    }

    #[test]
    fn invalid_pdus() {
        assert_eq!(
            print(&[0, 0, 0]),
            "(3 bytes is too few to decode) (invalid)"
        );
        assert_eq!(
            print(&[1, 0, 0, 0, 0, 0, 0, 8, 5]),
            "\n\tRPKI-RTRv1 (unknown)"
        );
        assert_eq!(
            print(&pdu(2, 0, &[0])),
            "\n\tRPKI-RTRv0, Reset Query PDU (2), length: 9 (invalid)"
        );
        // The length of the PDU past the data takes the rest.
        let mut data = pdu(2, 0, &[]);
        data[7] = 50;
        assert_eq!(
            print(&data),
            "\n\tRPKI-RTRv0, Reset Query PDU (2), length: 50 (invalid)"
        );
        // A huge encapsulated length wraps around like in the original.
        let mut body = 0xffff_fffcu32.to_be_bytes().to_vec();
        body.extend([0; 4]);
        let (text, _) = print_with(&pdu(10, 0, &body), 16, 1);
        assert!(text.contains("-----encapsulated PDU-----"), "{text}");
    }

    #[test]
    fn the_end_of_the_capture_stops_the_packet() {
        let full = pdu(4, 0, &[1, 24, 32, 0, 10, 0, 0, 0, 0, 0, 0xfd, 0xe8]);
        for end in 0..full.len() {
            let (text, result) = print_with(&full[..end], 20, 1);
            assert!(matches!(result, Err(Stop::Truncated)), "{end} {text}");
            assert!(!text.contains("Prefix 10"), "{text}");
        }
    }
}
