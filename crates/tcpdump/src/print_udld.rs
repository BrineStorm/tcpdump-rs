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
// Original code by Carles Kishimoto <carles.kishimoto@gmail.com>
//
// specification: RFC 5171

//! Cisco UniDirectional Link Detection (UDLD), RFC 5171. print-udld.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{bittok2str_or, nd_print_invalid, nd_printjnp, nd_printn_get, tok2str};

const UDLD_HEADER_LEN: u32 = 4;
const UDLD_TLV_HEADER_LEN: u16 = 4;

const UDLD_DEVICE_ID_TLV: u16 = 0x0001;
const UDLD_PORT_ID_TLV: u16 = 0x0002;
const UDLD_ECHO_TLV: u16 = 0x0003;
const UDLD_MESSAGE_INTERVAL_TLV: u16 = 0x0004;
const UDLD_TIMEOUT_INTERVAL_TLV: u16 = 0x0005;
const UDLD_DEVICE_NAME_TLV: u16 = 0x0006;
const UDLD_SEQ_NUMBER_TLV: u16 = 0x0007;

const UDLD_TLV_VALUES: &[(u16, &str)] = &[
    (UDLD_DEVICE_ID_TLV, "Device-ID TLV"),
    (UDLD_PORT_ID_TLV, "Port-ID TLV"),
    (UDLD_ECHO_TLV, "Echo TLV"),
    (UDLD_MESSAGE_INTERVAL_TLV, "Message Interval TLV"),
    (UDLD_TIMEOUT_INTERVAL_TLV, "Timeout Interval TLV"),
    (UDLD_DEVICE_NAME_TLV, "Device Name TLV"),
    (UDLD_SEQ_NUMBER_TLV, "Sequence Number TLV"),
];

const UDLD_CODE_VALUES: &[(u8, &str)] = &[
    (0x00, "Reserved"),
    (0x01, "Probe message"),
    (0x02, "Echo message"),
    (0x03, "Flush message"),
];

const UDLD_FLAGS_BITMAP_STR: &[(u8, &str)] = &[
    (1 << 0, "RT"),
    (1 << 1, "RSY"),
    (1 << 2, "MBZ-2"),
    (1 << 3, "MBZ-3"),
    (1 << 4, "MBZ-4"),
    (1 << 5, "MBZ-5"),
    (1 << 6, "MBZ-6"),
    (1 << 7, "MBZ-7"),
];

/// The end of the original at its label `invalid`, which checks the rest
/// of the packet after saying it is invalid.
fn invalid(ndo: &mut Netdissect, tptr: &[u8], length: u32) -> PrintResult {
    nd_print_invalid(ndo)?;
    Ok(tcheck_len(tptr, 0, length as usize)?)
}

/// Prints the UDLD message of `length` bytes at `tptr`. print-udld.c,
/// udld_print.
pub fn udld_print(ndo: &mut Netdissect, tptr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "udld";
    if length < UDLD_HEADER_LEN {
        return invalid(ndo, tptr, length);
    }
    let first = get_u8(tptr, 0)?;
    let (ver, code) = ((first & 0xe0) >> 5, first & 0x1f);
    let flags = get_u8(tptr, 1)?;
    let code_name = tok2str(UDLD_CODE_VALUES, code).unwrap_or("Reserved");
    let flag_names = bittok2str_or(UDLD_FLAGS_BITMAP_STR, flags.into(), "none");
    nd_print!(
        ndo,
        "UDLDv{ver}, Code {code_name} ({code:x}), Flags [{flag_names}] (0x{flags:02x}), \
         length {length}"
    )?;
    if ndo.vflag < 1 {
        // Only the version and the code without -v.
        return Ok(tcheck_len(tptr, 2, (length - 2) as usize)?);
    }
    nd_print!(
        ndo,
        "\n\tChecksum 0x{:04x} (unverified)",
        get_be_u16(tptr, 2)?
    )?;
    let mut tptr = after(tptr, UDLD_HEADER_LEN as usize);
    let mut length = length - UDLD_HEADER_LEN;
    while length != 0 {
        if length < u32::from(UDLD_TLV_HEADER_LEN) {
            return invalid(ndo, tptr, length);
        }
        let tlv_type = get_be_u16(tptr, 0)?;
        let len = get_be_u16(tptr, 2)?;
        tptr = after(tptr, usize::from(UDLD_TLV_HEADER_LEN));
        length -= u32::from(UDLD_TLV_HEADER_LEN);
        let name = tok2str(UDLD_TLV_VALUES, tlv_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t{name} (0x{tlv_type:04x}) TLV, length {len}")?;
        // A length that covers no value would loop forever.
        if len <= UDLD_TLV_HEADER_LEN {
            return invalid(ndo, tptr, length);
        }
        let len = len - UDLD_TLV_HEADER_LEN;
        if length < u32::from(len) {
            return invalid(ndo, tptr, length);
        }
        match tlv_type {
            UDLD_DEVICE_ID_TLV | UDLD_PORT_ID_TLV | UDLD_DEVICE_NAME_TLV => {
                nd_print!(ndo, ", ")?;
                nd_printjnp(ndo, tptr, 0, len.into())?;
            }
            UDLD_ECHO_TLV => {
                nd_print!(ndo, ", ")?;
                nd_printn_get(ndo, tptr, 0, len.into())?;
            }
            UDLD_MESSAGE_INTERVAL_TLV | UDLD_TIMEOUT_INTERVAL_TLV => {
                if len != 1 {
                    return invalid(ndo, tptr, length);
                }
                nd_print!(ndo, ", {}s", get_u8(tptr, 0)?)?;
            }
            UDLD_SEQ_NUMBER_TLV => {
                if len != 4 {
                    return invalid(ndo, tptr, length);
                }
                nd_print!(ndo, ", {}", get_be_u32(tptr, 0)?)?;
            }
            _ => tcheck_len(tptr, 0, len.into())?,
        }
        tptr = after(tptr, len.into());
        length -= u32::from(len);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = udld_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32, 1);
        assert!(result.is_ok(), "{text}");
        text
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-udld.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_udld.rs"));
        assert_eq!(constants.len(), 9);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(UDLD_TLV_VALUES),
            c_table_values(&source, "udld_tlv_values", &defines)
        );
        assert_eq!(
            values(UDLD_CODE_VALUES),
            c_table_values(&source, "udld_code_values", &defines)
        );
        assert_eq!(
            values(UDLD_FLAGS_BITMAP_STR),
            c_table_values(&source, "udld_flags_bitmap_str", &defines)
        );
    }

    #[test]
    fn messages() {
        let mut data = vec![0x21, 0x03, 0xab, 0xcd];
        data.extend([0, 1, 0, 7, b's', b'w', 0]);
        data.extend([0, 3, 0, 6, 1, b'\n']);
        data.extend([0, 4, 0, 5, 7]);
        data.extend([0, 7, 0, 8, 0, 0, 1, 0]);
        data.extend([0, 9, 0, 5, 0xff]);
        let length = data.len() as u32;
        assert_eq!(
            print(&data),
            format!(
                "UDLDv1, Code Probe message (1), Flags [RT, RSY] (0x03), length {length}\n\t\
                 Checksum 0xabcd (unverified)\n\tDevice-ID TLV (0x0001) TLV, length 7, sw\n\t\
                 Echo TLV (0x0003) TLV, length 6, ^A^J\n\tMessage Interval TLV (0x0004) TLV, \
                 length 5, 7s\n\tSequence Number TLV (0x0007) TLV, length 8, 256\n\tUnknown \
                 (0x0009) TLV, length 5"
            )
        );
        let (text, result) = print_with(&data, length, 0);
        assert!(result.is_ok());
        assert_eq!(
            text,
            format!("UDLDv1, Code Probe message (1), Flags [RT, RSY] (0x03), length {length}")
        );
        assert_eq!(
            print(&[0x1f, 0, 0, 0]),
            "UDLDv0, Code Reserved (1f), Flags [none] (0x00), length 4\n\tChecksum 0x0000 \
             (unverified)"
        );
    }

    #[test]
    fn invalid_messages() {
        assert_eq!(print(&[0x21, 0, 0]), " (invalid)");
        // A TLV of its header alone would loop forever.
        assert!(print(&[0x21, 0, 0, 0, 0, 1, 0, 4]).ends_with("length 4 (invalid)"));
        assert!(print(&[0x21, 0, 0, 0, 0, 4, 0, 6, 1, 2]).ends_with("length 6 (invalid)"));
        assert!(print(&[0x21, 0, 0, 0, 0, 7, 0, 5, 1]).ends_with("length 5 (invalid)"));
        assert!(print(&[0x21, 0, 0, 0, 0, 1, 0, 9, 1]).ends_with("length 9 (invalid)"));
        assert!(print(&[0x21, 0, 0, 0, 0, 1]).ends_with("(unverified) (invalid)"));
        // The rest of the packet is checked after the mark.
        let (text, result) = print_with(&[0x21], 3, 1);
        assert_eq!(text, " (invalid)");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result) = print_with(&[0x21, 0, 0, 0, 1], 6, 0);
        assert!(text.ends_with("length 6"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
