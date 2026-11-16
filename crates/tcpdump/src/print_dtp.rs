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

//! Dynamic Trunking Protocol (DTP) printer, after print-dtp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{get_be_u16, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, nd_printjnp, tok2str};

/// The version byte.
const DTP_HEADER_LEN: u32 = 1;

const DTP_DOMAIN_TLV: u16 = 0x0001;
const DTP_STATUS_TLV: u16 = 0x0002;
const DTP_DTP_TYPE_TLV: u16 = 0x0003;
const DTP_NEIGHBOR_TLV: u16 = 0x0004;

/// print-dtp.c, dtp_tlv_values.
const DTP_TLV_VALUES: &[(u16, &str)] = &[
    (DTP_DOMAIN_TLV, "Domain"),
    (DTP_STATUS_TLV, "Status"),
    (DTP_DTP_TYPE_TLV, "DTP type"),
    (DTP_NEIGHBOR_TLV, "Neighbor"),
];

/// Prints the DTP message of `length` bytes in `tptr`. print-dtp.c,
/// dtp_print.
pub fn dtp_print(ndo: &mut Netdissect, tptr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "dtp";
    if length < DTP_HEADER_LEN {
        nd_print!(ndo, "[zero packet length]")?;
        return invalid(ndo, tptr, 0, length);
    }
    nd_print!(ndo, "DTPv{}, length {length}", get_u8(tptr, 0)?)?;
    if ndo.vflag < 1 {
        return Ok(());
    }
    let mut at = DTP_HEADER_LEN as usize;
    let mut length = length - DTP_HEADER_LEN;
    while length != 0 {
        if length < 4 {
            nd_print!(ndo, "[{length} bytes remaining]")?;
            return invalid(ndo, tptr, at, length);
        }
        let tlv_type = get_be_u16(tptr, at)?;
        let len = get_be_u16(tptr, at + 2)?;
        // The original notes that the test captures end with a type of 0.
        if tlv_type == 0 {
            return Ok(());
        }
        nd_print!(
            ndo,
            "\n\t{} (0x{tlv_type:04x}) TLV, length {len}",
            tok2str(DTP_TLV_VALUES, tlv_type).unwrap_or("Unknown")
        )?;
        if len < 4 || u32::from(len) > length {
            nd_print!(ndo, "[TLV length {len}]")?;
            return invalid(ndo, tptr, at, length);
        }
        match tlv_type {
            DTP_DOMAIN_TLV => {
                nd_print!(ndo, ", ")?;
                nd_printjnp(ndo, tptr, at + 4, u32::from(len) - 4)?;
            }
            DTP_STATUS_TLV | DTP_DTP_TYPE_TLV => {
                if len != 5 {
                    return invalid(ndo, tptr, at, length);
                }
                nd_print!(ndo, ", 0x{:x}", get_u8(tptr, at + 4)?)?;
            }
            DTP_NEIGHBOR_TLV => {
                if len != 10 {
                    return invalid(ndo, tptr, at, length);
                }
                let neighbor = get_etheraddr_string(ndo, tptr, at + 4)?;
                nd_print!(ndo, ", {neighbor}")?;
            }
            _ => tcheck_len(tptr, at, usize::from(len))?,
        }
        at += usize::from(len);
        length -= u32::from(len);
    }
    Ok(())
}

/// Marks the message invalid and stops at the end of the capture when
/// the rest of `length` bytes at `at` is cut. print-dtp.c, dtp_print.
fn invalid(ndo: &mut Netdissect, tptr: &[u8], at: usize, length: u32) -> PrintResult {
    nd_print_invalid(ndo)?;
    tcheck_len(tptr, at, length as usize)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-dtp.c");
        let defines = c_defines(&source);
        assert_eq!(
            c_table_values(&source, "dtp_tlv_values", &defines),
            values(DTP_TLV_VALUES)
        );
        assert_eq!(defines["DTP_HEADER_LEN"], u64::from(DTP_HEADER_LEN));
    }

    /// The output of dtp_print for `data` of `len` bytes with `-n` and
    /// `vflag`, with the marker of the original for a cut packet.
    fn print_with(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = dtp_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_with(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A message of version 1 with `tlvs`.
    fn message(tlvs: &[u8]) -> Vec<u8> {
        [&[1][..], tlvs].concat()
    }

    #[test]
    fn tlvs() {
        let data = message(&[
            0, 1, 0, 7, b'a', b'b', 0, // domain, cut at the NUL
            0, 2, 0, 5, 0x81, // status
            0, 3, 0, 5, 0xa5, // type
            0, 4, 0, 10, 0, 0x11, 0x22, 0x33, 0x44, 0x55, // neighbor
            0, 9, 0, 4, // unknown
            0, 0, 0, 0, // padding
        ]);
        assert_eq!(print(&data, 0), format!("DTPv1, length {}", data.len()));
        assert_eq!(
            print(&data, 1),
            format!(
                "DTPv1, length {}\n\tDomain (0x0001) TLV, length 7, ab\
                 \n\tStatus (0x0002) TLV, length 5, 0x81\
                 \n\tDTP type (0x0003) TLV, length 5, 0xa5\
                 \n\tNeighbor (0x0004) TLV, length 10, 00:11:22:33:44:55\
                 \n\tUnknown (0x0009) TLV, length 4",
                data.len()
            )
        );
    }

    #[test]
    fn invalid_messages() {
        assert_eq!(print(&[], 1), "[zero packet length] (invalid)");
        assert_eq!(
            print(&message(&[0, 2]), 1),
            "DTPv1, length 3[2 bytes remaining] (invalid)"
        );
        assert_eq!(
            print(&message(&[0, 2, 0, 3]), 1),
            "DTPv1, length 5\n\tStatus (0x0002) TLV, length 3[TLV length 3] (invalid)"
        );
        assert_eq!(
            print(&message(&[0, 2, 0, 9, 0]), 1),
            "DTPv1, length 6\n\tStatus (0x0002) TLV, length 9[TLV length 9] (invalid)"
        );
        assert_eq!(
            print(&message(&[0, 2, 0, 6, 0, 0]), 1),
            "DTPv1, length 7\n\tStatus (0x0002) TLV, length 6 (invalid)"
        );
        assert_eq!(
            print(&message(&[0, 4, 0, 4]), 1),
            "DTPv1, length 5\n\tNeighbor (0x0004) TLV, length 4 (invalid)"
        );
        // After the mark the original checks that the rest is captured.
        assert_eq!(
            print_with(&message(&[0, 2, 0, 6, 0, 0]), 9, 1),
            "DTPv1, length 9\n\tStatus (0x0002) TLV, length 6 (invalid) [|dtp]"
        );
        assert_eq!(
            print_with(&message(&[0, 9, 0, 8]), 9, 1),
            "DTPv1, length 9\n\tUnknown (0x0009) TLV, length 8 [|dtp]"
        );
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let data = message(&[
            0, 1, 0, 0xff, b'a', 0, 4, 0, 10, 1, 2, 0, 3, 0, 5, 0, 2, 0, 4,
        ]);
        for cut in 0..=data.len() {
            for len in [0, 1, 4, 5, 9, 20, u32::MAX] {
                for vflag in 0..2 {
                    print_with(&data[..cut], len, vflag);
                }
            }
        }
    }
}
