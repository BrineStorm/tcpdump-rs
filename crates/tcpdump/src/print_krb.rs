// Copyright (c) 1995, 1996, 1997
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
// Initial contribution from John Hawkinson (jhawk@mit.edu).

//! Kerberos, with the messages of version 4 decoded. print-krb.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_le_u16, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{fn_print_char, nd_print_protocol, nd_print_trunc, tok2str_or_else};

const AUTH_MSG_KDC_REQUEST: u8 = 1 << 1;
const AUTH_MSG_KDC_REPLY: u8 = 2 << 1;
const AUTH_MSG_APPL_REQUEST: u8 = 3 << 1;
const AUTH_MSG_APPL_REQUEST_MUTUAL: u8 = 4 << 1;
const AUTH_MSG_ERR_REPLY: u8 = 5 << 1;
const AUTH_MSG_PRIVATE: u8 = 6 << 1;
const AUTH_MSG_SAFE: u8 = 7 << 1;
const AUTH_MSG_APPL_ERR: u8 = 8 << 1;
const AUTH_MSG_DIE: u8 = 63 << 1;

const KERB_ERR_OK: u16 = 0;
const KERB_ERR_NAME_EXP: u16 = 1;
const KERB_ERR_SERVICE_EXP: u16 = 2;
const KERB_ERR_AUTH_EXP: u16 = 3;
const KERB_ERR_PKT_VER: u16 = 4;
const KERB_ERR_NAME_MAST_KEY_VER: u16 = 5;
const KERB_ERR_SERV_MAST_KEY_VER: u16 = 6;
const KERB_ERR_BYTE_ORDER: u16 = 7;
const KERB_ERR_PRINCIPAL_UNKNOWN: u16 = 8;
const KERB_ERR_PRINCIPAL_NOT_UNIQUE: u16 = 9;
const KERB_ERR_NULL_KEY: u16 = 10;

const TYPE2STR: &[(u8, &str)] = &[
    (AUTH_MSG_KDC_REQUEST, "KDC_REQUEST"),
    (AUTH_MSG_KDC_REPLY, "KDC_REPLY"),
    (AUTH_MSG_APPL_REQUEST, "APPL_REQUEST"),
    (AUTH_MSG_APPL_REQUEST_MUTUAL, "APPL_REQUEST_MUTUAL"),
    (AUTH_MSG_ERR_REPLY, "ERR_REPLY"),
    (AUTH_MSG_PRIVATE, "PRIVATE"),
    (AUTH_MSG_SAFE, "SAFE"),
    (AUTH_MSG_APPL_ERR, "APPL_ERR"),
    (AUTH_MSG_DIE, "DIE"),
];

const KERR2STR: &[(u16, &str)] = &[
    (KERB_ERR_OK, "OK"),
    (KERB_ERR_NAME_EXP, "NAME_EXP"),
    (KERB_ERR_SERVICE_EXP, "SERVICE_EXP"),
    (KERB_ERR_AUTH_EXP, "AUTH_EXP"),
    (KERB_ERR_PKT_VER, "PKT_VER"),
    (KERB_ERR_NAME_MAST_KEY_VER, "NAME_MAST_KEY_VER"),
    (KERB_ERR_SERV_MAST_KEY_VER, "SERV_MAST_KEY_VER"),
    (KERB_ERR_BYTE_ORDER, "BYTE_ORDER"),
    (KERB_ERR_PRINCIPAL_UNKNOWN, "PRINCIPAL_UNKNOWN"),
    (KERB_ERR_PRINCIPAL_NOT_UNIQUE, "PRINCIPAL_NOT_UNIQUE"),
    (KERB_ERR_NULL_KEY, "NULL_KEY"),
];

/// struct krb.
struct Krb;

impl Krb {
    const PVNO: usize = 0;
    const TYPE: usize = 1;
}

/// Prints the string at `s` up to its NUL and returns the position after
/// the NUL. When the captured data ends first, prints the truncation
/// marker and returns None. print-krb.c, c_print with the end of the
/// capture as its end, and the PRINT macro.
fn c_print(ndo: &mut Netdissect, dat: &[u8], mut s: usize) -> Result<Option<usize>, Stop> {
    while s < dat.len() {
        let c = get_u8(dat, s)?;
        s += 1;
        if c == 0 {
            return Ok(Some(s));
        }
        fn_print_char(ndo, c)?;
    }
    nd_print_trunc(ndo)?;
    Ok(None)
}

/// Prints the name, instance and realm after the header and returns the
/// position after them, or None when they are cut. print-krb.c,
/// krb4_print_hdr.
fn krb4_print_hdr(ndo: &mut Netdissect, dat: &[u8]) -> Result<Option<usize>, Stop> {
    let Some(cp) = c_print(ndo, dat, 2)? else {
        return Ok(None);
    };
    nd_print!(ndo, ".")?;
    let Some(cp) = c_print(ndo, dat, cp)? else {
        return Ok(None);
    };
    nd_print!(ndo, "@")?;
    c_print(ndo, dat, cp)
}

/// Prints a message of version 4. print-krb.c, krb4_print.
fn krb4_print(ndo: &mut Netdissect, dat: &[u8]) -> PrintResult {
    let type_b = get_u8(dat, Krb::TYPE)?;
    let little_endian = type_b & 0x01 != 0;
    // KTOHSP, a 16-bit value in the byte order that the type gives.
    let ktohsp = |cp: usize| {
        if little_endian {
            get_le_u16(dat, cp)
        } else {
            get_be_u16(dat, cp)
        }
    };
    let msg_type = type_b & 0xfe;
    nd_print!(
        ndo,
        " {} {}: ",
        if little_endian { "le" } else { "be" },
        tok2str_or_else(TYPE2STR, msg_type, |v| format!("#{v}"))
    )?;
    match msg_type {
        AUTH_MSG_KDC_REQUEST => {
            let Some(cp) = krb4_print_hdr(ndo, dat)? else {
                return Ok(());
            };
            // ctime
            let cp = cp + 4;
            nd_print!(ndo, " {}min ", u32::from(get_u8(dat, cp)?) * 5)?;
            let Some(cp) = c_print(ndo, dat, cp + 1)? else {
                return Ok(());
            };
            nd_print!(ndo, ".")?;
            c_print(ndo, dat, cp)?;
        }
        AUTH_MSG_APPL_REQUEST => {
            nd_print!(ndo, "v{} ", get_u8(dat, 2)?)?;
            let Some(cp) = c_print(ndo, dat, 3)? else {
                return Ok(());
            };
            nd_print!(ndo, " ({})", get_u8(dat, cp)?)?;
            nd_print!(ndo, " ({})", get_u8(dat, cp + 1)?)?;
        }
        AUTH_MSG_KDC_REPLY => {
            let Some(cp) = krb4_print_hdr(ndo, dat)? else {
                return Ok(());
            };
            // The timestamp, n, exp and kvno.
            nd_print!(ndo, " ({})", ktohsp(cp + 10)?)?;
        }
        AUTH_MSG_ERR_REPLY => {
            let Some(cp) = krb4_print_hdr(ndo, dat)? else {
                return Ok(());
            };
            // The timestamp.
            let cp = cp + 4;
            let code = tok2str_or_else(KERR2STR, ktohsp(cp)?, |v| format!("#{v}"));
            nd_print!(ndo, " {code} ")?;
            c_print(ndo, dat, cp + 4)?;
        }
        _ => nd_print!(ndo, "(unknown)")?,
    }
    Ok(())
}

/// Prints a Kerberos message. print-krb.c, krb_print.
pub fn krb_print(ndo: &mut Netdissect, dat: &[u8]) -> PrintResult {
    ndo.protocol = "kerberos";
    nd_print_protocol(ndo)?;
    let pvno = get_u8(dat, Krb::PVNO)?;
    match pvno {
        1..=3 => nd_print!(ndo, " v{pvno}"),
        4 => {
            nd_print!(ndo, " v{pvno}")?;
            krb4_print(ndo, dat)
        }
        106 | 107 => nd_print!(ndo, " v5"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8]) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = krb_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8]) -> String {
        let (out, result) = print(data);
        assert!(result.is_ok(), "{out}");
        out
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-krb.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_krb.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 20);
        assert_eq!(
            c_table_values(&source, "type2str", &defines),
            values(TYPE2STR)
        );
        assert_eq!(
            c_table_values(&source, "kerr2str", &defines),
            values(KERR2STR)
        );
    }

    #[test]
    fn versions() {
        assert_eq!(whole(&[2]), "kerberos v2");
        assert_eq!(whole(&[106]), "kerberos v5");
        assert_eq!(whole(&[9]), "kerberos");
        assert_eq!(whole(&[4, 0x21]), "kerberos v4 le #32: (unknown)");
    }

    #[test]
    fn version_4_messages() {
        let mut data = vec![4, 2];
        data.extend_from_slice(b"user\0\0REALM\0");
        data.extend_from_slice(&[0, 0, 0, 0, 12]);
        data.extend_from_slice(b"krbtgt\0REALM\0");
        assert_eq!(
            whole(&data),
            "kerberos v4 be KDC_REQUEST: user.@REALM 60min krbtgt.REALM"
        );

        let mut data = vec![4, 6, 5];
        data.extend_from_slice(b"rcmd\0");
        data.extend_from_slice(&[7, 9]);
        assert_eq!(whole(&data), "kerberos v4 be APPL_REQUEST: v5 rcmd (7) (9)");

        let mut data = vec![4, 5];
        data.extend_from_slice(b"a\0b\0c\0");
        data.extend_from_slice(&[0; 10]);
        data.extend_from_slice(&[0x34, 0x12]);
        assert_eq!(whole(&data), "kerberos v4 le KDC_REPLY: a.b@c (4660)");

        let mut data = vec![4, 10];
        data.extend_from_slice(b"a\0b\0c\0");
        data.extend_from_slice(&[0, 0, 0, 0, 0, 8, 0, 0]);
        data.extend_from_slice(b"oops\0");
        assert_eq!(
            whole(&data),
            "kerberos v4 be ERR_REPLY: a.b@c PRINCIPAL_UNKNOWN oops"
        );
    }

    #[test]
    fn cut_messages() {
        // A string without its NUL, like babel_update_oobr.out.
        assert_eq!(
            whole(&[4, 2, 0, 0, b'a', 0x0f]),
            "kerberos v4 be KDC_REQUEST: .@a^O [|kerberos]"
        );
        let (out, result) = print(&[4, 2, b'a', 0, b'b', 0, b'c', 0, 0, 0]);
        assert_eq!(out, "kerberos v4 be KDC_REQUEST: a.b@c");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
