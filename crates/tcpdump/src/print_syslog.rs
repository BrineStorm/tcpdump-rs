// Copyright (c) 1998-2004  Hannes Gredler <hannes@gredler.at>
//      The TCPDUMP project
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
// specification: RFC 3164 (not RFC 5424)

//! Syslog, RFC 3164 and RFC 5424. print-syslog.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_u8;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, nd_printn_get, print_unknown_data, tok2str};

// The original took the tables and masks from Ethereal.
const SYSLOG_SEVERITY_MASK: u16 = 0x0007;
const SYSLOG_FACILITY_MASK: u16 = 0x03f8;
/// The most digits of the priority that are read.
const SYSLOG_MAX_DIGITS: usize = 3;

const SYSLOG_SEVERITY_VALUES: &[(u16, &str)] = &[
    (0, "emergency"),
    (1, "alert"),
    (2, "critical"),
    (3, "error"),
    (4, "warning"),
    (5, "notice"),
    (6, "info"),
    (7, "debug"),
];

const SYSLOG_FACILITY_VALUES: &[(u16, &str)] = &[
    (0, "kernel"),
    (1, "user"),
    (2, "mail"),
    (3, "daemon"),
    (4, "auth"),
    (5, "syslog"),
    (6, "lpr"),
    (7, "news"),
    (8, "uucp"),
    (9, "cron"),
    (10, "authpriv"),
    (11, "ftp"),
    (12, "ntp"),
    (13, "security"),
    (14, "console"),
    (15, "cron"),
    (16, "local0"),
    (17, "local1"),
    (18, "local2"),
    (19, "local3"),
    (20, "local4"),
    (21, "local5"),
    (22, "local6"),
    (23, "local7"),
];

fn name(table: &[(u16, &'static str)], value: u16) -> String {
    match tok2str(table, value) {
        Some(name) => name.to_owned(),
        None => format!("unknown ({value})"),
    }
}

/// Prints the syslog message of `len` bytes at `pptr`. print-syslog.c,
/// syslog_print.
pub fn syslog_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "syslog";
    // The priority is a decimal number between < and >, and gives the
    // facility and the severity.
    if get_u8(pptr, 0)? != b'<' {
        return nd_print_invalid(ndo);
    }
    let mut msg_off = 1;
    let mut pri: u16 = 0;
    while msg_off <= SYSLOG_MAX_DIGITS {
        let c = get_u8(pptr, msg_off)?;
        if !c.is_ascii_digit() {
            break;
        }
        pri = pri * 10 + u16::from(c - b'0');
        msg_off += 1;
    }
    if get_u8(pptr, msg_off)? != b'>' {
        return nd_print_invalid(ndo);
    }
    msg_off += 1;
    let facility = (pri & SYSLOG_FACILITY_MASK) >> 3;
    let severity = pri & SYSLOG_SEVERITY_MASK;
    let facility_name = name(SYSLOG_FACILITY_VALUES, facility);
    let severity_name = name(SYSLOG_SEVERITY_VALUES, severity);
    if ndo.vflag < 1 {
        return nd_print!(ndo, "SYSLOG {facility_name}.{severity_name}, length: {len}");
    }
    nd_print!(
        ndo,
        "SYSLOG, length: {len}\n\tFacility {facility_name} ({facility}), Severity \
         {severity_name} ({severity})\n\tMsg: "
    )?;
    // The message is printed in full without beautification, since RFC
    // 5424 lets it have control characters and NUL.
    let msg_off = msg_off as u32;
    if len > msg_off {
        nd_printn_get(ndo, pptr, msg_off as usize, len - msg_off)?;
    }
    if ndo.vflag > 1 {
        print_unknown_data(ndo, pptr, 0, "\n\t", len)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], len: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = syslog_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-syslog.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_syslog.rs"));
        assert_eq!(constants.len(), 3);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(SYSLOG_SEVERITY_VALUES),
            c_table_values(&source, "syslog_severity_values", &defines)
        );
        assert_eq!(
            values(SYSLOG_FACILITY_VALUES),
            c_table_values(&source, "syslog_facility_values", &defines)
        );
    }

    #[test]
    fn messages() {
        let data = b"<190>hi\x01";
        let (text, result) = print(data, 8, 0);
        assert!(result.is_ok());
        assert_eq!(text, "SYSLOG local7.info, length: 8");
        let (text, _) = print(data, 8, 1);
        assert_eq!(
            text,
            "SYSLOG, length: 8\n\tFacility local7 (23), Severity info (6)\n\tMsg: hi^A"
        );
        let (text, _) = print(b"<999>", 5, 0);
        assert_eq!(text, "SYSLOG unknown (124).debug, length: 5");
        let (text, _) = print(b"<1>x", 4, 2);
        assert_eq!(
            text,
            "SYSLOG, length: 4\n\tFacility kernel (0), Severity alert (1)\n\tMsg: \
             x\n\t0x0000:  3c31 3e78"
        );
    }

    #[test]
    fn invalid_messages() {
        assert_eq!(print(b"x", 1, 0).0, " (invalid)");
        // Four digits are too many.
        assert_eq!(print(b"<1234>", 6, 0).0, " (invalid)");
        let (text, result) = print(b"<12", 3, 0);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result) = print(b"<1>ab", 9, 1);
        assert!(text.ends_with("Msg: ab"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
