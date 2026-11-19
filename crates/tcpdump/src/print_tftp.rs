// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996, 1997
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

//! Trivial File Transfer Protocol, IEN-133. print-tftp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::util_print::{nd_print_protocol_caps, nd_print_trunc, nd_printztn, tok2str};

const RRQ: u16 = 1;
const WRQ: u16 = 2;
const DATA: u16 = 3;
const ACK: u16 = 4;
const TFTP_ERROR: u16 = 5;
const OACK: u16 = 6;

const EUNDEF: u16 = 0;
const ENOTFOUND: u16 = 1;
const EACCESS: u16 = 2;
const ENOSPACE: u16 = 3;
const EBADOP: u16 = 4;
const EBADID: u16 = 5;
const EEXISTS: u16 = 6;
const ENOUSER: u16 = 7;

const OP2STR: &[(u16, &str)] = &[
    (RRQ, "RRQ"),
    (WRQ, "WRQ"),
    (DATA, "DATA"),
    (ACK, "ACK"),
    (TFTP_ERROR, "ERROR"),
    (OACK, "OACK"),
];

const ERR2STR: &[(u16, &str)] = &[
    (EUNDEF, "EUNDEF"),
    (ENOTFOUND, "ENOTFOUND"),
    (EACCESS, "EACCESS"),
    (ENOSPACE, "ENOSPACE"),
    (EBADOP, "EBADOP"),
    (EBADID, "EBADID"),
    (EEXISTS, "EEXISTS"),
    (ENOUSER, "ENOUSER"),
];

/// Why the message ends early. `Cut` is the `goto trunc` of the original,
/// which prints the marker and returns.
enum End {
    Cut,
    Stop(Stop),
}

impl From<Stop> for End {
    fn from(stop: Stop) -> Self {
        End::Stop(stop)
    }
}

impl From<Truncated> for End {
    fn from(truncated: Truncated) -> Self {
        End::Stop(truncated.into())
    }
}

/// Prints the message of `length` bytes at `bp`. print-tftp.c,
/// tftp_print.
pub fn tftp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "tftp";
    nd_print_protocol_caps(ndo)?;
    nd_print!(ndo, ", length {length}")?;
    match print_message(ndo, bp, length) {
        Ok(()) => Ok(()),
        Err(End::Cut) => nd_print_trunc(ndo),
        Err(End::Stop(stop)) => Err(stop),
    }
}

fn print_message(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<(), End> {
    if length < 2 {
        return Err(End::Cut);
    }
    let opcode = get_be_u16(bp, 0)?;
    let Some(name) = tok2str(OP2STR, opcode) else {
        // A bogus opcode ends the message.
        nd_print!(ndo, ", tftp-#{opcode}")?;
        return Ok(());
    };
    nd_print!(ndo, ", {name}")?;
    let (mut bp, mut length) = (after(bp, 2), length - 2);
    match opcode {
        RRQ | WRQ => {
            if length == 0 {
                return Err(End::Cut);
            }
            nd_print!(ndo, " \"")?;
            let ui = nd_printztn(ndo, bp, 0, length)?;
            nd_print!(ndo, "\"")?;
            if ui == 0 {
                return Err(End::Cut);
            }
            (bp, length) = (after(bp, ui as usize), length - ui);
            // The mode, which only requests have.
            if length == 0 {
                return Err(End::Cut);
            }
            nd_print!(ndo, " ")?;
            let ui = nd_printztn(ndo, bp, 0, length)?;
            if ui == 0 {
                return Err(End::Cut);
            }
            print_options(ndo, after(bp, ui as usize), length - ui)
        }
        OACK => print_options(ndo, bp, length),
        ACK | DATA => {
            if length < 2 {
                return Err(End::Cut);
            }
            nd_print!(ndo, " block {}", get_be_u16(bp, 0)?)?;
            Ok(())
        }
        _ => {
            // The error code, and the message after it.
            if length < 2 {
                return Err(End::Cut);
            }
            let code = get_be_u16(bp, 0)?;
            match tok2str(ERR2STR, code) {
                Some(code) => nd_print!(ndo, " {code}")?,
                // The format of the original opens a quote here.
                None => nd_print!(ndo, " tftp-err-#{code} \"")?,
            }
            let (bp, length) = (after(bp, 2), length - 2);
            if length == 0 {
                return Err(End::Cut);
            }
            nd_print!(ndo, " \"")?;
            let ui = nd_printztn(ndo, bp, 0, length)?;
            nd_print!(ndo, "\"")?;
            if ui == 0 {
                return Err(End::Cut);
            }
            Ok(())
        }
    }
}

/// Prints the strings of the options up to the end of the message, with
/// a space before each that is not empty. print-tftp.c, tftp_print.
fn print_options(ndo: &mut Netdissect, mut bp: &[u8], mut length: u32) -> Result<(), End> {
    while length != 0 {
        if get_u8(bp, 0)? != 0 {
            nd_print!(ndo, " ")?;
        }
        let ui = nd_printztn(ndo, bp, 0, length)?;
        if ui == 0 {
            return Err(End::Cut);
        }
        (bp, length) = (after(bp, ui as usize), length - ui);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_len(data: &[u8], length: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = tftp_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_len(data, data.len() as u32);
        assert!(result.is_ok(), "{text}");
        text
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-tftp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_tftp.rs"));
        assert_eq!(constants.len(), 14);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(values(OP2STR), c_table_values(&source, "op2str", &defines));
        assert_eq!(
            values(ERR2STR),
            c_table_values(&source, "err2str", &defines)
        );
    }

    #[test]
    fn requests_with_mode_and_options() {
        assert_eq!(
            print(b"\0\x01file\0octet\0"),
            "TFTP, length 13, RRQ \"file\" octet"
        );
        assert_eq!(
            print(b"\0\x02f\0netascii\0blksize\x001428\0\0tsize\x000\0"),
            "TFTP, length 35, WRQ \"f\" netascii blksize 1428 tsize 0"
        );
        assert_eq!(
            print(b"\0\x06blksize\x00512\0"),
            "TFTP, length 14, OACK blksize 512"
        );
    }

    #[test]
    fn blocks_and_errors() {
        assert_eq!(
            print(b"\0\x03\x01\x02data"),
            "TFTP, length 8, DATA block 258"
        );
        assert_eq!(print(b"\0\x04\0\x07"), "TFTP, length 4, ACK block 7");
        assert_eq!(
            print(b"\0\x05\0\x01no file\0"),
            "TFTP, length 12, ERROR ENOTFOUND \"no file\""
        );
        assert_eq!(
            print(b"\0\x05\0\x09x\0"),
            "TFTP, length 6, ERROR tftp-err-#9 \" \"x\""
        );
        assert_eq!(print(b"\0\x07rest"), "TFTP, length 6, tftp-#7");
    }

    #[test]
    fn short_messages_print_the_marker() {
        assert_eq!(print(b"\0"), "TFTP, length 1 [|tftp]");
        assert_eq!(print(b"\0\x01"), "TFTP, length 2, RRQ [|tftp]");
        assert_eq!(print(b"\0\x01f"), "TFTP, length 3, RRQ \"f\" [|tftp]");
        assert_eq!(print(b"\0\x01f\0"), "TFTP, length 4, RRQ \"f\" [|tftp]");
        assert_eq!(print(b"\0\x01f\0m"), "TFTP, length 5, RRQ \"f\" m [|tftp]");
        assert_eq!(print(b"\0\x06x"), "TFTP, length 3, OACK x [|tftp]");
        assert_eq!(print(b"\0\x04\0"), "TFTP, length 3, ACK [|tftp]");
        assert_eq!(print(b"\0\x05\0"), "TFTP, length 3, ERROR [|tftp]");
        assert_eq!(
            print(b"\0\x05\0\x01"),
            "TFTP, length 4, ERROR ENOTFOUND [|tftp]"
        );
        assert_eq!(
            print(b"\0\x05\0\x01ab"),
            "TFTP, length 6, ERROR ENOTFOUND \"ab\" [|tftp]"
        );
    }

    #[test]
    fn the_end_of_the_capture() {
        // A string cut by the capture is a short message.
        let (text, result) = print_len(b"\0\x01fi", 20);
        assert_eq!(text, "TFTP, length 20, RRQ \"fi\" [|tftp]");
        assert!(result.is_ok());
        // Reads of the opcode, the block and the options stop the packet.
        for (data, want) in [
            (&b"\0"[..], "TFTP, length 20"),
            (b"\0\x04\0", "TFTP, length 20, ACK"),
            (b"\0\x06", "TFTP, length 20, OACK"),
        ] {
            let (text, result) = print_len(data, 20);
            assert_eq!(text, want);
            assert!(matches!(result, Err(Stop::Truncated)));
        }
    }
}
