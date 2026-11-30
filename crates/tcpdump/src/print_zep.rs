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

//! The ZigBee Encapsulation Protocol, which carries 802.15.4 frames over
//! UDP. print-zep.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Cmp, Invalid, Netdissect, PrintResult, nd_icheckmsg_u, nd_print};
use crate::ntp::p_ntp_time_fmt;
use crate::print::nd_default_print;
use crate::print_802_15_4::ieee802_15_4_print;
use crate::util_print::{fn_print_char, nd_print_invalid, nd_print_protocol_caps};

/// Prints a ZEP datagram of `len` bytes. print-zep.c, zep_print.
pub fn zep_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "zep";
    nd_print_protocol_caps(ndo)?;
    match zep_body(ndo, bp, len) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => nd_print_invalid(ndo),
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

fn zep_body(ndo: &mut Netdissect, bp: &[u8], mut len: u32) -> Result<(), Invalid> {
    // The preamble must be "EX". The original reads the second byte only
    // when the first is right, and again while it prints the code, so a cut
    // second byte still leaves the start of the code in the output.
    if get_u8(bp, 0)? != b'E' || get_u8(bp, 1)? != b'X' {
        nd_print!(ndo, " [Preamble Code: ")?;
        fn_print_char(ndo, get_u8(bp, 0)?)?;
        fn_print_char(ndo, get_u8(bp, 1)?)?;
        nd_print!(ndo, "]")?;
        return Err(Invalid::Jump);
    }
    let version = get_u8(bp, 2)?;
    nd_print!(ndo, "v{version} ")?;

    let (inner_len, header) = if version == 1 {
        nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 16)?;
        let (channel, device) = (get_u8(bp, 3)?, get_be_u16(bp, 4)?);
        nd_print!(ndo, "Channel ID {channel}, Device ID 0x{device:04x}, ")?;
        if get_u8(bp, 6)? != 0 {
            nd_print!(ndo, "CRC, ")?;
        } else {
            nd_print!(ndo, "LQI {}, ", get_u8(bp, 7)?)?;
        }
        let inner_len = get_u8(bp, 15)?;
        nd_print!(ndo, "inner len = {inner_len}")?;
        (inner_len, 16)
    } else if get_u8(bp, 3)? == 2 {
        // An acknowledgement of version 2.
        nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 8)?;
        let seq_no = get_be_u32(bp, 4)?;
        nd_print!(ndo, "ACK, seq# = {seq_no}")?;
        (0, 8)
    } else {
        // Data of version 2, or some other type.
        nd_icheckmsg_u(ndo, "len", len, Cmp::Lt, 32)?;
        let (ty, channel, device) = (get_u8(bp, 3)?, get_u8(bp, 4)?, get_be_u16(bp, 5)?);
        nd_print!(
            ndo,
            "Type {ty}, Channel ID {channel}, Device ID 0x{device:04x}, "
        )?;
        if get_u8(bp, 7)? != 0 {
            nd_print!(ndo, "CRC, ")?;
        } else {
            nd_print!(ndo, "LQI {}, ", get_u8(bp, 8)?)?;
        }
        // The original puts a space between the date and the time.
        p_ntp_time_fmt(ndo, "%Y-%m-%d %H:%M:%S", bp, 9)?;
        let seq_no = get_be_u32(bp, 17)?;
        let inner_len = get_u8(bp, 31)?;
        nd_print!(ndo, ", seq# = {seq_no}, inner len = {inner_len}")?;
        (inner_len, 32)
    };
    let mut bp = after(bp, header);
    len -= header as u32;

    if inner_len != 0 {
        nd_print!(ndo, "\n\t")?;
        if ieee802_15_4_print(ndo, bp, inner_len.into())? != 0 {
            tcheck_len_longjmp(bp, 0, len as usize)?;
            bp = after(bp, len as usize);
            len = 0;
        }
    }
    if ndo.suppress_default_print == 0 {
        nd_default_print(ndo, bp, len)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;

    fn print(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = zep_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn a_bad_preamble_is_printed_up_to_the_cut() {
        let (out, result) = print(b"AB", 2);
        assert_eq!(out, "ZEP [Preamble Code: AB] (invalid)");
        assert!(result.is_ok());
        // A wrong first byte prints the start of the code before the
        // second byte is read.
        let (out, result) = print(b"A", 2);
        assert_eq!(out, "ZEP [Preamble Code: A");
        assert!(matches!(result, Err(Stop::Truncated)));
        // A right first byte reads the second one first.
        let (out, result) = print(b"E", 2);
        assert_eq!(out, "ZEP");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
