// Copyright (c) 2014 The TCPDUMP project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.
//
// originally defined as the Ethernet Configuration Testing Protocol.
// specification:
// https://web.archive.org/web/20060919181108/http://www.mit.edu/people/jhawk/ctp.pdf

//! The Loopback protocol of Ethernet. print-loopback.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_le_u16, tcheck_len};
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, tok2str};

const LOOPBACK_REPLY: u16 = 1;
const LOOPBACK_FWDDATA: u16 = 2;

const FCODE_STR: &[(u16, &str)] = &[
    (LOOPBACK_REPLY, "Reply"),
    (LOOPBACK_FWDDATA, "Forward Data"),
];

/// The end of the original at its label `invalid`, which checks the rest
/// of the packet after saying it is invalid.
fn invalid(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print_invalid(ndo)?;
    Ok(tcheck_len(cp, 0, len as usize)?)
}

/// print-loopback.c, loopback_message_print.
fn loopback_message_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len < 2 {
        return invalid(ndo, cp, len);
    }
    let function = get_le_u16(cp, 0)?;
    let cp = after(cp, 2);
    let len = len - 2;
    match tok2str(FCODE_STR, function) {
        Some(name) => nd_print!(ndo, ", {name}")?,
        None => nd_print!(ndo, ",  invalid ({function})")?,
    }
    let (cp, len) = match function {
        LOOPBACK_REPLY => {
            if len < 2 {
                return invalid(ndo, cp, len);
            }
            let receipt = get_le_u16(cp, 0)?;
            nd_print!(ndo, ", receipt number {receipt}")?;
            (after(cp, 2), len - 2)
        }
        LOOPBACK_FWDDATA => {
            if len < MAC_ADDR_LEN as u32 {
                return invalid(ndo, cp, len);
            }
            let address = get_etheraddr_string(ndo, cp, 0)?;
            nd_print!(ndo, ", forwarding address {address}")?;
            (after(cp, MAC_ADDR_LEN), len - MAC_ADDR_LEN as u32)
        }
        _ => return Ok(tcheck_len(cp, 0, len as usize)?),
    };
    nd_print!(ndo, ", data ({len} octets)")?;
    Ok(tcheck_len(cp, 0, len as usize)?)
}

/// Prints the Loopback packet of `len` bytes at `cp`.
/// print-loopback.c, loopback_print.
pub fn loopback_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "loopback";
    nd_print!(ndo, "Loopback")?;
    if len < 2 {
        return invalid(ndo, cp, len);
    }
    let skip_count = get_le_u16(cp, 0)?;
    let cp = after(cp, 2);
    let len = len - 2;
    nd_print!(ndo, ", skipCount {skip_count}")?;
    if skip_count % 8 != 0 {
        nd_print!(ndo, " (bogus)")?;
    }
    let skip_count = u32::from(skip_count);
    if skip_count > len {
        return invalid(ndo, cp, len);
    }
    // The octets to skip.
    tcheck_len(cp, 0, skip_count as usize)?;
    loopback_message_print(ndo, after(cp, skip_count as usize), len - skip_count)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            result = loopback_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32);
        assert!(result.is_ok(), "{text}");
        text
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-loopback.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_loopback.rs"));
        assert_eq!(constants.len(), 2);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(FCODE_STR),
            c_table_values(&source, "fcode_str", &defines)
        );
    }

    #[test]
    fn messages() {
        assert_eq!(
            print(&[0, 0, 1, 0, 0x34, 0x12, 0xaa, 0xbb]),
            "Loopback, skipCount 0, Reply, receipt number 4660, data (2 octets)"
        );
        let mut data = vec![8, 0];
        data.extend([0xff; 8]);
        data.extend([2, 0, 0, 1, 2, 3, 4, 5]);
        assert_eq!(
            print(&data),
            "Loopback, skipCount 8, Forward Data, forwarding address \
             00:01:02:03:04:05, data (0 octets)"
        );
        assert_eq!(
            print(&[3, 0, 0, 0, 0, 9, 0, 0]),
            "Loopback, skipCount 3 (bogus),  invalid (9)"
        );
    }

    #[test]
    fn invalid_messages() {
        assert_eq!(print(&[1]), "Loopback (invalid)");
        assert_eq!(print(&[16, 0, 0]), "Loopback, skipCount 16 (invalid)");
        assert_eq!(
            print(&[0, 0, 1, 0, 0]),
            "Loopback, skipCount 0, Reply (invalid)"
        );
        assert_eq!(
            print(&[0, 0, 2, 0, 0, 0, 0, 0, 0]),
            "Loopback, skipCount 0, Forward Data (invalid)"
        );
        assert_eq!(print(&[0, 0, 7]), "Loopback, skipCount 0 (invalid)");
        // The rest of the packet is checked after the mark.
        let (text, result) = print_with(&[16, 0, 0], 4);
        assert_eq!(text, "Loopback, skipCount 16 (invalid)");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result) = print_with(&[1], 3);
        assert_eq!(text, "Loopback");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
