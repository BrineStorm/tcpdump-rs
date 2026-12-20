//	$NetBSD: print-ascii.c,v 1.1 1999/09/30 14:49:12 sjg Exp $
//
//-
// Copyright (c) 1997, 1998 The NetBSD Foundation, Inc.
// All rights reserved.
//
// This code is derived from software contributed to The NetBSD Foundation
// by Alan Barrett and Simon J. Gerraty.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//        This product includes software developed by the NetBSD
//        Foundation, Inc. and its contributors.
// 4. Neither the name of The NetBSD Foundation nor the names of its
//    contributors may be used to endorse or promote products derived
//    from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
// ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
// BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Dumps of packet bytes as text and hexadecimal, after print-ascii.c.

#![deny(clippy::indexing_slicing)]

use std::io::Write as _;

use crate::netdissect::{Netdissect, PrintResult, Stop, available};

const HEXDUMP_BYTES_PER_LINE: u32 = 16;
const HEXDUMP_SHORTS_PER_LINE: u32 = HEXDUMP_BYTES_PER_LINE / 2;
/// Four hex digits and a space for each short.
const HEXDUMP_HEXSTUFF_PER_LINE: usize = 5 * HEXDUMP_SHORTS_PER_LINE as usize;

/// `ND_ASCII_ISGRAPH` of netdissect-ctype.h.
fn is_graph(b: u8) -> bool {
    (0x21..=0x7e).contains(&b)
}

/// Prints `length` bytes as text, with a dot for each byte that cannot be
/// shown. `data` runs to the end of the captured data.
/// print-ascii.c, ascii_print.
pub fn ascii_print(ndo: &mut Netdissect, data: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ascii";
    let (bytes, truncated) = available(data, length);
    let mut text = Vec::with_capacity(bytes.len() + 1);
    text.push(b'\n');
    let mut rest = bytes.iter();
    while let Some(&s) = rest.next() {
        if s == b'\r' {
            // A CR in the middle of a line prints as a dot, one at the end
            // of a line is left out. The original looks at the next byte
            // only when at least two bytes remain.
            let rest_slice = rest.as_slice();
            if rest_slice.len() > 1 && rest_slice.first() != Some(&b'\n') {
                text.push(b'.');
            }
        } else if !is_graph(s) && s != b'\t' && s != b' ' && s != b'\n' {
            text.push(b'.');
        } else {
            text.push(s);
        }
    }
    ndo.write_raw(&text)?;
    if truncated {
        return Err(Stop::Truncated);
    }
    Ok(())
}

/// Appends the start of a dump line, the indent and the offset.
fn line_start(text: &mut Vec<u8>, indent: &str, oset: u32) {
    text.extend_from_slice(indent.as_bytes());
    // Writing to a vector cannot fail.
    let _ = write!(text, "0x{oset:04x}: ");
}

/// Appends up to 16 bytes as shorts in hexadecimal, each after a space, an
/// odd last byte as two digits. Returns the count of characters appended.
fn push_hex(text: &mut Vec<u8>, row: &[u8]) -> usize {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digit = |n: u8| DIGITS.get(usize::from(n & 0xf)).copied().unwrap_or(b'0');
    let start = text.len();
    for short in row.chunks(2) {
        text.push(b' ');
        for &b in short {
            text.push(digit(b >> 4));
            text.push(digit(b));
        }
    }
    text.len() - start
}

/// Prints `length` bytes as lines of 16 in hexadecimal and as text, with the
/// offset of each line counted from `oset`. The lines are put together in
/// one buffer, since a formatted write per byte made `-X` slow.
/// print-ascii.c, hex_and_ascii_print_with_offset.
pub fn hex_and_ascii_print_with_offset(
    ndo: &mut Netdissect,
    indent: &str,
    data: &[u8],
    length: u32,
    mut oset: u32,
) -> PrintResult {
    let (bytes, truncated) = available(data, length);
    let mut text = Vec::new();
    for row in bytes.chunks(HEXDUMP_BYTES_PER_LINE as usize) {
        line_start(&mut text, indent, oset);
        // "%-*s  %s", the hex part padded to its full width.
        let width = push_hex(&mut text, row);
        text.resize(
            text.len() + HEXDUMP_HEXSTUFF_PER_LINE.saturating_sub(width) + 2,
            b' ',
        );
        text.extend(row.iter().map(|&b| if is_graph(b) { b } else { b'.' }));
        oset = oset.wrapping_add(HEXDUMP_BYTES_PER_LINE);
    }
    ndo.write_raw(&text)?;
    if truncated {
        return Err(Stop::Truncated);
    }
    Ok(())
}

/// print-ascii.c, hex_and_ascii_print.
pub fn hex_and_ascii_print(
    ndo: &mut Netdissect,
    indent: &str,
    data: &[u8],
    length: u32,
) -> PrintResult {
    hex_and_ascii_print_with_offset(ndo, indent, data, length, 0)
}

/// Prints `length` bytes as lines of 16 in hexadecimal, with the offset of
/// each line counted from `oset`. print-ascii.c, hex_print_with_offset.
pub fn hex_print_with_offset(
    ndo: &mut Netdissect,
    indent: &str,
    data: &[u8],
    length: u32,
    mut oset: u32,
) -> PrintResult {
    let (bytes, truncated) = available(data, length);
    let mut text = Vec::new();
    for row in bytes.chunks(HEXDUMP_BYTES_PER_LINE as usize) {
        line_start(&mut text, indent, oset);
        push_hex(&mut text, row);
        oset = oset.wrapping_add(HEXDUMP_BYTES_PER_LINE);
    }
    ndo.write_raw(&text)?;
    if truncated {
        return Err(Stop::Truncated);
    }
    Ok(())
}

/// print-ascii.c, hex_print.
pub fn hex_print(ndo: &mut Netdissect, indent: &str, data: &[u8], length: u32) -> PrintResult {
    hex_print_with_offset(ndo, indent, data, length, 0)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Runs a dump and returns its text and whether it reported a truncation.
    fn dump(f: impl FnOnce(&mut Netdissect) -> PrintResult) -> (String, bool) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let truncated = match f(&mut ndo) {
            Ok(()) => false,
            Err(Stop::Truncated) => true,
            Err(Stop::Write(e)) => panic!("{e}"),
            Err(Stop::Fatal(..)) => panic!("a fatal error"),
        };
        (String::from_utf8(out).expect("text"), truncated)
    }

    /// The first 34 bytes of packet 1 of unsupported-link-type-160.pcap.
    const PACKET: &[u8] = b"\x45\x00\x00\x3c\x00\x00\x40\x00\x40\x06\xb7\x6b\xc0\xa8\x01\x01\
                            \xc0\xa8\x01\x02\x00\x16\x9b\x96\x00\x00\x00\x00\x61\x62\x63\x7f\
                            \x20\x0a";

    #[test]
    fn hex_and_ascii_lines_follow_the_original() {
        // The layout of unsupported-link-type-160.out, where every line
        // starts with "\n\t", and the last line is short.
        let (text, truncated) = dump(|ndo| hex_and_ascii_print(ndo, "\n\t", PACKET, 34));
        assert!(!truncated);
        assert_eq!(
            text,
            format!(
                "\n\t0x0000:  4500 003c 0000 4000 4006 b76b c0a8 0101  E..<..@.@..k....\
                 \n\t0x0010:  c0a8 0102 0016 9b96 0000 0000 6162 637f  ............abc.\
                 \n\t0x0020:  200a{:37}..",
                ""
            )
        );
        let (text, _) = dump(|ndo| hex_and_ascii_print_with_offset(ndo, " ", PACKET, 3, 0xfff0));
        assert_eq!(text, format!(" 0xfff0:  4500 00{:34}E..", ""));
        let (text, truncated) = dump(|ndo| hex_and_ascii_print(ndo, "\n\t", PACKET, 0));
        assert_eq!((text.as_str(), truncated), ("", false));
    }

    #[test]
    fn hex_lines_follow_the_original() {
        let (text, truncated) = dump(|ndo| hex_print(ndo, "\n\t", PACKET, 34));
        assert!(!truncated);
        assert_eq!(
            text,
            "\n\t0x0000:  4500 003c 0000 4000 4006 b76b c0a8 0101\
             \n\t0x0010:  c0a8 0102 0016 9b96 0000 0000 6162 637f\
             \n\t0x0020:  200a"
        );
        // An odd byte at the start of a line gets its own offset.
        let (text, _) = dump(|ndo| hex_print(ndo, "\n\t", PACKET, 17));
        assert_eq!(
            text,
            "\n\t0x0000:  4500 003c 0000 4000 4006 b76b c0a8 0101\n\t0x0010:  c0"
        );
        let (text, _) = dump(|ndo| hex_print_with_offset(ndo, "", PACKET, 3, 0x20));
        assert_eq!(text, "0x0020:  4500 00");
    }

    #[test]
    fn dumps_past_the_captured_data_are_truncated() {
        let (text, truncated) = dump(|ndo| hex_print(ndo, "", &PACKET[..3], 10));
        assert_eq!((text.as_str(), truncated), ("0x0000:  4500 00", true));
        let (text, truncated) = dump(|ndo| hex_and_ascii_print(ndo, "", &PACKET[..1], 2));
        assert!(truncated);
        assert_eq!(text, format!("0x0000:  45{:37}  E", ""));
        let (text, truncated) = dump(|ndo| ascii_print(ndo, b"ab", u32::MAX));
        assert_eq!((text.as_str(), truncated), ("\nab", true));
    }

    #[test]
    fn text_shows_printable_bytes() {
        let (text, truncated) = dump(|ndo| ascii_print(ndo, b"a b\tc\nd\x00\x7f\xffe", 11));
        assert!(!truncated);
        assert_eq!(text, "\na b\tc\nd...e");
        assert_eq!(dump(|ndo| ascii_print(ndo, b"abc", 2)).0, "\nab");
    }

    #[test]
    fn text_drops_carriage_returns_at_line_ends() {
        // A CR before a LF, before one last byte, or at the end prints
        // nothing. A CR before two other bytes prints a dot.
        assert_eq!(dump(|ndo| ascii_print(ndo, b"a\r\nb", 4)).0, "\na\nb");
        assert_eq!(dump(|ndo| ascii_print(ndo, b"a\rbc", 4)).0, "\na.bc");
        assert_eq!(dump(|ndo| ascii_print(ndo, b"a\rb", 3)).0, "\nab");
        assert_eq!(dump(|ndo| ascii_print(ndo, b"a\r", 2)).0, "\na");
        assert_eq!(dump(|ndo| ascii_print(ndo, b"\r\r\r", 3)).0, "\n.");
    }
}
