// Copyright (c) 2015 The TCPDUMP project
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
// Initial contribution by Andrew Darqui (andrew.darqui@gmail.com).

//! REdis Serialization Protocol, https://redis.io/topics/protocol.
//! print-resp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::util_print::{fn_print_char, nd_print_trunc, nd_printn};

const RESP_SIMPLE_STRING: u8 = b'+';
const RESP_ERROR: u8 = b'-';
const RESP_INTEGER: u8 = b':';
const RESP_BULK_STRING: u8 = b'$';
const RESP_ARRAY: u8 = b'*';

/// The results of resp_get_length that are no length.
const LENGTH_NULL: i32 = -1;
const LENGTH_TRUNC: i32 = -2;
const LENGTH_TOO_LARGE: i32 = -3;
const LENGTH_NEGATIVE: i32 = -4;

/// Why the parse gives up. `Trunc` is the `goto trunc` of the original,
/// which prints the marker and returns to the caller, and `Stop` is a
/// read past the captured data, which ends the packet.
enum Fail {
    Trunc,
    Stop(Stop),
}

impl From<Stop> for Fail {
    fn from(stop: Stop) -> Self {
        Fail::Stop(stop)
    }
}

impl From<Truncated> for Fail {
    fn from(truncated: Truncated) -> Self {
        Fail::Stop(truncated.into())
    }
}

/// Prints the messages of `length` bytes in `bp`, one after another as
/// Redis pipelining sends them. print-resp.c, resp_print.
pub fn resp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "resp";
    nd_print!(ndo, ": RESP")?;
    // The original passes the length on as an int.
    let mut left = match i32::try_from(length) {
        Ok(length) => length as usize,
        Err(_) => return nd_print_trunc(ndo),
    };
    let mut pos = 0;
    while left > 0 {
        match resp_parse(ndo, bp, pos, left) {
            Ok(used) => {
                pos += used;
                left -= used;
            }
            Err(Fail::Trunc) => return nd_print_trunc(ndo),
            Err(Fail::Stop(stop)) => return Err(stop),
        }
    }
    Ok(())
}

/// Prints the message at `pos` with `left` bytes to go and returns its
/// length. The original calls itself for each element of an array. The
/// counts of the open arrays are kept here, so that a packet of nested
/// arrays cannot exhaust the stack. print-resp.c, resp_parse and
/// resp_print_bulk_array.
fn resp_parse(ndo: &mut Netdissect, bp: &[u8], start: usize, left: usize) -> Result<usize, Fail> {
    let (mut pos, mut left) = (start, left);
    let mut open: Vec<u32> = Vec::new();
    loop {
        if left < 1 {
            return Err(Fail::Trunc);
        }
        let (used, count) = match get_u8(bp, pos)? {
            RESP_SIMPLE_STRING | RESP_INTEGER | RESP_ERROR => {
                (print_string_error_integer(ndo, bp, pos, left)?, 0)
            }
            RESP_BULK_STRING => (print_bulk_string(ndo, bp, pos, left)?, 0),
            RESP_ARRAY => print_array_header(ndo, bp, pos, left)?,
            _ => (print_inline(ndo, bp, pos, left)?, 0),
        };
        pos += used;
        left -= used;
        if count > 0 {
            open.push(count);
            continue;
        }
        // The element is done, and so is each array it completes.
        loop {
            let Some(count) = open.last_mut() else {
                return Ok(pos - start);
            };
            *count -= 1;
            if *count > 0 {
                break;
            }
            open.pop();
        }
    }
}

/// Prints `n` bytes from `at` in quotes. print-resp.c, RESP_PRINT_SEGMENT.
fn print_segment(ndo: &mut Netdissect, bp: &[u8], at: usize, n: usize) -> Result<(), Fail> {
    nd_print!(ndo, " \"")?;
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    if !nd_printn(ndo, bp, at, n)? {
        return Err(Fail::Trunc);
    }
    fn_print_char(ndo, b'"')?;
    Ok(())
}

/// Moves `at` to the next CR LF within `left` bytes. print-resp.c,
/// FIND_CRLF.
fn find_crlf(bp: &[u8], at: &mut usize, left: &mut usize) -> Result<(), Fail> {
    loop {
        if *left < 2 || tcheck_len(bp, *at, 2).is_err() {
            return Err(Fail::Trunc);
        }
        if get_u8(bp, *at)? == b'\r' && get_u8(bp, *at + 1)? == b'\n' {
            return Ok(());
        }
        *at += 1;
        *left -= 1;
    }
}

/// Moves `at` past the run of CR and LF there. The run may be empty
/// unless the data ends at `at`. print-resp.c, CONSUME_CR_OR_LF.
fn consume_cr_or_lf(bp: &[u8], at: &mut usize, left: &mut usize) -> Result<(), Fail> {
    let mut found = false;
    loop {
        let Some(&c) = bp.get(*at).filter(|_| *left > 0) else {
            return if found { Ok(()) } else { Err(Fail::Trunc) };
        };
        if c != b'\r' && c != b'\n' {
            return Ok(());
        }
        found = true;
        *at += 1;
        *left -= 1;
    }
}

/// Prints a simple string, an error or an integer up to its CR LF.
/// print-resp.c, resp_print_string_error_integer.
fn print_string_error_integer(
    ndo: &mut Netdissect,
    bp: &[u8],
    pos: usize,
    left: usize,
) -> Result<usize, Fail> {
    let text = pos + 1;
    let (mut at, mut rest) = (text, left - 1);
    find_crlf(bp, &mut at, &mut rest)?;
    let len = at - text;
    print_segment(ndo, bp, text, len)?;
    Ok(1 + len + 2)
}

/// Prints what a length that is no length means, or gives up when it is
/// cut. print-resp.c, resp_print_bulk_string and resp_print_bulk_array.
fn print_no_length(ndo: &mut Netdissect, len: i32) -> Result<(), Fail> {
    match len {
        LENGTH_NULL => nd_print!(ndo, " null")?,
        LENGTH_TRUNC => return Err(Fail::Trunc),
        LENGTH_TOO_LARGE => nd_print!(ndo, " length too large")?,
        LENGTH_NEGATIVE => nd_print!(ndo, " length negative and not -1")?,
        _ => nd_print!(ndo, " invalid")?,
    }
    Ok(())
}

/// Prints a bulk string. print-resp.c, resp_print_bulk_string.
fn print_bulk_string(
    ndo: &mut Netdissect,
    bp: &[u8],
    pos: usize,
    left: usize,
) -> Result<usize, Fail> {
    let (mut at, mut rest) = (pos + 1, left - 1);
    let string_len = get_length(bp, &mut at, &mut rest)?;
    if string_len < 0 {
        print_no_length(ndo, string_len)?;
        return Ok(left - rest);
    }
    if string_len == 0 {
        nd_print!(ndo, " empty")?;
    } else {
        let n = string_len as usize;
        if rest < n || tcheck_len(bp, at, n).is_err() {
            return Err(Fail::Trunc);
        }
        print_segment(ndo, bp, at, n)?;
        at += n;
        rest -= n;
    }
    // The CR LF after the string may come later, and the bytes up to it
    // are skipped.
    find_crlf(bp, &mut at, &mut rest)?;
    rest -= 2;
    Ok(left - rest)
}

/// Prints the header of an array and returns its length with the count
/// of elements that follow. print-resp.c, resp_print_bulk_array.
fn print_array_header(
    ndo: &mut Netdissect,
    bp: &[u8],
    pos: usize,
    left: usize,
) -> Result<(usize, u32), Fail> {
    let (mut at, mut rest) = (pos + 1, left - 1);
    let array_len = get_length(bp, &mut at, &mut rest)?;
    if array_len > 0 {
        return Ok((left - rest, array_len.unsigned_abs()));
    }
    if array_len == 0 {
        nd_print!(ndo, " empty")?;
    } else {
        print_no_length(ndo, array_len)?;
    }
    Ok((left - rest, 0))
}

/// Prints an inline command, a line that ends with CR, LF or both, as
/// telnet and nc send it. print-resp.c, resp_print_inline.
fn print_inline(ndo: &mut Netdissect, bp: &[u8], pos: usize, left: usize) -> Result<usize, Fail> {
    let (mut at, mut rest) = (pos, left);
    consume_cr_or_lf(bp, &mut at, &mut rest)?;
    let text = at;
    loop {
        if rest < 1 {
            return Err(Fail::Trunc);
        }
        let c = get_u8(bp, at)?;
        if c == b'\r' || c == b'\n' {
            break;
        }
        at += 1;
        rest -= 1;
    }
    print_segment(ndo, bp, text, at - text)?;
    consume_cr_or_lf(bp, &mut at, &mut rest)?;
    Ok(left - rest)
}

/// Reads the length that ends with CR LF at `at` and moves `at` past it,
/// or past the byte that makes it invalid. Returns the length, -1 for
/// null, or one of the other results that are no length.
/// print-resp.c, resp_get_length.
fn get_length(bp: &[u8], at: &mut usize, left: &mut usize) -> Result<i32, Stop> {
    let start = *at;
    let (code, end) = read_length(bp, start, *left)?;
    *at = end;
    *left = left.saturating_sub(end - start);
    Ok(code)
}

/// The length at `at` and the end of what it read. Any byte where a digit
/// or the CR LF should be makes it invalid, and the end is past that byte.
/// print-resp.c, resp_get_length.
fn read_length(bp: &[u8], at: usize, len: usize) -> Result<(i32, usize), Stop> {
    const INVALID: i32 = -5;
    let (mut p, mut len) = (at, len);
    if len == 0 {
        return Ok((LENGTH_TRUNC, p));
    }
    let neg = get_u8(bp, p)? == b'-';
    if neg {
        p += 1;
        len -= 1;
    }
    let mut result: i32 = 0;
    let mut too_large = false;
    let mut saw_digit = false;
    loop {
        if len == 0 {
            return Ok((LENGTH_TRUNC, p));
        }
        let c = get_u8(bp, p)?;
        if !c.is_ascii_digit() {
            if !saw_digit {
                return Ok((INVALID, p + 1));
            }
            break;
        }
        let c = i32::from(c - b'0');
        // The value sticks below the overflow of an int.
        if result > i32::MAX / 10 {
            too_large = true;
        } else {
            result *= 10;
            if result == (i32::MAX / 10) * 10 && c > i32::MAX % 10 {
                too_large = true;
            } else {
                result += c;
            }
        }
        p += 1;
        len -= 1;
        saw_digit = true;
    }
    if get_u8(bp, p)? != b'\r' {
        return Ok((INVALID, p + 1));
    }
    p += 1;
    len -= 1;
    if len == 0 {
        return Ok((LENGTH_TRUNC, p));
    }
    if get_u8(bp, p)? != b'\n' {
        return Ok((INVALID, p + 1));
    }
    p += 1;
    if neg {
        // Only -1 is valid, and it means null.
        if too_large || result != 1 {
            return Ok((LENGTH_NEGATIVE, p));
        }
        return Ok((LENGTH_NULL, p));
    }
    Ok((if too_large { LENGTH_TOO_LARGE } else { result }, p))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn print_len(data: &[u8], length: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = resp_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_len(data, data.len() as u32);
        assert!(result.is_ok(), "{text}");
        text
    }

    #[test]
    fn pipelined_messages_of_every_type() {
        assert_eq!(
            print(b"*2\r\n$4\r\nINCR\r\n$1\r\nz\r\n+OK\r\n:12\r\n-ERR x\r\n"),
            ": RESP \"INCR\" \"z\" \"OK\" \"12\" \"ERR x\""
        );
        assert_eq!(print(b"+a\x01\xe1\r\n"), ": RESP \"a^AM-a\"");
    }

    #[test]
    fn inline_commands_end_with_any_run_of_cr_and_lf() {
        assert_eq!(print(b"PING\r\n\nPING\n"), ": RESP \"PING\" \"PING\"");
        assert_eq!(print(b"\r\nPING\r"), ": RESP \"PING\"");
        assert_eq!(print(b"PING"), ": RESP [|resp]");
    }

    #[test]
    fn lengths_that_are_no_length() {
        assert_eq!(print(b"$-1\r\n*-1\r\n"), ": RESP null null");
        assert_eq!(print(b"*0\r\n$0\r\n\r\n"), ": RESP empty empty");
        assert_eq!(
            print(b"$-2\r\n$-0\r\n*-99999999999\r\n"),
            ": RESP length negative and not -1 length negative and not -1 length negative and not -1"
        );
        assert_eq!(
            print(b"$2147483648\r\n*99999999999\r\n"),
            ": RESP length too large length too large"
        );
        // The largest length is valid, and the data is too short for it.
        assert_eq!(print(b"$2147483647\r\n"), ": RESP [|resp]");
    }

    #[test]
    fn an_invalid_length_skips_the_bad_byte_and_goes_on() {
        assert_eq!(print(b"*x+OK\r\n"), ": RESP invalid \"OK\"");
        assert_eq!(print(b"$1x+OK\r\n"), ": RESP invalid \"OK\"");
        assert_eq!(print(b"$1\rx+OK\r\n"), ": RESP invalid \"OK\"");
        assert_eq!(print(b"$-+OK\r\n"), ": RESP invalid \"OK\"");
        assert_eq!(print(b"$1"), ": RESP [|resp]");
        assert_eq!(print(b"$1\r"), ": RESP [|resp]");
    }

    #[test]
    fn bytes_before_the_crlf_of_a_bulk_string_are_skipped() {
        assert_eq!(print(b"$3\r\nabcXY\r\n+OK\r\n"), ": RESP \"abc\" \"OK\"");
    }

    #[test]
    fn nested_arrays_count_their_elements() {
        assert_eq!(
            print(b"*2\r\n*1\r\n+a\r\n+b\r\n+c\r\n"),
            ": RESP \"a\" \"b\" \"c\""
        );
        let mut deep = b"*1\r\n".repeat(20000);
        deep.extend_from_slice(b"+a\r\n");
        assert_eq!(print(&deep), ": RESP \"a\"");
        assert_eq!(print(b"*3\r\n+a\r\n"), ": RESP \"a\" [|resp]");
    }

    #[test]
    fn the_end_of_the_data_and_the_end_of_the_capture() {
        // The length goes past the captured data. The checks of the
        // original print the marker, and reads past the data stop.
        let (text, result) = print_len(b"+OK\r", 10);
        assert_eq!(text, ": RESP [|resp]");
        assert!(result.is_ok());
        let (text, result) = print_len(b"$3\r\nab", 10);
        assert_eq!(text, ": RESP [|resp]");
        assert!(result.is_ok());
        let (text, result) = print_len(b"abc", 10);
        assert_eq!(text, ": RESP");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result) = print_len(b"+OK\r\n", 0x8000_0000);
        assert_eq!(text, ": RESP [|resp]");
        assert!(result.is_ok());
        // The length ends before the data.
        assert_eq!(print_len(b"+OK\r\n", 4).0, ": RESP [|resp]");
    }

    #[test]
    fn damaged_messages_never_panic() {
        let message = b"*3\r\n$4\r\nINCR\r\n:-1\r\n*-1\r\nPING\n$-1\r\n";
        for end in 0..=message.len() {
            for length in [0, end, message.len(), 1000] {
                let _ = print_len(&message[..end], length as u32);
            }
        }
    }
}
