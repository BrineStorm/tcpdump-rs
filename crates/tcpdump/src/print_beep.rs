// Copyright (C) 2000, Richard Sharpe
//
// This software may be distributed either under the terms of the
// BSD-style license that accompanies tcpdump or under the GNU GPL
// version 2 or later.
//
// print-beep.c

//! The Blocks Extensible Exchange Protocol of RFC 3080, told by the
//! keyword at the start of a segment. print-beep.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_bytes;
use crate::netdissect::{Netdissect, PrintResult, nd_print};

/// The keywords of the frames in the order of the checks, with the text
/// printed for each.
const KEYWORDS: &[(&[u8], &str)] = &[
    (b"MSG", " BEEP MSG"),
    (b"RPY ", " BEEP RPY"),
    (b"ERR ", " BEEP ERR"),
    (b"ANS ", " BEEP ANS"),
    (b"NUL ", " BEEP NUL"),
    (b"SEQ ", " BEEP SEQ"),
    (b"END", " BEEP END"),
];

/// Whether the 4 bytes at the start of `bp` compare equal to `keyword`
/// with `strncmp`, which stops at the first NUL of both. "MSG" and "END"
/// have 3 letters, so they match only when a NUL follows them. Nothing
/// matches when fewer than 4 bytes were captured or `length` is below 4.
/// print-beep.c, l_strnstart.
fn l_strnstart(keyword: &[u8], bp: &[u8], length: u32) -> bool {
    let Ok(start) = get_bytes(bp, 0, 4) else {
        return false;
    };
    if 4 > length {
        return false;
    }
    for (i, &b) in start.iter().enumerate() {
        let k = keyword.get(i).copied().unwrap_or(0);
        if k != b {
            return false;
        }
        if k == 0 {
            break;
        }
    }
    true
}

/// Prints the kind of a BEEP segment of `length` bytes. print-beep.c,
/// beep_print.
pub fn beep_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "beep";
    let text = KEYWORDS
        .iter()
        .find(|(keyword, _)| l_strnstart(keyword, bp, length))
        .map_or(" BEEP (payload or undecoded)", |&(_, text)| text);
    nd_print!(ndo, "{text}")
}
