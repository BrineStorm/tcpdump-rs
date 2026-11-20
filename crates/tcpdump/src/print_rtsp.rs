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

//! Real Time Streaming Protocol (RTSP) printer, after print-rtsp.c.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::{Netdissect, PrintResult};
use crate::util_print::{RESP_CODE_SECOND_TOKEN, txtproto_print};

/// The request commands. print-rtsp.c, rtspcmds.
const RTSPCMDS: &[&str] = &[
    "DESCRIBE",
    "ANNOUNCE",
    "GET_PARAMETER",
    "OPTIONS",
    "PAUSE",
    "PLAY",
    "RECORD",
    "REDIRECT",
    "SETUP",
    "SET_PARAMETER",
    "TEARDOWN",
];

/// print-rtsp.c, rtsp_print.
pub fn rtsp_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "rtsp";
    txtproto_print(ndo, pptr, len, Some(RTSPCMDS), RESP_CODE_SECOND_TOKEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_strings, read};

    #[test]
    fn commands_match_the_original() {
        let source = read("print-rtsp.c");
        assert_eq!(c_strings(&source, "rtspcmds"), RTSPCMDS);
    }
}
