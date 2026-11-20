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

//! Hypertext Transfer Protocol (HTTP) printer, after print-http.c.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::{Netdissect, PrintResult};
use crate::util_print::{RESP_CODE_SECOND_TOKEN, txtproto_print};

/// The request commands, with those of WebDAV. print-http.c, httpcmds.
const HTTPCMDS: &[&str] = &[
    "GET",
    "PUT",
    "COPY",
    "HEAD",
    "LOCK",
    "MOVE",
    "POLL",
    "POST",
    "BCOPY",
    "BMOVE",
    "MKCOL",
    "TRACE",
    "LABEL",
    "MERGE",
    "DELETE",
    "SEARCH",
    "UNLOCK",
    "REPORT",
    "UPDATE",
    "NOTIFY",
    "BDELETE",
    "CONNECT",
    "OPTIONS",
    "CHECKIN",
    "PROPFIND",
    "CHECKOUT",
    "CCM_POST",
    "SUBSCRIBE",
    "PROPPATCH",
    "BPROPFIND",
    "BPROPPATCH",
    "UNCHECKOUT",
    "MKACTIVITY",
    "MKWORKSPACE",
    "UNSUBSCRIBE",
    "RPC_CONNECT",
    "VERSION-CONTROL",
    "BASELINE-CONTROL",
];

/// print-http.c, http_print.
pub fn http_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "http";
    txtproto_print(ndo, pptr, len, Some(HTTPCMDS), RESP_CODE_SECOND_TOKEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_strings, read};

    #[test]
    fn commands_match_the_original() {
        let source = read("print-http.c");
        assert_eq!(c_strings(&source, "httpcmds"), HTTPCMDS);
    }
}
