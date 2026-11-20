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
// Original code by Hannes Gredler (hannes@gredler.at)
// Turned into common "text protocol" code, which this uses, by
// Guy Harris.

//! Session Initiation Protocol (SIP) printer, after print-sip.c.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::{Netdissect, PrintResult};
use crate::util_print::{RESP_CODE_SECOND_TOKEN, txtproto_print};

/// The request commands. print-sip.c, sipcmds.
const SIPCMDS: &[&str] = &[
    "ACK",
    "BYE",
    "CANCEL",
    "DO",
    "INFO",
    "INVITE",
    "MESSAGE",
    "NOTIFY",
    "OPTIONS",
    "PRACK",
    "QAUTH",
    "REFER",
    "REGISTER",
    "SPRACK",
    "SUBSCRIBE",
    "UPDATE",
    "PUBLISH",
];

/// print-sip.c, sip_print.
pub fn sip_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "sip";
    txtproto_print(ndo, pptr, len, Some(SIPCMDS), RESP_CODE_SECOND_TOKEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_strings, read};

    #[test]
    fn commands_match_the_original() {
        let source = read("print-sip.c");
        assert_eq!(c_strings(&source, "sipcmds"), SIPCMDS);
    }
}
