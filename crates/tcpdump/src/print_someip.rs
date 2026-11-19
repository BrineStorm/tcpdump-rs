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
// Original code by Francesco Fondelli (francesco dot fondelli, gmail dot com)

//! SOME/IP, the Scalable service-Oriented MiddlewarE over IP. print-someip.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, nd_print_protocol_caps, tok2str};

/// The size of the header, the message ID to the return code.
const SOMEIP_HDR_LEN: u32 = 16;

const MESSAGE_TYPE_VALUES: &[(u8, &str)] = &[
    (0x00, "REQUEST"),
    (0x01, "REQUEST_NO_RETURN"),
    (0x02, "NOTIFICATION"),
    (0x80, "RESPONSE"),
    (0x81, "ERROR"),
    (0x20, "TP_REQUEST"),
    (0x21, "TP_REQUEST_NO_RETURN"),
    (0x22, "TP_NOTIFICATION"),
    (0xa0, "TP_RESPONSE"),
    (0xa1, "TP_ERROR"),
];

const RETURN_CODE_VALUES: &[(u8, &str)] = &[
    (0x00, "E_OK"),
    (0x01, "E_NOT_OK"),
    (0x02, "E_UNKNOWN_SERVICE"),
    (0x03, "E_UNKNOWN_METHOD"),
    (0x04, "E_NOT_READY"),
    (0x05, "E_NOT_REACHABLE"),
    (0x06, "E_TIMEOUT"),
    (0x07, "E_WRONG_PROTOCOL_VERSION"),
    (0x08, "E_WRONG_INTERFACE_VERSION"),
    (0x09, "E_MALFORMED_MESSAGE"),
    (0x0a, "E_WRONG_MESSAGE_TYPE"),
    (0x0b, "E_E2E_REPEATED"),
    (0x0c, "E_E2E_WRONG_SEQUENCE"),
    (0x0d, "E_E2E"),
    (0x0e, "E_E2E_NOT_AVAILABLE"),
    (0x0f, "E_E2E_NO_NEW_DATA"),
];

/// Prints the SOME/IP header of the message of `len` bytes at `bp`.
/// print-someip.c, someip_print.
pub fn someip_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "someip";
    nd_print_protocol_caps(ndo)?;
    if len < SOMEIP_HDR_LEN {
        return nd_print_invalid(ndo);
    }
    let message_id = get_be_u32(bp, 0)?;
    let service_id = message_id >> 16;
    let kind = if message_id & 0x8000 != 0 {
        "event"
    } else {
        "method"
    };
    let method_or_event_id = message_id & 0x7fff;
    nd_print!(ndo, ", service {service_id}, {kind} {method_or_event_id}")?;
    nd_print!(ndo, ", len {}", get_be_u32(bp, 4)?)?;
    let request_id = get_be_u32(bp, 8)?;
    let (client_id, session_id) = (request_id >> 16, request_id & 0xffff);
    nd_print!(ndo, ", client {client_id}, session {session_id}")?;
    nd_print!(ndo, ", pver {}", get_u8(bp, 12)?)?;
    nd_print!(ndo, ", iver {}", get_u8(bp, 13)?)?;
    let message_type = tok2str(MESSAGE_TYPE_VALUES, get_u8(bp, 14)?).unwrap_or("Unknown");
    nd_print!(ndo, ", msgtype {message_type}")?;
    let return_code = tok2str(RETURN_CODE_VALUES, get_u8(bp, 15)?).unwrap_or("Unknown");
    nd_print!(ndo, ", retcode {return_code}\n")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, read, values};

    fn print(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = someip_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn tables_match_the_original() {
        let source = read("print-someip.c");
        let defines = c_constants(&[&source]);
        assert_eq!(
            values(MESSAGE_TYPE_VALUES),
            c_table_values(&source, "message_type_values", &defines)
        );
        assert_eq!(
            values(RETURN_CODE_VALUES),
            c_table_values(&source, "return_code_values", &defines)
        );
    }

    #[test]
    fn headers() {
        let data = [
            0x12, 0x34, 0x80, 0x05, 0, 0, 0, 8, 0, 1, 0, 2, 1, 3, 0xa1, 0x0f,
        ];
        let (text, result) = print(&data, 16);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "SOMEIP, service 4660, event 5, len 8, client 1, session 2, pver 1, iver 3, \
             msgtype TP_ERROR, retcode E_E2E_NO_NEW_DATA\n"
        );
        let data = [0, 1, 0, 2, 0, 0, 0, 8, 0, 0, 0, 0, 1, 1, 0x40, 0x10];
        let (text, _) = print(&data, 16);
        assert!(
            text.ends_with(
                "method 2, len 8, client 0, session 0, pver 1, iver 1, msgtype \
                            Unknown, retcode Unknown\n"
            ),
            "{text}"
        );
        assert_eq!(print(&data, 15).0, "SOMEIP (invalid)");
        let (text, result) = print(&data[..13], 16);
        assert!(text.ends_with("pver 1"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
