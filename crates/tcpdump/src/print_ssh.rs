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

//! Secure Shell (SSH). print-ssh.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_u8;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::nd_print_protocol_caps;

/// Prints the version line at the start of `pptr`, when it is a whole
/// line of printable characters. print-ssh.c, ssh_print_version.
fn ssh_print_version(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    for (idx, want) in b"SSH-".iter().enumerate() {
        if get_u8(pptr, idx)? != *want {
            return Ok(());
        }
    }
    let mut idx = 4;
    while idx < len as usize {
        let c = get_u8(pptr, idx)?;
        if c == b'\r' {
            // A line ends with CR-LF. A CR at the end of the packet or
            // before anything else makes the data binary.
            if idx + 1 >= len as usize || get_u8(pptr, idx + 1)? != b'\n' {
                return Ok(());
            }
            break;
        }
        if c == b'\n' {
            break;
        }
        if !c.is_ascii_graphic() && c != b' ' {
            return Ok(());
        }
        idx += 1;
    }
    if idx >= len as usize {
        // The line goes on past the packet.
        return Ok(());
    }
    nd_print!(ndo, ": ")?;
    nd_print_protocol_caps(ndo)?;
    // The bytes up to `idx` were read above and are printable.
    let line: String = (0..idx)
        .map(|i| get_u8(pptr, i).map(char::from))
        .collect::<Result<_, _>>()?;
    nd_print!(ndo, ": {line}")
}

/// Prints the payload of `len` bytes at `pptr`. print-ssh.c, ssh_print.
pub fn ssh_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "ssh";
    ssh_print_version(ndo, pptr, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;

    fn print_len(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = ssh_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_len(data, data.len() as u32);
        assert!(result.is_ok(), "{text}");
        text
    }

    #[test]
    fn version_lines() {
        assert_eq!(print(b"SSH-2.0-x y\r\n"), ": SSH: SSH-2.0-x y");
        assert_eq!(print(b"SSH-1.99\nrest"), ": SSH: SSH-1.99");
        assert_eq!(print(b"SSH-\n"), ": SSH: SSH-");
    }

    #[test]
    fn other_data_prints_nothing() {
        for data in [
            &b"SSX-2.0\r\n"[..],
            b"SSH-2.0",
            b"SSH-2.0\r",
            b"SSH-2.0\rx\n",
            b"SSH-2.0\x01\n",
            b"SSH-2.0\t\n",
        ] {
            assert_eq!(print(data), "", "{data:?}");
        }
    }

    #[test]
    fn the_end_of_the_capture_stops_the_packet() {
        for (data, len) in [(&b"SS"[..], 9), (b"SSH-2.0", 20), (b"SSH-2.0\r", 20)] {
            let (text, result) = print_len(data, len);
            assert_eq!(text, "");
            assert!(matches!(result, Err(Stop::Truncated)), "{data:?}");
        }
    }
}
