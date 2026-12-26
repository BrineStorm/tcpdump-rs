//	$NetBSD: print-telnet.c,v 1.2 1999/10/11 12:40:12 sjg Exp $
//
//-
// Copyright (c) 1997, 1998 The NetBSD Foundation, Inc.
// All rights reserved.
//
// This code is derived from software contributed to The NetBSD Foundation
// by Simon J. Gerraty.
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
//
//      @(#)Copyright (c) 1994, Simon J. Gerraty.
//
//      This is free software.  It comes with NO WARRANTY.
//      Permission to use, modify and distribute this source code
//      is granted subject to the following conditions.
//      1/ that the above copyright notice and this notice
//      are preserved in all copies.

//! Telnet commands and option negotiation. print-telnet.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_ascii::hex_print_with_offset;
use crate::util_print::printf_alt_hex;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const TELCMD_FIRST: u8 = 236;

const TELOPT_AUTHENTICATION: u8 = 37;
const TELOPT_ENCRYPT: u8 = 38;
const NTELOPTS: u8 = 40;

/// The names of the commands from TELCMD_FIRST to IAC.
const TELCMDS: [&str; 20] = [
    "EOF", "SUSP", "ABORT", "EOR", "SE", "NOP", "DMARK", "BRK", "IP", "AO", "AYT", "EC", "EL",
    "GA", "SB", "WILL", "WONT", "DO", "DONT", "IAC",
];

const TELOPTS: [&str; NTELOPTS as usize] = [
    "BINARY",
    "ECHO",
    "RCP",
    "SUPPRESS GO AHEAD",
    "NAME",
    "STATUS",
    "TIMING MARK",
    "RCTE",
    "NAOL",
    "NAOP",
    "NAOCRD",
    "NAOHTS",
    "NAOHTD",
    "NAOFFD",
    "NAOVTS",
    "NAOVTD",
    "NAOLFD",
    "EXTEND ASCII",
    "LOGOUT",
    "BYTE MACRO",
    "DATA ENTRY TERMINAL",
    "SUPDUP",
    "SUPDUP OUTPUT",
    "SEND LOCATION",
    "TERMINAL TYPE",
    "END OF RECORD",
    "TACACS UID",
    "OUTPUT MARKING",
    "TTYLOC",
    "3270 REGIME",
    "X.3 PAD",
    "NAWS",
    "TSPEED",
    "LFLOW",
    "LINEMODE",
    "XDISPLOC",
    "OLD-ENVIRON",
    "AUTHENTICATION",
    "ENCRYPT",
    "NEW-ENVIRON",
];

// The suboption names. An empty name stands for a NULL of the original.
const CMDS: &[&str] = &["IS", "SEND", "INFO"];
const AUTHCMD: &[&str] = &["IS", "SEND", "REPLY", "NAME"];
const AUTHTYPE: &[&str] = &[
    "NULL",
    "KERBEROS_V4",
    "KERBEROS_V5",
    "SPX",
    "MINK",
    "SRP",
    "RSA",
    "SSL",
    "",
    "",
    "LOKI",
    "SSA",
    "KEA_SJ",
    "KEA_SJ_INTEG",
    "DSS",
    "NTLM",
];
const ENCCMD: &[&str] = &[
    "IS",
    "SUPPORT",
    "REPLY",
    "START",
    "END",
    "REQUEST-START",
    "REQUEST-END",
    "END_KEYID",
    "DEC_KEYID",
];
const ENCTYPE: &[&str] = &[
    "NULL",
    "DES_CFB64",
    "DES_OFB64",
    "DES3_CFB64",
    "DES3_OFB64",
    "",
    "CAST5_40_CFB64",
    "CAST5_40_OFB64",
    "CAST128_CFB64",
    "CAST128_OFB64",
];

/// print-telnet.c, STR_OR_ID.
fn str_or_id(x: u8, table: &[&'static str]) -> String {
    match table.get(usize::from(x)) {
        Some(name) if !name.is_empty() => (*name).to_owned(),
        _ => printf_alt_hex(x.into()),
    }
}

/// The bytes of one command, read within the length of the packet.
struct Command<'a> {
    data: &'a [u8],
    sp: usize,
    length: u32,
}

impl Command<'_> {
    /// print-telnet.c, FETCH, with None for `goto pktend`.
    fn fetch(&mut self) -> Result<Option<u8>, Stop> {
        if self.length < 1 {
            return Ok(None);
        }
        let c = get_u8(self.data, self.sp)?;
        self.sp += 1;
        self.length -= 1;
        Ok(Some(c))
    }
}

/// Parses the command at `sp`, which starts with IAC, and prints it when
/// `print` is set. Returns its size, or None when it is cut or unknown.
/// print-telnet.c, telnet_parse.
fn telnet_parse(
    ndo: &mut Netdissect,
    data: &[u8],
    sp: usize,
    length: u32,
    print: bool,
) -> Result<Option<usize>, Stop> {
    let mut cmd = Command { data, sp, length };
    let mut out = String::new();
    let size = parse(&mut cmd, &mut out, print)?.map(|()| cmd.sp - sp);
    if print {
        nd_print!(ndo, "{out}")?;
    }
    Ok(size)
}

/// The body of `telnet_parse`, which collects the text in `out` when
/// `print` is set. The pass that only measures the commands skips the text,
/// which took a third of the time on a mixed capture.
fn parse(cmd: &mut Command, out: &mut String, print: bool) -> Result<Option<()>, Stop> {
    use std::fmt::Write as _;
    let Some(IAC) = cmd.fetch()? else {
        return Ok(None);
    };
    let Some(c) = cmd.fetch()? else {
        return Ok(None);
    };
    if c == IAC {
        out.push_str("IAC IAC");
        return Ok(Some(()));
    }
    let Some(&name) = c
        .checked_sub(TELCMD_FIRST)
        .and_then(|i| TELCMDS.get(usize::from(i)))
    else {
        return Ok(None);
    };
    if !matches!(c, DONT | DO | WONT | WILL | SB) {
        out.push_str(name);
        return Ok(Some(()));
    }
    let Some(x) = cmd.fetch()? else {
        return Ok(None);
    };
    // Writing to a string cannot fail.
    if print {
        let _ = match TELOPTS.get(usize::from(x)) {
            Some(option) => write!(out, "{name} {option}"),
            None => write!(out, "{name} {}", printf_alt_hex(x.into())),
        };
    }
    if c != SB {
        return Ok(Some(()));
    }
    // IAC SB .... IAC SE
    let mut p = cmd.sp;
    while cmd.length as usize > p + 1 - cmd.sp {
        if get_u8(cmd.data, p)? == IAC && get_u8(cmd.data, p + 1)? == SE {
            break;
        }
        p += 1;
    }
    if get_u8(cmd.data, p)? != IAC {
        return Ok(None);
    }
    let tables: &[&[&str]] = match x {
        TELOPT_AUTHENTICATION => &[AUTHCMD, AUTHTYPE],
        TELOPT_ENCRYPT => &[ENCCMD, ENCTYPE],
        _ => &[CMDS],
    };
    for table in tables {
        if p <= cmd.sp {
            break;
        }
        let Some(c) = cmd.fetch()? else {
            return Ok(None);
        };
        if print {
            let _ = write!(out, " {}", str_or_id(c, table));
        }
    }
    while p > cmd.sp {
        let Some(x) = cmd.fetch()? else {
            return Ok(None);
        };
        if print {
            let _ = write!(out, " {}", printf_alt_hex(x.into()));
        }
    }
    // The terminating IAC SE, which the size includes even when the
    // length ends before SE.
    out.push_str(" SE");
    cmd.sp += 2;
    Ok(Some(()))
}

/// Prints the Telnet commands at the start of a TCP payload.
/// print-telnet.c, telnet_print.
pub fn telnet_print(ndo: &mut Netdissect, data: &[u8], mut length: u32) -> PrintResult {
    ndo.protocol = "telnet";
    let hex = ndo.big_xflag != 0 && ndo.vflag > 2;
    let mut first = true;
    let mut sp = 0;
    while length > 0 && get_u8(data, sp)? == IAC {
        // Parse the command without printing it to learn its size.
        let Some(l) = telnet_parse(ndo, data, sp, length, false)? else {
            break;
        };
        if hex {
            if first {
                nd_print!(ndo, "\nTelnet:")?;
            }
            let size = u32::try_from(l).unwrap_or(u32::MAX);
            let oset = u32::try_from(sp).unwrap_or(u32::MAX);
            hex_print_with_offset(ndo, "\n", after(data, sp), size, oset)?;
            if l > 8 {
                nd_print!(ndo, "\n\t\t\t\t")?;
            } else {
                nd_print!(ndo, "{:width$}\t", "", width = (8 - l) * 3)?;
            }
        } else {
            nd_print!(ndo, "{}", if first { " [telnet " } else { ", " })?;
        }
        telnet_parse(ndo, data, sp, length, true)?;
        first = false;
        sp += l;
        // A subnegotiation cut after its IAC counts two bytes more than
        // the length, which wraps like the u_int of the original.
        length = length.wrapping_sub(u32::try_from(l).unwrap_or(u32::MAX));
    }
    if !first {
        nd_print!(ndo, "{}", if hex { "\n" } else { "]" })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, module_constants, read};

    fn print(data: &[u8], length: u32, verbose: bool) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            if verbose {
                ndo.big_xflag = 1;
                ndo.vflag = 3;
            }
            result = telnet_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8]) -> String {
        let (out, result) = print(data, data.len().try_into().expect("length"), false);
        assert!(result.is_ok(), "{out}");
        out
    }

    /// The strings of the array `name` in the source, with "" for NULL.
    fn c_names<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        let at = source.find(&format!("*{name}[")).expect(name);
        let body = source.get(at..).expect(name);
        let body = body.get(body.find('{').expect(name) + 1..body.find("};").expect(name));
        body.expect(name)
            .split(',')
            .map(str::trim)
            .take_while(|item| *item != "0")
            .filter(|item| !item.is_empty())
            .map(|item| {
                if item == "NULL" {
                    ""
                } else {
                    item.trim_matches('"')
                }
            })
            .collect()
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-telnet.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_telnet.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 11);
        assert_eq!(c_names(&source, "telcmds"), TELCMDS);
        assert_eq!(c_names(&source, "telopts"), TELOPTS);
        assert_eq!(c_names(&source, "cmds"), CMDS);
        assert_eq!(c_names(&source, "authcmd"), AUTHCMD);
        assert_eq!(c_names(&source, "authtype"), AUTHTYPE);
        assert_eq!(c_names(&source, "enccmd"), ENCCMD);
        assert_eq!(c_names(&source, "enctype"), ENCTYPE);
    }

    #[test]
    fn commands() {
        assert_eq!(whole(b"plain"), "");
        assert_eq!(
            whole(&[IAC, DONT, 36, IAC, IAC, IAC, 241, IAC, WILL, 40, b'x']),
            " [telnet DONT OLD-ENVIRON, IAC IAC, NOP, WILL 0x28]"
        );
        // Unknown commands and cut ones end the list.
        assert_eq!(whole(&[IAC, 241, IAC, 200, IAC, 241]), " [telnet NOP]");
        assert_eq!(whole(&[IAC, DO]), "");
    }

    #[test]
    fn subnegotiations() {
        assert_eq!(
            whole(&[IAC, SB, 24, 1, IAC, SE]),
            " [telnet SB TERMINAL TYPE SEND SE]"
        );
        assert_eq!(
            whole(&[IAC, SB, 37, 2, 8, 0, 7, IAC, SE]),
            " [telnet SB AUTHENTICATION REPLY 0x8 0 0x7 SE]"
        );
        assert_eq!(
            whole(&[IAC, SB, 38, 0, 5, IAC, SE]),
            " [telnet SB ENCRYPT IS 0x5 SE]"
        );
        assert_eq!(whole(&[IAC, SB, 38, IAC, SE]), " [telnet SB ENCRYPT SE]");
        assert_eq!(whole(&[IAC, SB, 1, 3, 4]), "");
        // An IAC at the end of the length counts SE after it, so the next
        // command starts past the length.
        let (out, result) = print(&[IAC, SB, 1, 3, IAC, IAC], 5, false);
        assert_eq!(out, " [telnet SB ECHO 0x3 SE");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn hex_dumps() {
        let data = [IAC, WILL, 1, IAC, SB, 24, 1, 2, 3, 4, IAC, SE];
        let (out, result) = print(&data, 12, true);
        assert!(result.is_ok());
        assert_eq!(
            out,
            format!(
                "\nTelnet:\n0x0000:  fffb 01{}\tWILL ECHO\
                 \n0x0003:  fffa 1801 0203 04ff f0\n\t\t\t\tSB TERMINAL TYPE SEND 0x2 0x3 0x4 SE\n",
                " ".repeat(15)
            )
        );
    }
}
