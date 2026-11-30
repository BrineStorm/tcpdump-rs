// Copyright (c) 2013 The TCPDUMP project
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

//! The Ad Hoc Configuration Protocol, draft-chroboczek-ahcp-00 and the
//! sources of ahcpd-0.53. print-ahcp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{LinkAddr, get_ip6addr_string, get_ipaddr_string, get_linkaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Truncated, nd_print};
use crate::util_print::nd_print_invalid_tcheck;
use crate::util_print::{gmtime, nd_format_time, nd_print_protocol_caps, tok2str};

const AHCP_MAGIC_NUMBER: u8 = 43;
const AHCP_VERSION_1: u8 = 1;
const AHCP1_HEADER_FIX_LEN: u32 = 24;
const AHCP1_BODY_MIN_LEN: u32 = 4;

const AHCP1_MSG_DISCOVER: u8 = 0;
const AHCP1_MSG_OFFER: u8 = 1;
const AHCP1_MSG_REQUEST: u8 = 2;
const AHCP1_MSG_ACK: u8 = 3;
const AHCP1_MSG_NACK: u8 = 4;
const AHCP1_MSG_RELEASE: u8 = 5;

const AHCP1_MSG_STR: &[(u8, &str)] = &[
    (AHCP1_MSG_DISCOVER, "Discover"),
    (AHCP1_MSG_OFFER, "Offer"),
    (AHCP1_MSG_REQUEST, "Request"),
    (AHCP1_MSG_ACK, "Ack"),
    (AHCP1_MSG_NACK, "Nack"),
    (AHCP1_MSG_RELEASE, "Release"),
];

const AHCP1_OPT_PAD: u8 = 0;
const AHCP1_OPT_MANDATORY: u8 = 1;
const AHCP1_OPT_ORIGIN_TIME: u8 = 2;
const AHCP1_OPT_EXPIRES: u8 = 3;
const AHCP1_OPT_MY_IPV6_ADDRESS: u8 = 4;
const AHCP1_OPT_MY_IPV4_ADDRESS: u8 = 5;
const AHCP1_OPT_IPV6_PREFIX: u8 = 6;
const AHCP1_OPT_IPV4_PREFIX: u8 = 7;
const AHCP1_OPT_IPV6_ADDRESS: u8 = 8;
const AHCP1_OPT_IPV4_ADDRESS: u8 = 9;
const AHCP1_OPT_IPV6_PREFIX_DELEGATION: u8 = 10;
const AHCP1_OPT_IPV4_PREFIX_DELEGATION: u8 = 11;
const AHCP1_OPT_NAME_SERVER: u8 = 12;
const AHCP1_OPT_NTP_SERVER: u8 = 13;

const AHCP1_OPT_STR: &[(u8, &str)] = &[
    (AHCP1_OPT_PAD, "Pad"),
    (AHCP1_OPT_MANDATORY, "Mandatory"),
    (AHCP1_OPT_ORIGIN_TIME, "Origin Time"),
    (AHCP1_OPT_EXPIRES, "Expires"),
    (AHCP1_OPT_MY_IPV6_ADDRESS, "My-IPv6-Address"),
    (AHCP1_OPT_MY_IPV4_ADDRESS, "My-IPv4-Address"),
    (AHCP1_OPT_IPV6_PREFIX, "IPv6 Prefix"),
    (AHCP1_OPT_IPV4_PREFIX, "IPv4 Prefix"),
    (AHCP1_OPT_IPV6_ADDRESS, "IPv6 Address"),
    (AHCP1_OPT_IPV4_ADDRESS, "IPv4 Address"),
    (AHCP1_OPT_IPV6_PREFIX_DELEGATION, "IPv6 Prefix Delegation"),
    (AHCP1_OPT_IPV4_PREFIX_DELEGATION, "IPv4 Prefix Delegation"),
    (AHCP1_OPT_NAME_SERVER, "Name Server"),
    (AHCP1_OPT_NTP_SERVER, "NTP Server"),
];

/// A time in seconds since 1970. print-ahcp.c, ahcp_time_print.
fn ahcp_time_print(ndo: &mut Netdissect, cp: &[u8], len: u8) -> PrintResult {
    if len != 4 {
        return nd_print_invalid_tcheck(ndo, cp, 0, usize::from(len));
    }
    let t = get_be_u32(cp, 0)?;
    let tm = gmtime(t.into());
    nd_print!(
        ndo,
        ": {}",
        nd_format_time("%Y-%m-%d %H:%M:%S UTC", tm.as_ref())
    )
}

/// A count of seconds. print-ahcp.c, ahcp_seconds_print.
fn ahcp_seconds_print(ndo: &mut Netdissect, cp: &[u8], len: u8) -> PrintResult {
    if len != 4 {
        return nd_print_invalid_tcheck(ndo, cp, 0, usize::from(len));
    }
    nd_print!(ndo, ": {}s", get_be_u32(cp, 0)?)
}

/// A list of items of `size` bytes, each printed by `item`, as the four
/// list printers of the original do. print-ahcp.c,
/// ahcp_ipv6_addresses_print and the ones after it.
fn list_print(
    ndo: &mut Netdissect,
    mut cp: &[u8],
    mut len: u8,
    size: u8,
    item: fn(&Netdissect, &[u8]) -> Result<String, Truncated>,
) -> PrintResult {
    let mut sep = ": ";
    while len != 0 {
        if len < size {
            return nd_print_invalid_tcheck(ndo, cp, 0, usize::from(len));
        }
        let text = item(ndo, cp)?;
        nd_print!(ndo, "{sep}{text}")?;
        cp = after(cp, size.into());
        len -= size;
        sep = ", ";
    }
    Ok(())
}

fn ipv6_address(ndo: &Netdissect, cp: &[u8]) -> Result<String, Truncated> {
    get_ip6addr_string(ndo, cp, 0)
}

fn ipv4_address(ndo: &Netdissect, cp: &[u8]) -> Result<String, Truncated> {
    get_ipaddr_string(ndo, cp, 0)
}

fn ipv6_prefix(ndo: &Netdissect, cp: &[u8]) -> Result<String, Truncated> {
    Ok(format!(
        "{}/{}",
        get_ip6addr_string(ndo, cp, 0)?,
        get_u8(cp, 16)?
    ))
}

fn ipv4_prefix(ndo: &Netdissect, cp: &[u8]) -> Result<String, Truncated> {
    Ok(format!(
        "{}/{}",
        get_ipaddr_string(ndo, cp, 0)?,
        get_u8(cp, 4)?
    ))
}

/// Prints the value of option `option_no`, when the original has a
/// printer for it. print-ahcp.c, data_decoders.
fn data_decoder(ndo: &mut Netdissect, option_no: u8, cp: &[u8], len: u8) -> Option<PrintResult> {
    Some(match option_no {
        AHCP1_OPT_ORIGIN_TIME => ahcp_time_print(ndo, cp, len),
        AHCP1_OPT_EXPIRES => ahcp_seconds_print(ndo, cp, len),
        AHCP1_OPT_MY_IPV6_ADDRESS
        | AHCP1_OPT_IPV6_ADDRESS
        | AHCP1_OPT_NAME_SERVER
        | AHCP1_OPT_NTP_SERVER => list_print(ndo, cp, len, 16, ipv6_address),
        AHCP1_OPT_MY_IPV4_ADDRESS | AHCP1_OPT_IPV4_ADDRESS => {
            list_print(ndo, cp, len, 4, ipv4_address)
        }
        AHCP1_OPT_IPV6_PREFIX | AHCP1_OPT_IPV6_PREFIX_DELEGATION => {
            list_print(ndo, cp, len, 17, ipv6_prefix)
        }
        AHCP1_OPT_IPV4_PREFIX_DELEGATION => list_print(ndo, cp, len, 5, ipv4_prefix),
        // The original has no printer for IPv4 Prefix.
        _ => return None,
    })
}

/// Prints the options in the first `len` bytes of `cp`. print-ahcp.c,
/// ahcp1_options_print.
fn ahcp1_options_print(ndo: &mut Netdissect, mut cp: &[u8], mut len: u16) -> PrintResult {
    while len != 0 {
        let option_no = get_u8(cp, 0)?;
        cp = after(cp, 1);
        len -= 1;
        match tok2str(AHCP1_OPT_STR, option_no) {
            Some(name) => nd_print!(ndo, "\n\t {name}")?,
            None => nd_print!(ndo, "\n\t Unknown-{option_no}")?,
        }
        if option_no == AHCP1_OPT_PAD || option_no == AHCP1_OPT_MANDATORY {
            continue;
        }
        if len == 0 {
            return nd_print_invalid_tcheck(ndo, cp, 0, usize::from(len));
        }
        let option_len = get_u8(cp, 0)?;
        cp = after(cp, 1);
        len -= 1;
        if u16::from(option_len) > len {
            return nd_print_invalid_tcheck(ndo, cp, 0, usize::from(len));
        }
        match data_decoder(ndo, option_no, cp, option_len) {
            Some(result) => result?,
            None => {
                nd_print!(ndo, " (Length {option_len})")?;
                tcheck_len_longjmp(cp, 0, option_len.into())?;
            }
        }
        cp = after(cp, option_len.into());
        len -= u16::from(option_len);
    }
    Ok(())
}

/// Prints the body of a version 1 message. print-ahcp.c,
/// ahcp1_body_print.
fn ahcp1_body_print(ndo: &mut Netdissect, cp: &[u8], mut len: u32) -> PrintResult {
    if len < AHCP1_BODY_MIN_LEN {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    let ty = get_u8(cp, 0)?;
    let mbz = get_u8(cp, 1)?;
    let body_len = get_be_u16(cp, 2)?;
    let cp = after(cp, 4);
    len -= 4;

    if ndo.vflag != 0 {
        match tok2str(AHCP1_MSG_STR, ty) {
            Some(name) => nd_print!(ndo, "\n\t{name}")?,
            None => nd_print!(ndo, "\n\tUnknown-{ty}")?,
        }
        if mbz != 0 {
            nd_print!(ndo, ", MBZ {mbz}")?;
        }
        nd_print!(ndo, ", Length {body_len}")?;
    }
    if u32::from(body_len) > len {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }

    // The options take `body_len` bytes, and any data after them is left
    // alone.
    if ndo.vflag >= 2 {
        ahcp1_options_print(ndo, cp, body_len)
    } else {
        Ok(tcheck_len_longjmp(cp, 0, body_len.into())?)
    }
}

/// Prints an AHCP message. print-ahcp.c, ahcp_print.
pub fn ahcp_print(ndo: &mut Netdissect, cp: &[u8], mut len: u32) -> PrintResult {
    ndo.protocol = "ahcp";
    nd_print_protocol_caps(ndo)?;
    if len < 2 || get_u8(cp, 0)? != AHCP_MAGIC_NUMBER {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    let version = get_u8(cp, 1)?;
    let mut cp = after(cp, 2);
    len -= 2;
    if version != AHCP_VERSION_1 {
        nd_print!(ndo, " Version {version} (unknown)")?;
        return Ok(tcheck_len_longjmp(cp, 0, len as usize)?);
    }
    nd_print!(ndo, " Version 1")?;
    let fixed = AHCP1_HEADER_FIX_LEN - 2;
    if len < fixed {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    if ndo.vflag == 0 {
        tcheck_len_longjmp(cp, 0, fixed as usize)?;
    } else {
        nd_print!(ndo, "\n\tHopcount {}", get_u8(cp, 0)?)?;
        nd_print!(ndo, ", Original Hopcount {}", get_u8(cp, 1)?)?;
        nd_print!(ndo, ", Nonce 0x{:08x}", get_be_u32(cp, 2)?)?;
        let source = get_linkaddr_string(ndo, cp, 6, LinkAddr::Other, 8)?;
        nd_print!(ndo, ", Source Id {source}")?;
        let destination = get_linkaddr_string(ndo, cp, 14, LinkAddr::Other, 8)?;
        nd_print!(ndo, ", Destination Id {destination}")?;
    }
    cp = after(cp, fixed as usize);
    len -= fixed;
    ahcp1_body_print(ndo, cp, len)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as an AHCP message of `len` bytes at verbosity `vflag`,
    /// with the truncation marker that the caller of the original adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = ahcp_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// Prints a whole message at verbosity `vflag`.
    fn print(data: &[u8], vflag: u32) -> String {
        run(data, data.len() as u32, vflag)
    }

    /// A version 1 message of type `ty` with the options `body`, a body
    /// length `body_len` and `extra` bytes after the body.
    fn message(ty: u8, mbz: u8, body_len: u16, body: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut p = vec![AHCP_MAGIC_NUMBER, AHCP_VERSION_1, 1, 2, 1, 2, 3, 4];
        p.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
        p.extend_from_slice(&[0xff; 8]);
        p.extend_from_slice(&[ty, mbz]);
        p.extend_from_slice(&body_len.to_be_bytes());
        p.extend_from_slice(body);
        p.extend_from_slice(extra);
        p
    }

    /// A message with the options `body` and a body length to match.
    fn with_options(body: &[u8]) -> Vec<u8> {
        message(AHCP1_MSG_DISCOVER, 0, body.len() as u16, body, &[])
    }

    const HEADER: &str = "AHCP Version 1\n\tHopcount 1, Original Hopcount 2, Nonce 0x01020304, \
                          Source Id 00:01:02:03:04:05:06:07, \
                          Destination Id ff:ff:ff:ff:ff:ff:ff:ff";

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-ahcp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_ahcp.rs"));
        assert_eq!(constants.len(), 24);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(AHCP1_MSG_STR),
            c_table_values(&source, "ahcp1_msg_str", &defines)
        );
        assert_eq!(
            values(AHCP1_OPT_STR),
            c_table_values(&source, "ahcp1_opt_str", &defines)
        );
    }

    /// What each printer of the original makes of a sample value.
    fn sample(printer: &str) -> Option<(&'static [u8], &'static str)> {
        const V6: [u8; 17] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 64];
        Some(match printer {
            "ahcp_time_print" => (&[0, 0, 0, 0], ": 1970-01-01 00:00:00 UTC"),
            "ahcp_seconds_print" => (&[0, 0, 1, 0], ": 256s"),
            "ahcp_ipv6_addresses_print" => (&V6[..16], ": ::1"),
            "ahcp_ipv4_addresses_print" => (&[10, 0, 0, 1], ": 10.0.0.1"),
            "ahcp_ipv6_prefixes_print" => (&V6, ": ::1/64"),
            "ahcp_ipv4_prefixes_print" => (&[10, 0, 0, 1, 8], ": 10.0.0.1/8"),
            "NULL" => return None,
            _ => panic!("unknown printer {printer}"),
        })
    }

    #[test]
    fn options_get_the_printers_of_the_original() {
        let source = read("print-ahcp.c");
        let defines = c_constants(&[&source]);
        let start = source.find("data_decoders[").expect("table");
        let table = &source[start..start + source[start..].find("};").expect("end")];
        let mut seen = 0;
        for line in table.lines().filter(|l| l.contains("/* [")) {
            let name = line.split('[').nth(1).and_then(|s| s.split(']').next());
            let name = name.expect("option name");
            let printer = line.split("*/").nth(1).expect("printer");
            let printer = printer.trim().trim_end_matches(',');
            let option_no = u8::try_from(defines[name]).expect("option");
            assert_eq!(option_no, seen, "{name}");
            seen += 1;
            let mut out = Vec::new();
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            match sample(printer) {
                None => assert!(
                    data_decoder(&mut ndo, option_no, &[], 0).is_none(),
                    "{name}"
                ),
                Some((value, text)) => {
                    let len = value.len() as u8;
                    let result = data_decoder(&mut ndo, option_no, value, len);
                    assert!(matches!(result, Some(Ok(()))), "{name}");
                    assert_eq!(String::from_utf8(out).expect("text"), text, "{name}");
                }
            }
        }
        assert_eq!(seen, AHCP1_OPT_NTP_SERVER + 1);
    }

    #[test]
    fn verbosity_picks_the_parts() {
        let p = message(AHCP1_MSG_ACK, 0, 2, &[0, 1], &[]);
        assert_eq!(print(&p, 0), "AHCP Version 1");
        assert_eq!(print(&p, 1), format!("{HEADER}\n\tAck, Length 2"));
        assert_eq!(
            print(&p, 2),
            format!("{HEADER}\n\tAck, Length 2\n\t Pad\n\t Mandatory")
        );
    }

    #[test]
    fn every_kind_of_option_is_printed() {
        let body = [
            AHCP1_OPT_PAD,
            AHCP1_OPT_MANDATORY,
            AHCP1_OPT_ORIGIN_TIME,
            4,
            0xff,
            0xff,
            0xff,
            0xff,
            AHCP1_OPT_EXPIRES,
            4,
            0,
            0,
            1,
            0,
            AHCP1_OPT_MY_IPV4_ADDRESS,
            8,
            10,
            0,
            0,
            1,
            10,
            0,
            0,
            2,
            AHCP1_OPT_IPV4_PREFIX,
            5,
            10,
            0,
            0,
            0,
            8,
            AHCP1_OPT_IPV4_PREFIX_DELEGATION,
            5,
            10,
            0,
            0,
            0,
            8,
            200,
            0,
        ];
        // The two bytes after the body are left alone.
        let p = message(AHCP1_MSG_ACK, 7, 40, &body, &[0xde, 0xad]);
        assert_eq!(
            print(&p, 2),
            format!(
                "{HEADER}\n\tAck, MBZ 7, Length 40\n\t Pad\n\t Mandatory\
                 \n\t Origin Time: 2106-02-07 06:28:15 UTC\n\t Expires: 256s\
                 \n\t My-IPv4-Address: 10.0.0.1, 10.0.0.2\n\t IPv4 Prefix (Length 5)\
                 \n\t IPv4 Prefix Delegation: 10.0.0.0/8\n\t Unknown-200 (Length 0)"
            )
        );
        let unknown = message(6, 0, 0, &[], &[]);
        assert_eq!(
            print(&unknown, 1),
            format!("{HEADER}\n\tUnknown-6, Length 0")
        );
    }

    #[test]
    fn damaged_headers_are_invalid() {
        assert_eq!(print(&[AHCP_MAGIC_NUMBER], 2), "AHCP (invalid)");
        assert_eq!(print(&[42, 1, 0], 2), "AHCP (invalid)");
        assert_eq!(print(&[43, 2, 0, 0], 2), "AHCP Version 2 (unknown)");
        let p = message(0, 0, 0, &[], &[]);
        assert_eq!(print(&p[..23], 2), "AHCP Version 1 (invalid)");
        // The body needs four bytes.
        assert_eq!(print(&p[..27], 1), format!("{HEADER} (invalid)"));
        // A body length beyond the message.
        let long = message(AHCP1_MSG_OFFER, 0, 3, &[0, 0], &[]);
        assert_eq!(
            print(&long, 1),
            format!("{HEADER}\n\tOffer, Length 3 (invalid)")
        );
    }

    #[test]
    fn damaged_options_are_invalid() {
        let options = |body: &[u8]| print(&with_options(body), 2);
        let start = format!("{HEADER}\n\tDiscover, Length");
        // The length is missing, or longer than the body.
        assert_eq!(
            options(&[AHCP1_OPT_EXPIRES]),
            format!("{start} 1\n\t Expires (invalid)")
        );
        assert_eq!(
            options(&[AHCP1_OPT_EXPIRES, 2, 0]),
            format!("{start} 3\n\t Expires (invalid)")
        );
        // Values of the wrong size, and the options after them.
        assert_eq!(
            options(&[
                AHCP1_OPT_ORIGIN_TIME,
                1,
                0,
                AHCP1_OPT_EXPIRES,
                3,
                0,
                0,
                0,
                0
            ]),
            format!("{start} 9\n\t Origin Time (invalid)\n\t Expires (invalid)\n\t Pad")
        );
        assert_eq!(
            options(&[AHCP1_OPT_IPV4_ADDRESS, 6, 10, 0, 0, 1, 10, 0]),
            format!("{start} 8\n\t IPv4 Address: 10.0.0.1 (invalid)")
        );
        assert_eq!(
            options(&[
                AHCP1_OPT_IPV6_PREFIX,
                16,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]),
            format!("{start} 18\n\t IPv6 Prefix (invalid)")
        );
    }

    #[test]
    fn short_captures_are_cut() {
        let p = message(0, 0, 4, &[AHCP1_OPT_EXPIRES, 2, 0, 0], &[]);
        let len = p.len() as u32;
        // The fixed header, at each verbosity.
        assert_eq!(run(&p[..10], len, 0), "AHCP Version 1 [|ahcp]");
        assert_eq!(
            run(&p[..10], len, 1),
            "AHCP Version 1\n\tHopcount 1, Original Hopcount 2, Nonce 0x01020304 [|ahcp]"
        );
        assert_eq!(run(&p[..26], len, 0), "AHCP Version 1 [|ahcp]");
        // The body, and the value of an option.
        assert_eq!(run(&p[..29], len, 0), "AHCP Version 1 [|ahcp]");
        assert_eq!(
            run(&p[..29], len, 2),
            format!("{HEADER}\n\tDiscover, Length 4\n\t Expires [|ahcp]")
        );
        assert_eq!(
            run(&p[..30], len, 2),
            format!("{HEADER}\n\tDiscover, Length 4\n\t Expires (invalid) [|ahcp]")
        );
        let list = with_options(&[AHCP1_OPT_IPV4_ADDRESS, 8, 10, 0, 0, 1, 10, 0, 0, 2]);
        let len = list.len() as u32;
        assert_eq!(
            run(&list[..36], len, 2),
            format!("{HEADER}\n\tDiscover, Length 10\n\t IPv4 Address: 10.0.0.1 [|ahcp]")
        );
        let unknown = with_options(&[200, 3, 0, 0, 0]);
        let len = unknown.len() as u32;
        assert_eq!(
            run(&unknown[..30], len, 2),
            format!("{HEADER}\n\tDiscover, Length 5\n\t Unknown-200 (Length 3) [|ahcp]")
        );
        // The damaged and the unknown need the rest of the message too.
        assert_eq!(run(&[42, 1], 10, 2), "AHCP (invalid) [|ahcp]");
        assert_eq!(run(&[43, 2, 0], 10, 2), "AHCP Version 2 (unknown) [|ahcp]");
        assert_eq!(run(&[], 10, 2), "AHCP [|ahcp]");
    }
}
