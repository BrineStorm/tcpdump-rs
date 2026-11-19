// Copyright (c) 1989, 1990, 1991, 1993, 1994, 1996
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by the University of California,
// Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
// the University nor the names of its contributors may be used to endorse
// or promote products derived from this software without specific prior
// written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// specification: RFC 1058, RFC 2453, RFC 4822

//! RIP versions 1 and 2, RFC 1058 and RFC 2453. print-rip.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::af::{BSD_AF_VALUES, BSD_AFNUM_INET};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{
    mask2plen, nd_print_invalid, nd_print_trunc, nd_printjnp, print_unknown_data, tok2str,
};

const RIPCMD_REQUEST: u8 = 1;
const RIPCMD_RESPONSE: u8 = 2;
const RIPCMD_TRACEON: u8 = 3;
const RIPCMD_TRACEOFF: u8 = 4;
const RIPCMD_TRIGREQ: u8 = 6;
const RIPCMD_TRIGRESP: u8 = 7;
const RIPCMD_TRIGACK: u8 = 8;
const RIPCMD_UPDREQ: u8 = 9;
const RIPCMD_UPDRESP: u8 = 10;
const RIPCMD_UPDACK: u8 = 11;

const RIP_CMD_VALUES: &[(u8, &str)] = &[
    (RIPCMD_REQUEST, "Request"),
    (RIPCMD_RESPONSE, "Response"),
    (RIPCMD_TRACEON, "Trace on"),
    (RIPCMD_TRACEOFF, "Trace off"),
    (RIPCMD_TRIGREQ, "Triggered Request"),
    (RIPCMD_TRIGRESP, "Triggered Response"),
    (RIPCMD_TRIGACK, "Triggered Acknowledgement"),
    (RIPCMD_UPDREQ, "Update Request"),
    (RIPCMD_UPDRESP, "Update Response"),
    (RIPCMD_UPDACK, "Update Acknowledge"),
];

const RIP_AUTHLEN: u32 = 16;
const RIP_ROUTELEN: u32 = 20;

/// The size of struct rip.
const RIP_HDR_LEN: u32 = 4;
/// The size of struct rip_entry_header.
const ENTRY_HDR_LEN: u32 = 4;
/// The size of struct rip_auth_crypto_v2.
const AUTH_CRYPTO_LEN: u32 = 16;

/// Whether `len` bytes from the start of `p` are in the captured data,
/// `ND_TTEST_LEN` of the original.
fn ttest(p: &[u8], len: u32) -> bool {
    p.len() >= len as usize
}

/// The name of an address family, or `fallback` with the number.
fn af_name(family: u16, unknown: impl FnOnce(u16) -> String) -> String {
    match tok2str(BSD_AF_VALUES, u32::from(family)) {
        Some(name) => name.to_owned(),
        None => unknown(family),
    }
}

/// Prints an RFC 1058 entry. Returns its size, or 0 for an entry that is
/// short or cut off. print-rip.c, rip_entry_print_v1.
fn rip_entry_print_v1(ndo: &mut Netdissect, p: &[u8], remaining: u32) -> Result<u32, Stop> {
    if remaining < RIP_ROUTELEN || !ttest(p, RIP_ROUTELEN) {
        return Ok(0);
    }
    let family = get_be_u16(p, 0)?;
    if u32::from(family) != BSD_AFNUM_INET && family != 0 {
        let name = af_name(family, |family| format!("Unknown ({family})"));
        nd_print!(ndo, "\n\t AFI {name}, ")?;
        print_unknown_data(
            ndo,
            p,
            ENTRY_HDR_LEN as usize,
            "\n\t  ",
            RIP_ROUTELEN - ENTRY_HDR_LEN,
        )?;
        return Ok(RIP_ROUTELEN);
    }
    if get_be_u16(p, 2)? != 0 || get_be_u32(p, 8)? != 0 || get_be_u32(p, 12)? != 0 {
        // The fields that must be zero are not.
        print_unknown_data(ndo, p, 0, "\n\t  ", RIP_ROUTELEN)?;
        return Ok(RIP_ROUTELEN);
    }
    let dest = get_ipaddr_string(ndo, p, 4)?;
    let metric = get_be_u32(p, 16)?;
    if family == 0 {
        nd_print!(ndo, "\n\t  AFI 0, {dest}, metric: {metric}")?;
    } else {
        nd_print!(ndo, "\n\t  {dest}, metric: {metric}")?;
    }
    Ok(RIP_ROUTELEN)
}

/// Prints an RFC 2453 entry or an authentication entry. Returns its size,
/// or 0 for an entry that is short or cut off. print-rip.c,
/// rip_entry_print_v2.
fn rip_entry_print_v2(ndo: &mut Netdissect, p: &[u8], remaining: u32) -> Result<u32, Stop> {
    if remaining < ENTRY_HDR_LEN || !ttest(p, ENTRY_HDR_LEN) {
        return Ok(0);
    }
    let family = get_be_u16(p, 0)?;
    if family == 0xffff {
        // An authentication entry of variable size.
        let auth_type = get_be_u16(p, 2)?;
        let p = after(p, ENTRY_HDR_LEN as usize);
        let remaining = remaining - ENTRY_HDR_LEN;
        match auth_type {
            2 => {
                nd_print!(ndo, "\n\t  Simple Text Authentication data: ")?;
                nd_printjnp(ndo, p, 0, RIP_AUTHLEN)?;
            }
            3 => {
                if !ttest(p, AUTH_CRYPTO_LEN) || remaining < AUTH_CRYPTO_LEN {
                    return Ok(0);
                }
                nd_print!(ndo, "\n\t  Auth header:")?;
                nd_print!(ndo, " Packet Len {},", get_be_u16(p, 0)?)?;
                nd_print!(ndo, " Key-ID {},", get_u8(p, 2)?)?;
                nd_print!(ndo, " Auth Data Len {},", get_u8(p, 3)?)?;
                nd_print!(ndo, " SeqNo {},", get_be_u32(p, 4)?)?;
                nd_print!(ndo, " MBZ {},", get_be_u32(p, 8)?)?;
                nd_print!(ndo, " MBZ {}", get_be_u32(p, 12)?)?;
            }
            _ => {
                if auth_type == 1 {
                    nd_print!(ndo, "\n\t  Auth trailer:")?;
                } else {
                    nd_print!(ndo, "\n\t  Unknown ({auth_type}) Authentication data:")?;
                }
                // The data spans to the end of the packet.
                print_unknown_data(ndo, p, 0, "\n\t  ", remaining)?;
                return Ok(ENTRY_HDR_LEN + remaining);
            }
        }
    } else if u32::from(family) != BSD_AFNUM_INET && family != 0 {
        let name = af_name(family, |family| format!("Unknown ({family})"));
        nd_print!(ndo, "\n\t  AFI {name}")?;
        print_unknown_data(
            ndo,
            p,
            ENTRY_HDR_LEN as usize,
            "\n\t  ",
            RIP_ROUTELEN - ENTRY_HDR_LEN,
        )?;
    } else {
        // IPv4 or AFI 0.
        if !ttest(p, RIP_ROUTELEN) || remaining < RIP_ROUTELEN {
            return Ok(0);
        }
        let name = af_name(family, |family| family.to_string());
        let dest = get_ipaddr_string(ndo, p, 4)?;
        let plen = mask2plen(get_be_u32(p, 8)?);
        let tag = get_be_u16(p, 2)?;
        let metric = get_be_u32(p, 16)?;
        nd_print!(
            ndo,
            "\n\t  AFI {name}, {dest:>15}/{plen:<2}, tag 0x{tag:04x}, metric: {metric}, next-hop: "
        )?;
        if get_be_u32(p, 12)? != 0 {
            let router = get_ipaddr_string(ndo, p, 12)?;
            nd_print!(ndo, "{router}")?;
        } else {
            nd_print!(ndo, "self")?;
        }
    }
    Ok(RIP_ROUTELEN)
}

/// Prints the route entries of a request or a response with the printer
/// of the version. print-rip.c, rip_print.
fn entries_print(
    ndo: &mut Netdissect,
    mut p: &[u8],
    mut len: u32,
    entry_print: fn(&mut Netdissect, &[u8], u32) -> Result<u32, Stop>,
) -> PrintResult {
    while len != 0 {
        let entry_size = entry_print(ndo, p, len)?;
        if entry_size == 0 {
            nd_print_trunc(ndo)?;
            break;
        }
        if len < entry_size {
            nd_print!(ndo, " [remaining entries length {len} < {entry_size}]")?;
            nd_print_invalid(ndo)?;
            break;
        }
        p = after(p, entry_size as usize);
        len -= entry_size;
    }
    Ok(())
}

/// Prints the RIP packet of `length` bytes at `dat`. print-rip.c,
/// rip_print.
pub fn rip_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "rip";
    let len = u32::try_from(dat.len()).unwrap_or(u32::MAX).min(length);
    if len < RIP_HDR_LEN {
        return nd_print_trunc(ndo);
    }
    let len = len - RIP_HDR_LEN;
    let vers = get_u8(dat, 1)?;
    let newline = if ndo.vflag >= 1 { "\n\t" } else { "" };
    nd_print!(ndo, "{newline}RIPv{vers}")?;
    // The version is printed, and the name of the command if it is known.
    let cmd = get_u8(dat, 0)?;
    match tok2str(RIP_CMD_VALUES, cmd) {
        Some(name) => nd_print!(ndo, ", {name}, length: {length}")?,
        None => nd_print!(ndo, ", unknown command ({cmd}), length: {length}")?,
    }
    if ndo.vflag < 1 {
        return Ok(());
    }
    let routecount = length / RIP_ROUTELEN;
    let entries = after(dat, RIP_HDR_LEN as usize);
    match cmd {
        RIPCMD_REQUEST | RIPCMD_RESPONSE => match vers {
            1 => {
                nd_print!(ndo, ", routes: {routecount}")?;
                entries_print(ndo, entries, len, rip_entry_print_v1)?;
            }
            2 => {
                nd_print!(ndo, ", routes: {routecount} or less")?;
                entries_print(ndo, entries, len, rip_entry_print_v2)?;
            }
            _ => nd_print!(ndo, ", unknown version")?,
        },
        RIPCMD_TRACEON | RIPCMD_TRACEOFF | RIPCMD_TRIGREQ | RIPCMD_TRIGRESP | RIPCMD_TRIGACK
        | RIPCMD_UPDREQ | RIPCMD_UPDRESP | RIPCMD_UPDACK => {}
        _ => {
            if ndo.vflag <= 1 && !print_unknown_data(ndo, dat, 0, "\n\t", length)? {
                return Ok(());
            }
        }
    }
    // An extra hex dump.
    if ndo.vflag > 1 {
        print_unknown_data(ndo, dat, 0, "\n\t", length)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            result = rip_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32, 1);
        assert!(result.is_ok(), "{text}");
        text
    }

    fn route(family: u16, tag: u16, mask: u32, router: u32) -> Vec<u8> {
        let mut data = family.to_be_bytes().to_vec();
        data.extend(tag.to_be_bytes());
        data.extend([10, 0, 0, 1]);
        data.extend(mask.to_be_bytes());
        data.extend(router.to_be_bytes());
        data.extend(3u32.to_be_bytes());
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-rip.c");
        let defines = c_constants(&[&source]);
        let sizes = ["RIP_HDR_LEN", "ENTRY_HDR_LEN", "AUTH_CRYPTO_LEN"];
        let constants = module_constants(include_str!("print_rip.rs"));
        assert_eq!(constants.len(), 15);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        assert_eq!(
            values(RIP_CMD_VALUES),
            c_table_values(&source, "rip_cmd_values", &defines)
        );
    }

    #[test]
    fn version_1() {
        let mut data = vec![2, 1, 0, 0];
        data.extend(route(2, 0, 0, 0));
        data.extend(route(0, 0, 0, 0));
        data.extend(route(99, 0, 0, 0));
        data.extend(route(2, 1, 0, 0));
        let text = print(&data);
        assert_eq!(
            text.lines().take(4).collect::<Vec<_>>(),
            [
                "",
                "\tRIPv1, Response, length: 84, routes: 4",
                "\t  10.0.0.1, metric: 3",
                "\t  AFI 0, 10.0.0.1, metric: 3",
            ]
        );
        assert!(
            text.contains("\n\t AFI Unknown (99), \n\t  0x0000:  0a00 0001"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "\n\t  0x0000:  0002 0001 0a00 0001 0000 0000 0000 0000\n\t  0x0010:  0000 0003"
            ),
            "{text}"
        );
        // A short entry at the end.
        let (text, _) = print_with(&data[..30], 30, 1);
        assert!(text.ends_with("metric: 3 [|rip]"), "{text}");
    }

    #[test]
    fn version_2() {
        let mut data = vec![1, 2, 0, 0];
        data.extend(route(2, 0x12, 0xffffff00, 0));
        data.extend(route(0, 0, 0xff00ff00, 0x0a000002));
        let text = print(&data);
        assert_eq!(
            text,
            "\n\tRIPv2, Request, length: 44, routes: 2 or less\n\t  AFI IPv4,        \
             10.0.0.1/24, tag 0x0012, metric: 3, next-hop: self\n\t  AFI 0,        \
             10.0.0.1/-1, tag 0x0000, metric: 3, next-hop: 10.0.0.2"
        );
        let mut data = vec![2, 2, 0, 0, 0xff, 0xff, 0, 2];
        data.extend(b"secret\0\0\0\0\0\0\0\0\0\0");
        data.extend([0xff, 0xff, 0, 3, 0, 44, 1, 16, 0, 0, 0, 9]);
        data.extend([0; 8]);
        data.extend([0xff, 0xff, 0, 1, 0xab]);
        assert_eq!(
            print(&data),
            "\n\tRIPv2, Response, length: 49, routes: 2 or less\n\t  Simple Text \
             Authentication data: secret\n\t  Auth header: Packet Len 44, Key-ID 1, \
             Auth Data Len 16, SeqNo 9, MBZ 0, MBZ 0\n\t  Auth trailer:\n\t  0x0000:  ab"
        );
    }

    #[test]
    fn odd_packets() {
        // An unknown family takes a whole entry.
        let data = [1, 2, 0, 0, 0, 99, 0, 0, 1];
        assert_eq!(
            print(&data),
            "\n\tRIPv2, Request, length: 9, routes: 0 or less\n\t  AFI Unknown (99)\n\t  \
             0x0000:  01 [remaining entries length 5 < 20] (invalid)"
        );
        assert_eq!(
            print(&[1, 3, 0, 0]),
            "\n\tRIPv3, Request, length: 4, unknown version"
        );
        assert_eq!(print(&[3, 1, 0, 0, 9]), "\n\tRIPv1, Trace on, length: 5");
        assert_eq!(
            print(&[12, 1, 0, 0, 9]),
            "\n\tRIPv1, unknown command (12), length: 5\n\t0x0000:  0c01 0000 09"
        );
        let (text, _) = print_with(&[3, 1, 0, 0, 9], 5, 2);
        assert_eq!(
            text,
            "\n\tRIPv1, Trace on, length: 5\n\t0x0000:  0301 0000 09"
        );
        let (text, _) = print_with(&[2, 1, 0, 0], 4, 0);
        assert_eq!(text, "RIPv1, Response, length: 4");
        let (text, _) = print_with(&[2, 1, 0], 3, 1);
        assert_eq!(text, " [|rip]");
        // A text authentication cut off stops the packet.
        let (text, result) = print_with(&[1, 2, 0, 0, 0xff, 0xff, 0, 2, b'a'], 24, 1);
        assert!(text.ends_with("data: a"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
