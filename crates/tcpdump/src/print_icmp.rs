// Copyright (c) 1988, 1989, 1990, 1991, 1993, 1994, 1995, 1996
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

//! ICMP for IPv4 with the multi-part extensions of RFC 4884, after
//! print-icmp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ipaddr_string, tcpport_string, udpport_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::in_cksum::{in_cksum, in_cksum_shouldbe};
use crate::ipproto::{IPPROTO_TCP, IPPROTO_UDP};
use crate::mpls::{mpls_label, mpls_stack, mpls_tc, mpls_ttl};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print_ip::ip_print;
use crate::util_print::{nd_print_trunc, print_unknown_data, tok2str};

/// Message types and their codes.
pub const ICMP_ECHOREPLY: u8 = 0;
pub const ICMP_UNREACH: u8 = 3;
pub const ICMP_UNREACH_NET: u8 = 0;
pub const ICMP_UNREACH_HOST: u8 = 1;
pub const ICMP_UNREACH_PROTOCOL: u8 = 2;
pub const ICMP_UNREACH_PORT: u8 = 3;
pub const ICMP_UNREACH_NEEDFRAG: u8 = 4;
pub const ICMP_UNREACH_SRCFAIL: u8 = 5;
pub const ICMP_UNREACH_NET_UNKNOWN: u8 = 6;
pub const ICMP_UNREACH_HOST_UNKNOWN: u8 = 7;
pub const ICMP_UNREACH_ISOLATED: u8 = 8;
pub const ICMP_UNREACH_NET_PROHIB: u8 = 9;
pub const ICMP_UNREACH_HOST_PROHIB: u8 = 10;
pub const ICMP_UNREACH_TOSNET: u8 = 11;
pub const ICMP_UNREACH_TOSHOST: u8 = 12;
pub const ICMP_UNREACH_FILTER_PROHIB: u8 = 13;
pub const ICMP_UNREACH_HOST_PRECEDENCE: u8 = 14;
pub const ICMP_UNREACH_PRECEDENCE_CUTOFF: u8 = 15;
pub const ICMP_SOURCEQUENCH: u8 = 4;
pub const ICMP_REDIRECT: u8 = 5;
pub const ICMP_REDIRECT_NET: u8 = 0;
pub const ICMP_REDIRECT_HOST: u8 = 1;
pub const ICMP_REDIRECT_TOSNET: u8 = 2;
pub const ICMP_REDIRECT_TOSHOST: u8 = 3;
pub const ICMP_ECHO: u8 = 8;
pub const ICMP_ROUTERADVERT: u8 = 9;
pub const ICMP_ROUTERSOLICIT: u8 = 10;
pub const ICMP_TIMXCEED: u8 = 11;
pub const ICMP_TIMXCEED_INTRANS: u8 = 0;
pub const ICMP_TIMXCEED_REASS: u8 = 1;
pub const ICMP_PARAMPROB: u8 = 12;
pub const ICMP_TSTAMP: u8 = 13;
pub const ICMP_TSTAMPREPLY: u8 = 14;
pub const ICMP_IREQ: u8 = 15;
pub const ICMP_IREQREPLY: u8 = 16;
pub const ICMP_MASKREQ: u8 = 17;
pub const ICMP_MASKREPLY: u8 = 18;

/// The version of the multi-part extension header.
pub const ICMP_EXT_VERSION: u8 = 2;
/// The extension object with an MPLS label stack, RFC 4950.
pub const MPLS_STACK_ENTRY_OBJECT_CLASS: u8 = 1;

/// Offsets in the header, after `struct icmp`. The quoted IP header of an
/// error starts at `icmp_ip`.
const ICMP_ID: usize = 4;
const ICMP_SEQ: usize = 6;
const ICMP_IP: usize = 8;
const ICMP_IP_P: usize = ICMP_IP + 9;
const ICMP_IP_DST: usize = ICMP_IP + 16;

/// The length of an ICMP message from which on it may have extensions,
/// `ICMP_EXTD_MINLEN`. The extension header follows 128 bytes of the
/// original datagram after the 8 bytes of the ICMP header.
const ICMP_EXTD_MINLEN: u32 = 156 - 20;
/// `sizeof(struct icmp_ext_t)`, the ICMP header, the original datagram,
/// the extension header and one byte of data.
const ICMP_EXT_LEN: usize = 141;
/// `sizeof(struct icmp_multipart_ext_object_header_t)`.
const OBJECT_HEADER_LEN: u32 = 4;

/// print-icmp.c, icmp2str.
pub const ICMP2STR: &[(u8, &str)] = &[
    (ICMP_ECHOREPLY, "echo reply"),
    (ICMP_SOURCEQUENCH, "source quench"),
    (ICMP_ECHO, "echo request"),
    (ICMP_ROUTERSOLICIT, "router solicitation"),
    (ICMP_TSTAMP, "time stamp request"),
    (ICMP_TSTAMPREPLY, "time stamp reply"),
    (ICMP_IREQ, "information request"),
    (ICMP_IREQREPLY, "information reply"),
    (ICMP_MASKREQ, "address mask request"),
];

/// print-icmp.c, icmp_multipart_ext_obj_values.
pub const ICMP_MULTIPART_EXT_OBJ_VALUES: &[(u8, &str)] =
    &[(1, "MPLS Stack Entry"), (2, "Interface Identification")];

/// The codes of `ICMP_UNREACH` that print only the destination, with the
/// text before it and the text after "unreachable". The original has a
/// case with its own format for each.
const UNREACH_TEXTS: &[(u8, &str, &str)] = &[
    (ICMP_UNREACH_NET, "net ", ""),
    (ICMP_UNREACH_HOST, "host ", ""),
    (ICMP_UNREACH_SRCFAIL, "", " - source route failed"),
    (ICMP_UNREACH_NET_UNKNOWN, "net ", " - unknown"),
    (ICMP_UNREACH_HOST_UNKNOWN, "host ", " - unknown"),
    (ICMP_UNREACH_ISOLATED, "", " - source host isolated"),
    (ICMP_UNREACH_NET_PROHIB, "net ", " - admin prohibited"),
    (ICMP_UNREACH_HOST_PROHIB, "host ", " - admin prohibited"),
    (ICMP_UNREACH_TOSNET, "net ", " - tos prohibited"),
    (ICMP_UNREACH_TOSHOST, "host ", " - tos prohibited"),
    (
        ICMP_UNREACH_FILTER_PROHIB,
        "host ",
        " - admin prohibited filter",
    ),
    (
        ICMP_UNREACH_HOST_PRECEDENCE,
        "host ",
        " - host precedence violation",
    ),
    (
        ICMP_UNREACH_PRECEDENCE_CUTOFF,
        "host ",
        " - precedence cutoff",
    ),
];

/// The codes of `ICMP_REDIRECT` with their words.
const REDIRECT_TEXTS: &[(u8, &str, &str)] = &[
    (ICMP_REDIRECT_NET, "redirect", "net"),
    (ICMP_REDIRECT_HOST, "redirect", "host"),
    (ICMP_REDIRECT_TOSNET, "redirect-tos", "net"),
    (ICMP_REDIRECT_TOSHOST, "redirect-tos", "host"),
];

/// Where icmp_print of the original leaves the function.
enum Goto {
    /// `goto trunc`, a failed `ND_TCHECK`. The printer marks the cut and
    /// returns normally.
    Trunc,
    /// A failed `GET_` macro, which leaves the printer with longjmp, or an
    /// error of the output.
    Stop(Stop),
}

impl From<Stop> for Goto {
    fn from(stop: Stop) -> Self {
        Goto::Stop(stop)
    }
}

impl From<Truncated> for Goto {
    fn from(_: Truncated) -> Self {
        Goto::Stop(Stop::Truncated)
    }
}

/// `ND_TCHECK_LEN`, which jumps to the label `trunc`.
fn tcheck(data: &[u8], offset: usize, len: usize) -> Result<(), Goto> {
    tcheck_len(data, offset, len).map_err(|_| Goto::Trunc)
}

/// Milliseconds since midnight UTC as a time of day. The hours go past 23
/// for values the sender should not have used. print-icmp.c,
/// icmp_tstamp_print.
fn icmp_tstamp_print(tstamp: u32) -> String {
    let (msec, sec) = (tstamp % 1000, tstamp / 1000);
    let (min, sec) = (sec / 60, sec % 60);
    let (hrs, min) = (min / 60, min % 60);
    format!("{hrs:02}:{min:02}:{sec:02}.{msec:03}")
}

/// The text of a destination unreachable message.
fn unreach_text(ndo: &Netdissect, bp: &[u8], code: u8) -> Result<String, Goto> {
    let dst = || get_ipaddr_string(ndo, bp, ICMP_IP_DST);
    if let Some(&(_, before, after)) = UNREACH_TEXTS.iter().find(|&&(c, ..)| c == code) {
        return Ok(format!("{before}{} unreachable{after}", dst()?));
    }
    Ok(match code {
        ICMP_UNREACH_PROTOCOL => {
            format!("{} protocol {} unreachable", dst()?, get_u8(bp, ICMP_IP_P)?)
        }
        ICMP_UNREACH_PORT => {
            tcheck(bp, ICMP_IP_P, 1)?;
            // The ports follow the quoted IP header and its options.
            let hlen = usize::from(get_u8(bp, ICMP_IP)? & 0x0f) * 4;
            let dport = get_be_u16(bp, ICMP_IP + hlen + 2)?;
            match get_u8(bp, ICMP_IP_P)? {
                IPPROTO_TCP => {
                    format!(
                        "{} tcp port {} unreachable",
                        dst()?,
                        tcpport_string(ndo, dport)
                    )
                }
                IPPROTO_UDP => {
                    format!(
                        "{} udp port {} unreachable",
                        dst()?,
                        udpport_string(ndo, dport)
                    )
                }
                proto => format!("{} protocol {proto} port {dport} unreachable", dst()?),
            }
        }
        // RFC 1191 puts the MTU of the next hop in the second half of the
        // unused word.
        ICMP_UNREACH_NEEDFRAG => match get_be_u16(bp, 6)? {
            0 => format!("{} unreachable - need to frag", dst()?),
            mtu => format!("{} unreachable - need to frag (mtu {mtu})", dst()?),
        },
        _ => format!("{} unreachable - #{code}", dst()?),
    })
}

/// The text of a router advertisement of RFC 1256.
fn router_advert_text(ndo: &Netdissect, bp: &[u8]) -> Result<String, Goto> {
    tcheck(bp, 4, 4)?;
    let lifetime = get_be_u16(bp, 6)?;
    let mut text = String::from("router advertisement lifetime ");
    text += &match lifetime {
        0..60 => format!("{lifetime}"),
        60..3600 => format!("{}:{:02}", lifetime / 60, lifetime % 60),
        _ => format!(
            "{}:{:02}:{:02}",
            lifetime / 3600,
            (lifetime % 3600) / 60,
            lifetime % 60
        ),
    };
    let num = get_u8(bp, 4)?;
    text += &format!(" {num}:");
    let size = get_u8(bp, 5)?;
    if size != 2 {
        text += &format!(" [size {size}]");
        return Ok(text);
    }
    for i in 0..usize::from(num) {
        let entry = ICMP_IP + 8 * i;
        tcheck(bp, entry, 8)?;
        let addr = get_ipaddr_string(ndo, bp, entry)?;
        text += &format!(" {{{addr} {}}}", get_be_u32(bp, entry + 4)?);
    }
    // The original writes into a buffer of 512 bytes with snprintf.
    let mut end = text.len().min(511);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    Ok(text)
}

/// The text after "ICMP " for the message.
fn message_text(ndo: &Netdissect, bp: &[u8], icmp_type: u8, code: u8) -> Result<String, Goto> {
    let id_seq = || -> Result<(u16, u16), Truncated> {
        Ok((get_be_u16(bp, ICMP_ID)?, get_be_u16(bp, ICMP_SEQ)?))
    };
    Ok(match icmp_type {
        ICMP_ECHO | ICMP_ECHOREPLY => {
            let kind = if icmp_type == ICMP_ECHO {
                "request"
            } else {
                "reply"
            };
            let (id, seq) = id_seq()?;
            format!("echo {kind}, id {id}, seq {seq}")
        }
        ICMP_UNREACH => unreach_text(ndo, bp, code)?,
        ICMP_REDIRECT => {
            let dst = get_ipaddr_string(ndo, bp, ICMP_IP_DST)?;
            let gateway = get_ipaddr_string(ndo, bp, 4)?;
            match REDIRECT_TEXTS.iter().find(|&&(c, ..)| c == code) {
                Some((_, kind, to)) => format!("{kind} {dst} to {to} {gateway}"),
                None => format!("redirect-#{code} {dst} to {gateway}"),
            }
        }
        ICMP_ROUTERADVERT => router_advert_text(ndo, bp)?,
        ICMP_TIMXCEED => {
            tcheck(bp, ICMP_IP_DST, 4)?;
            match code {
                ICMP_TIMXCEED_INTRANS => "time exceeded in-transit".into(),
                ICMP_TIMXCEED_REASS => "ip reassembly time exceeded".into(),
                _ => format!("time exceeded-#{code}"),
            }
        }
        ICMP_PARAMPROB => match code {
            0 => format!("parameter problem - octet {}", get_u8(bp, 4)?),
            _ => format!("parameter problem - code {code}"),
        },
        ICMP_MASKREPLY => format!("address mask is 0x{:08x}", get_be_u32(bp, ICMP_IP)?),
        ICMP_TSTAMP => {
            let (id, seq) = id_seq()?;
            format!("time stamp query id {id} seq {seq}")
        }
        ICMP_TSTAMPREPLY => {
            tcheck(bp, 16, 4)?;
            let (id, seq) = id_seq()?;
            let time = |offset| get_be_u32(bp, offset).map(icmp_tstamp_print);
            format!(
                "time stamp reply id {id} seq {seq}: org {}, recv {}, xmit {}",
                time(8)?,
                time(12)?,
                time(16)?
            )
        }
        _ => {
            tok2str(ICMP2STR, icmp_type).map_or_else(|| format!("type-#{icmp_type}"), String::from)
        }
    })
}

/// Prints the extension objects of RFC 4884 after the original datagram.
fn multipart_print(ndo: &mut Netdissect, bp: &[u8], plen: u32) -> Result<(), Goto> {
    tcheck(bp, 0, ICMP_EXT_LEN)?;
    let ext = after(bp, ICMP_EXTD_MINLEN as usize);
    let ext_len = plen - ICMP_EXTD_MINLEN;
    // Not all senders set the length of the original datagram. Without it
    // a valid checksum tells that the extensions are there.
    let checksum = get_bytes(ext, 0, ext_len as usize).map(|data| in_cksum(&[data]));
    if get_u8(bp, 5)? == 0 && checksum.is_ok_and(|sum| sum != 0) {
        return Ok(());
    }
    let version = get_u8(ext, 0)? >> 4;
    nd_print!(ndo, "\n\tICMP Multi-Part extension v{version}")?;
    if version != ICMP_EXT_VERSION {
        nd_print!(ndo, " packet not supported")?;
        return Ok(());
    }
    if let Ok(sum) = checksum {
        let field = get_be_u16(ext, 2)?;
        let wrong = if sum != 0 { "in" } else { "" };
        nd_print!(
            ndo,
            ", checksum 0x{field:04x} ({wrong}correct), length {ext_len}"
        )?;
    }
    // Like the unsigned count of the original, this wraps for an extension
    // shorter than its header, and the loop then ends at the end of the
    // capture.
    let mut hlen = ext_len.wrapping_sub(4);
    let mut obj = 4usize;
    while hlen > OBJECT_HEADER_LEN {
        tcheck(ext, obj, OBJECT_HEADER_LEN as usize)?;
        let obj_tlen = u32::from(get_be_u16(ext, obj)?);
        let class_num = get_u8(ext, obj + 2)?;
        let ctype = get_u8(ext, obj + 3)?;
        obj += OBJECT_HEADER_LEN as usize;
        let name = tok2str(ICMP_MULTIPART_EXT_OBJ_VALUES, class_num).unwrap_or("unknown");
        nd_print!(
            ndo,
            "\n\t  {name} Object ({class_num}), Class-Type: {ctype}, length {obj_tlen}"
        )?;
        hlen -= OBJECT_HEADER_LEN;
        // The length includes the object header. A shorter one would
        // never end the loop.
        if class_num == 0 || obj_tlen < OBJECT_HEADER_LEN {
            return Ok(());
        }
        let obj_tlen = obj_tlen - OBJECT_HEADER_LEN;
        if class_num == MPLS_STACK_ENTRY_OBJECT_CLASS && ctype == 1 {
            let entry = get_be_u32(ext, obj)?;
            nd_print!(
                ndo,
                "\n\t    label {}, tc {}",
                mpls_label(entry),
                mpls_tc(entry)
            )?;
            if mpls_stack(entry) {
                nd_print!(ndo, ", [S]")?;
            }
            nd_print!(ndo, ", ttl {}", mpls_ttl(entry))?;
        } else {
            print_unknown_data(ndo, ext, obj, "\n\t    ", obj_tlen)?;
        }
        if hlen < obj_tlen {
            break;
        }
        hlen -= obj_tlen;
        obj = obj.saturating_add(obj_tlen as usize);
    }
    Ok(())
}

/// Prints an ICMP message `bp` of `plen` bytes. `fragmented` tells whether
/// more fragments follow, and then the checksum is not checked. The
/// original also takes the IP header, which it does not use.
/// print-icmp.c, icmp_print.
pub fn icmp_print(ndo: &mut Netdissect, bp: &[u8], plen: u32, fragmented: bool) -> PrintResult {
    match message_print(ndo, bp, plen, fragmented) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) => nd_print_trunc(ndo),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

fn message_print(ndo: &mut Netdissect, bp: &[u8], plen: u32, fragmented: bool) -> Result<(), Goto> {
    ndo.protocol = "icmp";
    let icmp_type = get_u8(bp, 0)?;
    let code = get_u8(bp, 1)?;
    let text = message_text(ndo, bp, icmp_type, code)?;
    nd_print!(ndo, "ICMP {text}, length {plen}")?;
    if ndo.vflag != 0
        && !fragmented
        && let Ok(data) = get_bytes(bp, 0, plen as usize)
    {
        let sum = in_cksum(&[data]);
        if sum != 0 {
            let icmp_sum = get_be_u16(bp, 2)?;
            let shouldbe = in_cksum_shouldbe(icmp_sum, sum);
            nd_print!(ndo, " (wrong icmp cksum {icmp_sum:x} (->{shouldbe:x})!)")?;
        }
    }
    let is_error = matches!(
        icmp_type,
        ICMP_UNREACH | ICMP_SOURCEQUENCH | ICMP_REDIRECT | ICMP_TIMXCEED | ICMP_PARAMPROB
    );
    if ndo.vflag != 0 && is_error {
        nd_print!(ndo, "\n\t")?;
        // Extensions may follow the original datagram, so its printer
        // gets no more than the length in its header.
        let ip = after(bp, ICMP_IP);
        let ip_len = get_be_u16(ip, 2)?;
        let ip = ip.get(..usize::from(ip_len)).unwrap_or(ip);
        ip_print(ndo, ip, u32::from(ip_len))?;
    }
    ndo.protocol = "icmp";
    let has_extensions = matches!(icmp_type, ICMP_UNREACH | ICMP_TIMXCEED | ICMP_PARAMPROB);
    if ndo.vflag != 0 && plen > ICMP_EXTD_MINLEN && has_extensions {
        multipart_print(ndo, bp, plen)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    /// Prints a message with -n and the given options.
    fn print(p: &[u8], options: impl Fn(&mut Netdissect)) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        options(&mut ndo);
        if let Err(Stop::Truncated) = icmp_print(&mut ndo, p, p.len() as u32, false) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// A message with a valid checksum.
    fn message(icmp_type: u8, code: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![icmp_type, code, 0, 0];
        p.extend(rest);
        let sum = in_cksum(&[&p]);
        p[2..4].copy_from_slice(&sum.to_be_bytes());
        p
    }

    /// A quoted IPv4 header of 20 bytes from 10.0.0.1 to 10.0.0.2 with the
    /// protocol and the total length, then `payload`.
    fn quoted(proto: u8, total: u16, payload: &[u8]) -> Vec<u8> {
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 1, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let sum = in_cksum(&[&ip]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        ip.extend(payload);
        ip
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-icmp.c");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_icmp.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(ICMP2STR),
            c_table_values(&source, "icmp2str", &defines)
        );
        assert_eq!(
            values(ICMP_MULTIPART_EXT_OBJ_VALUES),
            c_table_values(&source, "icmp_multipart_ext_obj_values", &defines)
        );
        for (code, ..) in UNREACH_TEXTS {
            let name = defines
                .iter()
                .find(|&(n, &v)| n.starts_with("ICMP_UNREACH_") && v == u64::from(*code));
            assert!(name.is_some(), "{code}");
        }
    }

    #[test]
    fn echo_and_simple_messages() {
        let p = message(ICMP_ECHO, 0, &[0x12, 0x34, 0, 7]);
        assert_eq!(
            print(&p, |_| {}),
            "ICMP echo request, id 4660, seq 7, length 8"
        );
        let p = message(ICMP_ECHOREPLY, 0, &[0, 1, 0, 2]);
        assert_eq!(print(&p, |_| {}), "ICMP echo reply, id 1, seq 2, length 8");
        let p = message(ICMP_SOURCEQUENCH, 0, &[0; 4]);
        assert_eq!(print(&p, |_| {}), "ICMP source quench, length 8");
        let p = message(42, 0, &[0; 4]);
        assert_eq!(print(&p, |_| {}), "ICMP type-#42, length 8");
        let p = message(ICMP_MASKREPLY, 0, &[0, 0, 0, 0, 255, 255, 255, 0]);
        assert_eq!(
            print(&p, |_| {}),
            "ICMP address mask is 0xffffff00, length 12"
        );
        let p = message(ICMP_PARAMPROB, 0, &[9, 0, 0, 0]);
        assert_eq!(
            print(&p, |_| {}),
            "ICMP parameter problem - octet 9, length 8"
        );
        let p = message(ICMP_PARAMPROB, 2, &[9, 0, 0, 0]);
        assert_eq!(
            print(&p, |_| {}),
            "ICMP parameter problem - code 2, length 8"
        );
    }

    #[test]
    fn unreachable_messages_name_the_destination() {
        let udp = quoted(17, 28, &[0x80, 0, 0x82, 0x9b]);
        let p = message(
            ICMP_UNREACH,
            ICMP_UNREACH_PORT,
            &[&[0; 4], &udp[..]].concat(),
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP 10.0.0.2 udp port 33435 unreachable, length 32"
        );
        let other = quoted(47, 28, &[0, 0, 0, 9]);
        let p = message(
            ICMP_UNREACH,
            ICMP_UNREACH_PORT,
            &[&[0; 4], &other[..]].concat(),
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP 10.0.0.2 protocol 47 port 9 unreachable, length 32"
        );
        let ip = quoted(6, 20, &[]);
        let p = message(
            ICMP_UNREACH,
            ICMP_UNREACH_HOST,
            &[&[0; 4], &ip[..]].concat(),
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP host 10.0.0.2 unreachable, length 28"
        );
        let p = message(
            ICMP_UNREACH,
            ICMP_UNREACH_NEEDFRAG,
            &[&[0, 0, 5, 0xdc], &ip[..]].concat(),
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP 10.0.0.2 unreachable - need to frag (mtu 1500), length 28"
        );
        let p = message(
            ICMP_UNREACH,
            ICMP_UNREACH_PRECEDENCE_CUTOFF,
            &[&[0; 4], &ip[..]].concat(),
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP host 10.0.0.2 unreachable - precedence cutoff, length 28"
        );
        let p = message(ICMP_UNREACH, 99, &[&[0; 4], &ip[..]].concat());
        assert_eq!(
            print(&p, |_| {}),
            "ICMP 10.0.0.2 unreachable - #99, length 28"
        );
    }

    #[test]
    fn redirects_name_the_gateway() {
        let ip = quoted(6, 20, &[]);
        let p = message(
            ICMP_REDIRECT,
            ICMP_REDIRECT_TOSHOST,
            &[&[10, 0, 0, 9], &ip[..]].concat(),
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP redirect-tos 10.0.0.2 to host 10.0.0.9, length 28"
        );
        let p = message(ICMP_REDIRECT, 7, &[&[10, 0, 0, 9], &ip[..]].concat());
        assert_eq!(
            print(&p, |_| {}),
            "ICMP redirect-#7 10.0.0.2 to 10.0.0.9, length 28"
        );
    }

    #[test]
    fn router_advertisements_list_the_addresses() {
        let p = message(
            ICMP_ROUTERADVERT,
            0,
            &[
                2, 2, 0x07, 0x08, 10, 0, 0, 1, 0, 0, 0, 5, 10, 0, 0, 2, 0, 0, 0, 6,
            ],
        );
        assert_eq!(
            print(&p, |_| {}),
            "ICMP router advertisement lifetime 30:00 2: {10.0.0.1 5} {10.0.0.2 6}, length 24"
        );
        let p = message(ICMP_ROUTERADVERT, 0, &[1, 4, 0, 59]);
        assert_eq!(
            print(&p, |_| {}),
            "ICMP router advertisement lifetime 59 1: [size 4], length 8"
        );
        let p = message(ICMP_ROUTERADVERT, 0, &[1, 2, 0x0e, 0x11, 10, 0, 0, 1]);
        assert_eq!(print(&p, |_| {}), " [|icmp]");
        // The text stops at 511 bytes like the buffer of the original.
        let mut rest = vec![255, 2, 0xff, 0xff];
        for _ in 0..255 {
            rest.extend([255, 255, 255, 255, 0xff, 0xff, 0xff, 0xff]);
        }
        let out = print(&message(ICMP_ROUTERADVERT, 0, &rest), |_| {});
        assert!(out.starts_with("ICMP router advertisement lifetime 18:12:15 255: {"));
        assert_eq!(out.len(), "ICMP ".len() + 511 + ", length 2048".len());
    }

    #[test]
    fn time_stamps_are_times_of_day() {
        let mut rest = vec![0, 1, 0, 2];
        for ms in [0u32, 45_296_789, 4_294_967_295] {
            rest.extend(ms.to_be_bytes());
        }
        assert_eq!(
            print(&message(ICMP_TSTAMPREPLY, 0, &rest), |_| {}),
            "ICMP time stamp reply id 1 seq 2: org 00:00:00.000, recv 12:34:56.789, \
             xmit 1193:02:47.295, length 20"
        );
        assert_eq!(
            print(&message(ICMP_TSTAMPREPLY, 0, &rest[..15]), |_| {}),
            " [|icmp]"
        );
        assert_eq!(
            print(&message(ICMP_TSTAMP, 0, &rest[..4]), |_| {}),
            "ICMP time stamp query id 1 seq 2, length 8"
        );
    }

    #[test]
    fn verbose_errors_print_the_original_datagram() {
        let udp = quoted(17, 28, &[0x80, 0, 0x82, 0x9b, 0, 8, 0, 0]);
        let mut p = message(
            ICMP_TIMXCEED,
            ICMP_TIMXCEED_INTRANS,
            &[&[0; 4], &udp[..]].concat(),
        );
        assert_eq!(
            print(&p, |ndo| ndo.vflag = 1),
            "ICMP time exceeded in-transit, length 36\n\t\
             IP (tos 0x0, ttl 1, id 0, offset 0, flags [none], proto UDP (17), length 28)\n    \
             10.0.0.1.32768 > 10.0.0.2.33435: UDP, length 0"
        );
        p[2] ^= 0xff;
        let out = print(&p, |ndo| ndo.vflag = 1);
        assert!(out.starts_with("ICMP time exceeded in-transit, length 36 (wrong icmp cksum "));
        // Without the quoted destination the message is cut.
        assert_eq!(print(&p[..27], |_| {}), " [|icmp]");
    }

    #[test]
    fn mpls_extensions_follow_the_datagram() {
        // mpls-traceroute-v.out has this extension.
        let mut datagram = quoted(17, 28, &[0x80, 0, 0x82, 0x9b, 0, 8, 0, 0]);
        datagram.resize(128, 0);
        let entry: u32 = 100_704 << 12 | 1 << 8 | 1;
        let mut ext = vec![0x20, 0, 0, 0, 0, 8, 1, 1];
        ext.extend(entry.to_be_bytes());
        let sum = in_cksum(&[&ext]);
        ext[2..4].copy_from_slice(&sum.to_be_bytes());
        let rest = [&[0, 0, 0, 0][..], &datagram, &ext].concat();
        let p = message(ICMP_TIMXCEED, ICMP_TIMXCEED_INTRANS, &rest);
        let out = print(&p, |ndo| ndo.vflag = 1);
        assert!(out.starts_with("ICMP time exceeded in-transit, length 148\n\tIP "));
        assert!(out.ends_with(&format!(
            "\n\tICMP Multi-Part extension v2, checksum 0x{sum:04x} (correct), length 12\
             \n\t  MPLS Stack Entry Object (1), Class-Type: 1, length 8\
             \n\t    label 100704, tc 0, [S], ttl 1"
        )));
        // Unknown objects are dumped, and a short object ends the list.
        let mut ext = vec![0x20, 0, 0, 0, 0, 6, 9, 1, 0xab, 0xcd, 0, 3, 7, 1, 0];
        let sum = in_cksum(&[&ext]);
        ext[2..4].copy_from_slice(&sum.to_be_bytes());
        let rest = [&[0, 0, 0, 0][..], &datagram, &ext].concat();
        let p = message(ICMP_UNREACH, ICMP_UNREACH_HOST, &rest);
        let out = print(&p, |ndo| ndo.vflag = 1);
        assert!(out.ends_with(
            "\n\t  unknown Object (9), Class-Type: 1, length 6\n\t    0x0000:  abcd\
             \n\t  unknown Object (7), Class-Type: 1, length 3"
        ));
        // An unknown version stops the extensions.
        let mut rest = [&[0, 0, 0, 0][..], &datagram, &[0x10, 0, 0, 0, 0]].concat();
        rest[1] = 1;
        let p = message(ICMP_PARAMPROB, 1, &rest);
        let out = print(&p, |ndo| ndo.vflag = 1);
        assert!(out.ends_with("\n\tICMP Multi-Part extension v1 packet not supported"));
    }
}
