// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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

//! IPv4, after print-ip.c.
//!
//! The lengths are `u32` with the wrapping arithmetic of `u_int` in the
//! original. A printer gets the bytes up to the end of the captured data,
//! cut shorter where the original pushes a smaller snapshot length.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::in_cksum::{in_cksum, in_cksum_shouldbe};
use crate::ipproto::*;
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print::not_implemented;
use crate::print_ip_demux::ip_demux_print;
use crate::print_ip6::ip6_print;
use crate::util_print::{
    bittok2str, nd_print_invalid, nd_print_protocol_caps, nd_print_trunc, tok2str,
};

/// The size of `struct ip` of ip.h, the header without options.
const IP_HDRLEN: u32 = 20;

// The offsets of the fields of `struct ip` in ip.h.
const IP_VHL: usize = 0;
const IP_TOS: usize = 1;
const IP_LEN: usize = 2;
const IP_ID: usize = 4;
const IP_OFF: usize = 6;
const IP_TTL: usize = 8;
pub const IP_P: usize = 9;
const IP_SUM: usize = 10;
pub const IP_SRC: usize = 12;
pub const IP_DST: usize = 16;

// Flags and the offset mask of the field ip_off, ip.h and print-ip.c.
const IP_RES: u16 = 0x8000;
pub const IP_DF: u16 = 0x4000;
pub const IP_MF: u16 = 0x2000;
pub const IP_OFFMASK: u16 = 0x1fff;

// Option types, ip.h.
const IPOPT_EOL: u8 = 0;
const IPOPT_NOP: u8 = 1;
const IPOPT_RR: u8 = 7;
const IPOPT_TS: u8 = 68;
const IPOPT_RFC1393: u8 = 82;
const IPOPT_SECURITY: u8 = 130;
const IPOPT_LSRR: u8 = 131;
const IPOPT_SSRR: u8 = 137;
const IPOPT_RA: u8 = 148;

// Kinds of the timestamp option, ip.h.
const IPOPT_TS_TSONLY: u8 = 0;
const IPOPT_TS_TSANDADDR: u8 = 1;
const IPOPT_TS_PRESPEC: u8 = 3;

/// print-ip.c, ip_option_values.
const IP_OPTION_VALUES: &[(u8, &str)] = &[
    (IPOPT_EOL, "EOL"),
    (IPOPT_NOP, "NOP"),
    (IPOPT_TS, "timestamp"),
    (IPOPT_SECURITY, "security"),
    (IPOPT_RR, "RR"),
    (IPOPT_SSRR, "SSRR"),
    (IPOPT_LSRR, "LSRR"),
    (IPOPT_RA, "RA"),
    (IPOPT_RFC1393, "traceroute"),
];

/// print-ip.c, ip_frag_values.
const IP_FRAG_VALUES: &[(u16, &str)] = &[(IP_MF, "+"), (IP_DF, "DF"), (IP_RES, "rsvd")];

/// The end of a printer that the original reaches with `goto`.
enum End {
    Done,
    /// The `trunc:` label.
    Trunc,
    /// The `invalid:` label.
    Invalid,
}

/// Prints the addresses of a route option. Returns false where the
/// original returns -1 for a truncated option. `cp` goes on past the
/// option, since a bad length lets the original read the bytes after it.
/// print-ip.c, ip_printroute.
fn ip_printroute(ndo: &mut Netdissect, cp: &[u8], length: u32) -> Result<bool, Stop> {
    if length < 3 {
        nd_print!(ndo, " [bad length {length}]")?;
        return Ok(true);
    }
    if (length + 1) & 3 != 0 {
        nd_print!(ndo, " [bad length {length}]")?;
    }
    let ptr_byte = get_u8(cp, 2)?;
    let ptr = u32::from(ptr_byte).wrapping_sub(1);
    if ptr < 3 || ptr.wrapping_add(1) & 3 != 0 || ptr > length + 1 {
        nd_print!(ndo, " [bad ptr {ptr_byte}]")?;
    }
    let mut len = 3;
    while len < length {
        if tcheck_len(cp, len as usize, 4).is_err() {
            return Ok(false);
        }
        let addr = get_ipaddr_string(ndo, cp, len as usize)?;
        nd_print!(ndo, " {addr}")?;
        if ptr > len {
            nd_print!(ndo, ",")?;
        }
        len += 4;
    }
    Ok(true)
}

/// Prints a timestamp option. Returns false where the original returns -1
/// for a truncated option. `cp` goes on past the option like in
/// `ip_printroute`. print-ip.c, ip_printts.
fn ip_printts(ndo: &mut Netdissect, cp: &[u8], length: u32) -> Result<bool, Stop> {
    if length < 4 {
        nd_print!(ndo, "[bad length {length}]")?;
        return Ok(true);
    }
    nd_print!(ndo, " TS{{")?;
    let flags = get_u8(cp, 3)?;
    let hoplen: u32 = if flags & 0xf != IPOPT_TS_TSONLY { 8 } else { 4 };
    if (length - 4) & (hoplen - 1) != 0 {
        nd_print!(ndo, "[bad length {length}]")?;
    }
    let ptr_byte = get_u8(cp, 2)?;
    let ptr = u32::from(ptr_byte).wrapping_sub(1);
    let mut len = 0;
    if ptr < 4 || ptr.wrapping_sub(4) & (hoplen - 1) != 0 || ptr > length + 1 {
        nd_print!(ndo, "[bad ptr {ptr_byte}]")?;
    }
    let kind = match flags & 0xf {
        IPOPT_TS_TSONLY => Some("TSONLY"),
        IPOPT_TS_TSANDADDR => Some("TS+ADDR"),
        IPOPT_TS_PRESPEC => Some("PRESPEC"),
        _ => None,
    };
    match kind {
        Some(kind) => {
            nd_print!(ndo, "{kind}")?;
            let mut sep = " ";
            len = 4;
            while len < length {
                if ptr == len {
                    sep = " ^ ";
                }
                if tcheck_len(cp, len as usize, hoplen as usize).is_err() {
                    return Ok(false);
                }
                let stamp = get_be_u32(cp, (len + hoplen - 4) as usize)?;
                let addr = if hoplen != 8 {
                    String::new()
                } else {
                    get_ipaddr_string(ndo, cp, len as usize)?
                };
                nd_print!(ndo, "{sep}{stamp}@{addr}")?;
                sep = " ";
                len += hoplen;
            }
        }
        None => nd_print!(ndo, "[bad ts type {}]", flags & 0xf)?,
    }

    // The `done:` label.
    if ptr == len {
        nd_print!(ndo, " ^ ")?;
    }
    if flags >> 4 != 0 {
        nd_print!(ndo, " [{} hops not recorded]}} ", flags >> 4)
    } else {
        nd_print!(ndo, "}}")
    }?;
    Ok(true)
}

/// Prints the options of a header. Returns false where the original
/// returns -1 for truncated options. print-ip.c, ip_optprint.
fn ip_optprint(ndo: &mut Netdissect, cp: &[u8], mut length: u32) -> Result<bool, Stop> {
    let mut off = 0;
    let mut sep = "";
    while length > 0 {
        nd_print!(ndo, "{sep}")?;
        sep = ",";

        let option_code = get_u8(cp, off)?;
        match tok2str(IP_OPTION_VALUES, option_code) {
            Some(name) => nd_print!(ndo, "{name}"),
            None => nd_print!(ndo, "unknown {option_code}"),
        }?;

        let option_len = if option_code == IPOPT_NOP || option_code == IPOPT_EOL {
            1
        } else {
            let option_len = u32::from(get_u8(cp, off + 1)?);
            if option_len < 2 {
                nd_print!(ndo, " [bad length {option_len}]")?;
                return Ok(true);
            }
            option_len
        };
        if option_len > length {
            nd_print!(ndo, " [bad length {option_len}]")?;
            return Ok(true);
        }
        if tcheck_len(cp, off, option_len as usize).is_err() {
            return Ok(false);
        }

        let option = after(cp, off);
        match option_code {
            IPOPT_EOL => return Ok(true),
            IPOPT_TS => {
                if !ip_printts(ndo, option, option_len)? {
                    return Ok(false);
                }
            }
            IPOPT_RR | IPOPT_SSRR | IPOPT_LSRR => {
                if !ip_printroute(ndo, option, option_len)? {
                    return Ok(false);
                }
            }
            IPOPT_RA => {
                if option_len < 4 {
                    nd_print!(ndo, " [bad length {option_len}]")?;
                } else {
                    let value = get_be_u16(option, 2)?;
                    if value != 0 {
                        nd_print!(ndo, " value {value}")?;
                    }
                }
            }
            _ => {}
        }
        off += option_len as usize;
        length -= option_len;
    }
    Ok(true)
}

/// The final destination of a datagram with a source route option, else
/// its destination field, as 4 bytes in network order. The original reads
/// the options up to the first one that is cut or too long.
/// print-ip.c, ip_finddst.
fn ip_finddst(ip: &[u8]) -> Result<[u8; 4], Truncated> {
    let hlen = usize::from(get_u8(ip, IP_VHL)? & 0x0f) * 4;
    let mut length = hlen.saturating_sub(IP_HDRLEN as usize);
    let mut cp = IP_HDRLEN as usize;
    while length != 0 {
        let tt = get_u8(ip, cp)?;
        let len = match tt {
            IPOPT_EOL => break,
            IPOPT_NOP => 1,
            _ => match usize::from(get_u8(ip, cp + 1)?) {
                0 | 1 => break,
                len => len,
            },
        };
        if length < len || tcheck_len(ip, cp, len).is_err() {
            break;
        }
        // A route option shorter than one address is skipped.
        if [IPOPT_SSRR, IPOPT_LSRR].contains(&tt) && len >= 7 {
            return Ok(get_be_u32(ip, cp + len - 4)?.to_be_bytes());
        }
        cp += len;
        length -= len;
    }
    Ok(get_be_u32(ip, IP_DST)?.to_be_bytes())
}

/// The checksum of `covlen` bytes of `data` after the pseudo-header of the
/// IPv4 header `ip`, with `len` in its length field. TCP and UDP use it.
/// print-ip.c, nextproto4_cksum.
pub fn nextproto4_cksum(
    ip: &[u8],
    data: &[u8],
    len: u32,
    covlen: usize,
    next_proto: u8,
) -> Result<u16, Truncated> {
    let src = get_be_u32(ip, IP_SRC)?.to_be_bytes();
    let dst = if get_u8(ip, IP_VHL)? & 0x0f == 5 {
        get_be_u32(ip, IP_DST)?.to_be_bytes()
    } else {
        ip_finddst(ip)?
    };
    // The length field has 16 bits, the original casts it.
    let [len_hi, len_lo] = (len as u16).to_be_bytes();
    let [s0, s1, s2, s3] = src;
    let [d0, d1, d2, d3] = dst;
    let pseudo = [
        s0, s1, s2, s3, d0, d1, d2, d3, 0, next_proto, len_hi, len_lo,
    ];
    Ok(in_cksum(&[&pseudo, get_bytes(data, 0, covlen)?]))
}

/// Prints the source and destination addresses of the header at the start
/// of `ip`, followed by `sep`.
fn addresses_print(ndo: &mut Netdissect, ip: &[u8], sep: &str) -> PrintResult {
    let src = get_ipaddr_string(ndo, ip, IP_SRC)?;
    let dst = get_ipaddr_string(ndo, ip, IP_DST)?;
    nd_print!(ndo, "{src} > {dst}{sep}")
}

/// Prints an IPv4 datagram. print-ip.c, ip_print.
pub fn ip_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ip";
    if ndo.eflag == 0 {
        nd_print_protocol_caps(ndo)?;
        nd_print!(ndo, " ")?;
    }
    match ip_print_body(ndo, bp, length)? {
        End::Done => Ok(()),
        End::Trunc => nd_print_trunc(ndo),
        End::Invalid => nd_print_invalid(ndo),
    }
}

/// The part of `ip_print` that may jump to its labels.
fn ip_print_body(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<End, Stop> {
    if length < IP_HDRLEN {
        nd_print!(ndo, " [length {length} < {IP_HDRLEN}]")?;
        return Ok(End::Invalid);
    }
    let version = get_u8(bp, IP_VHL)? >> 4;
    if version != 4 {
        nd_print!(ndo, " [version {version} != 4]")?;
        return Ok(End::Invalid);
    }
    let hlen = u32::from(get_u8(bp, IP_VHL)? & 0x0f) * 4;
    if hlen < IP_HDRLEN {
        nd_print!(ndo, " [header length {hlen} < {IP_HDRLEN}]")?;
        return Ok(End::Invalid);
    }

    let mut len = u32::from(get_be_u16(bp, IP_LEN)?);
    if len > length {
        nd_print!(ndo, "[total length {len} > length {length}]")?;
        nd_print_invalid(ndo)?;
        nd_print!(ndo, " ")?;
    }
    let mut presumed_offload = false;
    if len == 0 {
        // A segmentation offload leaves the total length 0 when the next
        // header is TCP or UDP, VXLAN and Geneve included.
        let nh = get_u8(bp, IP_P)?;
        if nh == IPPROTO_TCP || nh == IPPROTO_UDP {
            len = length;
            presumed_offload = true;
        }
    }
    if len < hlen {
        nd_print!(ndo, "[total length {len} < header length {hlen}]")?;
        return Ok(End::Invalid);
    }
    if tcheck_len(bp, 0, IP_HDRLEN as usize).is_err() {
        return Ok(End::Trunc);
    }
    // The data ends with the datagram or with the data around it,
    // nd_push_snaplen in the original.
    let bp = bp.get(..length.min(len) as usize).unwrap_or(bp);

    len -= hlen;
    let off = get_be_u16(bp, IP_OFF)?;
    let ip_proto = get_u8(bp, IP_P)?;

    if ndo.vflag != 0 {
        let tos = get_u8(bp, IP_TOS)?;
        nd_print!(ndo, "(tos 0x{tos:x}")?;
        // The ECN bits.
        match tos & 0x03 {
            1 => nd_print!(ndo, ",ECT(1)")?,
            2 => nd_print!(ndo, ",ECT(0)")?,
            3 => nd_print!(ndo, ",CE")?,
            _ => {}
        }
        let ttl = get_u8(bp, IP_TTL)?;
        if ttl >= 1 {
            nd_print!(ndo, ", ttl {ttl}")?;
        }
        let id = get_be_u16(bp, IP_ID)?;
        let flags = bittok2str(IP_FRAG_VALUES, u32::from(off & (IP_RES | IP_DF | IP_MF)));
        let flags = flags.as_deref().unwrap_or("none");
        let proto = tok2str(IPPROTO_VALUES, ip_proto).unwrap_or("unknown");
        nd_print!(
            ndo,
            ", id {id}, offset {}, flags [{flags}], proto {proto} ({ip_proto})",
            u32::from(off & IP_OFFMASK) * 8
        )?;

        if presumed_offload {
            if length > 65535 {
                nd_print!(ndo, ", length {length} [was 0, presumed BIG TCP]")?;
            } else {
                nd_print!(ndo, ", length {length} [was 0, presumed TSO]")?;
            }
        } else {
            let ip_len = get_be_u16(bp, IP_LEN)?;
            nd_print!(ndo, ", length {ip_len}")?;
        }

        let mut truncated = false;
        if hlen > IP_HDRLEN {
            nd_print!(ndo, ", options (")?;
            if !ip_optprint(ndo, after(bp, IP_HDRLEN as usize), hlen - IP_HDRLEN)? {
                nd_print!(ndo, " [truncated-option]")?;
                truncated = true;
            }
            nd_print!(ndo, ")")?;
        }

        if ndo.big_kflag == 0
            && let Ok(header) = get_bytes(bp, 0, hlen as usize)
        {
            let sum = in_cksum(&[header]);
            if sum != 0 {
                let ip_sum = get_be_u16(bp, IP_SUM)?;
                let shouldbe = in_cksum_shouldbe(ip_sum, sum);
                nd_print!(ndo, ", bad cksum {ip_sum:x} (->{shouldbe:x})!")?;
            }
        }

        if ndo.gflag != 0 {
            nd_print!(ndo, ") ")?;
        } else {
            nd_print!(ndo, ")\n    ")?;
        }
        if truncated {
            addresses_print(ndo, bp, ": ")?;
            nd_print_trunc(ndo)?;
            return Ok(End::Done);
        }
    }

    if off & IP_OFFMASK == 0 {
        // Fragment zero goes to the printer of the next protocol, which
        // prints the addresses itself for TCP, UDP, SCTP and DCCP.
        let nh = get_u8(bp, IP_P)?;
        if ![IPPROTO_TCP, IPPROTO_UDP, IPPROTO_SCTP, IPPROTO_DCCP].contains(&nh) {
            addresses_print(ndo, bp, ": ")?;
        }
        if tcheck_len(bp, 0, hlen as usize).is_err() {
            nd_print!(
                ndo,
                " [remaining caplen({}) < header length({hlen})]",
                bp.len()
            )?;
            return Err(Stop::Truncated);
        }
        let ttl = get_u8(bp, IP_TTL)?;
        ip_demux_print(
            ndo,
            after(bp, hlen as usize),
            length.wrapping_sub(hlen).min(len),
            4,
            off & IP_MF != 0,
            ttl,
            nh,
            bp,
        )?;
    } else {
        // `-qq` leaves out later fragments.
        if ndo.qflag > 1 {
            return Ok(End::Done);
        }
        // A later fragment has no header of the next protocol, so the
        // addresses and the protocol number stand for it.
        addresses_print(ndo, bp, ":")?;
        if ndo.nflag == 0 {
            nd_print!(ndo, " ")?;
            not_implemented(ndo, "names of IP protocols")?;
        } else {
            nd_print!(ndo, " ip-proto-{ip_proto}")?;
        }
    }
    Ok(End::Done)
}

/// Prints an IPv4 or IPv6 datagram by the version in its first byte.
/// print-ip.c, ipN_print.
pub fn ipn_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ipn";
    if length < 1 {
        return nd_print!(ndo, "truncated-ip {length}");
    }
    match get_u8(bp, 0)? & 0xf0 {
        0x40 => ip_print(ndo, bp, length),
        0x60 => ip6_print(ndo, bp, length),
        other => nd_print!(ndo, "unknown ip {}", other >> 4),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A header of 20 bytes from 1.2.3.4 to 5.6.7.8 with the given protocol
    /// and total length, TTL 64 and id 0x1234.
    fn header(proto: u8, total: u16) -> Vec<u8> {
        let [hi, lo] = total.to_be_bytes();
        let mut h = vec![
            0x45, 0, hi, lo, 0x12, 0x34, 0, 0, 64, proto, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        fix_cksum(&mut h);
        h
    }

    /// A header with options, a total length of the header and `payload`
    /// bytes more, and a correct checksum.
    fn with_options(proto: u8, options: &[u8], payload: u16) -> Vec<u8> {
        let hlen = 20 + options.len();
        let mut h = header(proto, hlen as u16 + payload);
        h[0] = 0x40 | (hlen / 4) as u8;
        h.extend_from_slice(options);
        fix_cksum(&mut h);
        h
    }

    /// Writes the checksum of the header at the start of `h`.
    fn fix_cksum(h: &mut [u8]) {
        h[10] = 0;
        h[11] = 0;
        let hlen = usize::from(h[0] & 0xf) * 4;
        let sum = in_cksum(&[&h[..hlen]]);
        h[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    /// Prints the datagram with `ip_print` and the given options. Returns
    /// the output and whether the printer stopped at the end of the data.
    fn print(bp: &[u8], length: u32, options: impl Fn(&mut Netdissect)) -> (String, bool) {
        let mut out = Vec::new();
        let stopped;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            options(&mut ndo);
            let result = ip_print(&mut ndo, bp, length);
            assert!(!matches!(result, Err(Stop::Write(_))));
            stopped = result.is_err();
        }
        (String::from_utf8(out).expect("text"), stopped)
    }

    fn plain(bp: &[u8], length: u32) -> String {
        let (text, stopped) = print(bp, length, |_| {});
        assert!(!stopped);
        text
    }

    fn verbose(bp: &[u8], length: u32) -> String {
        let (text, stopped) = print(bp, length, |ndo| ndo.vflag = 1);
        assert!(!stopped);
        text
    }

    #[test]
    fn bad_headers_are_invalid() {
        let h = header(IPPROTO_ND, 20);
        assert_eq!(plain(&h[..19], 19), "IP  [length 19 < 20] (invalid)");
        let mut v6 = h.clone();
        v6[0] = 0x65;
        assert_eq!(plain(&v6, 20), "IP  [version 6 != 4] (invalid)");
        let mut short = h.clone();
        short[0] = 0x44;
        assert_eq!(plain(&short, 20), "IP  [header length 16 < 20] (invalid)");
        let h16 = header(IPPROTO_ND, 16);
        assert_eq!(
            plain(&h16, 20),
            "IP [total length 16 < header length 20] (invalid)"
        );
        assert_eq!(plain(&h[..19], 40), "IP  [|ip]");
    }

    #[test]
    fn a_total_length_past_the_data_is_reported() {
        let h = header(IPPROTO_ND, 100);
        assert_eq!(
            plain(&h, 20),
            "IP [total length 100 > length 20] (invalid) 1.2.3.4 > 5.6.7.8:  nd 0"
        );
    }

    #[test]
    fn the_payload_ends_with_the_datagram() {
        let mut h = header(IPPROTO_ND, 24);
        h.extend_from_slice(&[0; 10]);
        assert_eq!(plain(&h, 34), "IP 1.2.3.4 > 5.6.7.8:  nd 4");
        assert_eq!(plain(&h[..22], 34), "IP 1.2.3.4 > 5.6.7.8:  nd 4");
        assert_eq!(
            plain(&header(200, 20), 20),
            "IP 1.2.3.4 > 5.6.7.8:  ip-proto-200 0"
        );
    }

    #[test]
    fn verbose_output_shows_the_fields() {
        let mut h = header(IPPROTO_ND, 24);
        h[1] = 0x03;
        h[6] = 0xe0;
        fix_cksum(&mut h);
        h.extend_from_slice(&[0; 4]);
        assert_eq!(
            verbose(&h, 24),
            "IP (tos 0x3,CE, ttl 64, id 4660, offset 0, flags [+, DF, rsvd], \
             proto unknown (77), length 24)\n    1.2.3.4 > 5.6.7.8:  nd 4"
        );

        h[1] = 0x41;
        h[6] = 0;
        h[8] = 0;
        fix_cksum(&mut h);
        let (text, _) = print(&h, 24, |ndo| {
            ndo.vflag = 1;
            ndo.gflag = 1;
        });
        assert_eq!(
            text,
            "IP (tos 0x41,ECT(1), id 4660, offset 0, flags [none], \
             proto unknown (77), length 24) 1.2.3.4 > 5.6.7.8:  nd 4"
        );
    }

    #[test]
    fn a_bad_checksum_shows_the_right_one() {
        let mut h = header(IPPROTO_NONE, 20);
        let right = u16::from_be_bytes([h[10], h[11]]);
        h[10] = 0x12;
        h[11] = 0x34;
        assert_eq!(
            verbose(&h, 20),
            format!(
                "IP (tos 0x0, ttl 64, id 4660, offset 0, flags [none], proto unknown (59), \
                 length 20, bad cksum 1234 (->{right:x})!)\n    \
                 1.2.3.4 > 5.6.7.8: no next header"
            )
        );
        let (text, _) = print(&h, 20, |ndo| {
            ndo.vflag = 1;
            ndo.big_kflag = 1;
        });
        assert!(!text.contains("cksum"));
    }

    #[test]
    fn a_zero_length_is_an_offload() {
        let mut h = header(IPPROTO_TCP, 0);
        h.extend_from_slice(&[0; 20]);
        assert_eq!(
            verbose(&h, 40),
            "IP (tos 0x0, ttl 64, id 4660, offset 0, flags [none], proto TCP (6), \
             length 40 [was 0, presumed TSO])\n    \
             1.2.3.4.0 > 5.6.7.8.0:  tcp 20 [bad hdr length 0 - too short, < 20]"
        );
        assert!(verbose(&h, 70000).contains(", length 70000 [was 0, presumed BIG TCP])"));
    }

    #[test]
    fn later_fragments_show_the_protocol_number() {
        let mut h = header(IPPROTO_UDP, 28);
        h[7] = 0x10;
        fix_cksum(&mut h);
        h.extend_from_slice(&[0; 8]);
        assert_eq!(plain(&h, 28), "IP 1.2.3.4 > 5.6.7.8: ip-proto-17");
        assert_eq!(
            verbose(&h, 28),
            "IP (tos 0x0, ttl 64, id 4660, offset 128, flags [none], proto UDP (17), \
             length 28)\n    1.2.3.4 > 5.6.7.8: ip-proto-17"
        );
        let (text, _) = print(&h, 28, |ndo| ndo.qflag = 2);
        assert_eq!(text, "IP ");
    }

    #[test]
    fn a_header_past_the_data_stops_the_packet() {
        let h = with_options(IPPROTO_ND, &[1, 1, 1, 1], 0);
        assert_eq!(
            print(&h[..20], 24, |_| {}),
            (
                "IP 1.2.3.4 > 5.6.7.8:  [remaining caplen(20) < header length(24)]".to_owned(),
                true
            )
        );
    }

    /// The text between `options (` and the checksum or the end of the
    /// verbose part.
    fn options_of(options: &[u8]) -> String {
        let h = with_options(IPPROTO_NONE, options, 0);
        let text = verbose(&h, h.len() as u32);
        let start = text.find(", options (").expect("options") + ", options (".len();
        let end = text.rfind(")\n").expect("end");
        text[start..end].to_owned()
    }

    #[test]
    fn options_are_named() {
        assert_eq!(
            options_of(&[7, 11, 8, 1, 1, 1, 1, 2, 2, 2, 2, 0]),
            "RR 1.1.1.1, 2.2.2.2,EOL)"
        );
        assert_eq!(
            options_of(&[148, 4, 0, 5, 1, 1, 1, 1]),
            "RA value 5,NOP,NOP,NOP,NOP)"
        );
        assert_eq!(options_of(&[148, 4, 0, 0]), "RA)");
        assert_eq!(options_of(&[130, 4, 0, 0]), "security)");
        assert_eq!(options_of(&[3, 1, 0, 0]), "unknown 3 [bad length 1])");
        assert_eq!(options_of(&[3, 5, 0, 0]), "unknown 3 [bad length 5])");
    }

    #[test]
    fn route_options_check_length_and_pointer() {
        // A length of 6 is not 3 plus a multiple of 4, and the address
        // that follows reads one byte past the option, like in the original.
        assert_eq!(
            options_of(&[131, 6, 3, 9, 9, 9, 9, 0]),
            "LSRR [bad length 6] [bad ptr 3] 9.9.9.9,unknown 9 [bad length 0])"
        );
        // A pointer of 0 wraps around and passes every address.
        assert_eq!(
            options_of(&[137, 7, 0, 9, 9, 9, 9, 0]),
            "SSRR [bad ptr 0] 9.9.9.9,,EOL)"
        );
        assert_eq!(options_of(&[7, 2, 0, 0]), "RR [bad length 2],EOL)");
    }

    #[test]
    fn timestamps_are_listed() {
        assert_eq!(
            options_of(&[68, 12, 5, 0x10, 0, 0, 0, 1, 0, 0, 0, 2]),
            "timestamp TS{TSONLY ^ 1@ 2@ [1 hops not recorded]} )"
        );
        assert_eq!(
            options_of(&[68, 12, 13, 0x01, 9, 9, 9, 9, 0, 0, 1, 0]),
            "timestamp TS{TS+ADDR 256@9.9.9.9 ^ })"
        );
        assert_eq!(
            options_of(&[68, 4, 1, 0x02]),
            "timestamp TS{[bad ptr 1][bad ts type 2] ^ })"
        );
        assert_eq!(options_of(&[68, 3, 0, 0]), "timestamp[bad length 3],EOL)");
    }

    #[test]
    fn a_cut_option_stops_the_header() {
        let h = with_options(IPPROTO_NONE, &[7, 7, 4, 9, 9, 9, 9, 0], 0);
        assert_eq!(
            print(&h[..25], 28, |ndo| ndo.vflag = 1),
            (
                "IP (tos 0x0, ttl 64, id 4660, offset 0, flags [none], proto unknown (59), \
                 length 28, options (RR [truncated-option]))\n    1.2.3.4 > 5.6.7.8:  [|ip]"
                    .to_owned(),
                false
            )
        );
    }

    #[test]
    fn the_version_selects_the_printer() {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ipn_print(&mut ndo, &[], 0).expect("printed");
            ipn_print(&mut ndo, &[0x50], 1).expect("printed");
            ipn_print(&mut ndo, &[0x60], 1).expect("printed");
        }
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "truncated-ip 0unknown ip 5IP6  [length 1 < 40] (invalid)"
        );
    }

    #[test]
    fn a_source_route_gives_the_final_destination() {
        // From 10.0.0.1 to 10.0.0.2, with options of 8 bytes after it.
        let header = |options: [u8; 8]| {
            let mut h = vec![
                0x47, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ];
            h.extend_from_slice(&options);
            h
        };
        let route = header([IPOPT_NOP, IPOPT_LSRR, 7, 4, 192, 0, 2, 9]);
        assert_eq!(ip_finddst(&route), Ok([192, 0, 2, 9]));
        let strict = header([IPOPT_SSRR, 7, 4, 192, 0, 2, 9, IPOPT_EOL]);
        assert_eq!(ip_finddst(&strict), Ok([192, 0, 2, 9]));
        // A route too short for an address is skipped.
        let short = header([IPOPT_LSRR, 3, 4, IPOPT_LSRR, 5, 0, 0, 0]);
        assert_eq!(ip_finddst(&short), Ok([10, 0, 0, 2]));
        // An option past the header, a cut one and the end of the list stop
        // the search.
        let long = header([IPOPT_NOP, IPOPT_LSRR, 8, 4, 192, 0, 2, 9]);
        assert_eq!(ip_finddst(&long), Ok([10, 0, 0, 2]));
        assert_eq!(ip_finddst(&route[..27]), Ok([10, 0, 0, 2]));
        let end = header([IPOPT_EOL, IPOPT_LSRR, 7, 4, 192, 0, 2, 9]);
        assert_eq!(ip_finddst(&end), Ok([10, 0, 0, 2]));
        assert_eq!(ip_finddst(&route[..21]), Err(Truncated));

        // The pseudo-header takes the final destination.
        let data = [1, 2, 3];
        let pseudo = [10, 0, 0, 1, 192, 0, 2, 9, 0, 17, 0, 3];
        assert_eq!(
            nextproto4_cksum(&route, &data, 3, 3, 17),
            Ok(in_cksum(&[&pseudo, &data]))
        );
        assert_eq!(nextproto4_cksum(&route, &data, 3, 4, 17), Err(Truncated));
    }

    /// The `#define NAME VALUE` lines of a C source with a number as value.
    fn c_defines(source: &str) -> BTreeMap<String, u32> {
        source
            .lines()
            .filter_map(|line| {
                let mut words = line.strip_prefix("#define")?.split_whitespace();
                let name = words.next()?;
                let value = words.next()?;
                let value = match value.strip_prefix("0x") {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => value.parse().ok()?,
                };
                Some((name.to_owned(), value))
            })
            .collect()
    }

    /// The rows of the table `name` in a C source as value and text.
    fn c_table(source: &str, name: &str, defines: &BTreeMap<String, u32>) -> Vec<(u32, String)> {
        let table = source
            .split_once(&format!("{name}[] = {{"))
            .expect("table")
            .1
            .split_once("{ 0, NULL }")
            .expect("end")
            .0;
        table
            .lines()
            .filter_map(|line| {
                let row = line.trim().strip_prefix('{')?.split_once('}')?.0;
                let (name, text) = row.split_once(',')?;
                let text = text.trim().strip_prefix('"')?.strip_suffix('"')?;
                Some((defines[name.trim()], text.to_owned()))
            })
            .collect()
    }

    fn sources() -> (String, BTreeMap<String, u32>) {
        let upstream = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream");
        let read = |name: &str| std::fs::read_to_string(upstream.join(name)).expect(name);
        let source = read("print-ip.c");
        let defines = c_defines(&(read("ip.h") + &source));
        (source, defines)
    }

    #[test]
    fn constants_match_the_sources_of_the_original() {
        let (_, defines) = sources();
        let ported: [(&str, u32); 16] = [
            ("IP_RES", IP_RES.into()),
            ("IP_DF", IP_DF.into()),
            ("IP_MF", IP_MF.into()),
            ("IP_OFFMASK", IP_OFFMASK.into()),
            ("IPOPT_EOL", IPOPT_EOL.into()),
            ("IPOPT_NOP", IPOPT_NOP.into()),
            ("IPOPT_RR", IPOPT_RR.into()),
            ("IPOPT_TS", IPOPT_TS.into()),
            ("IPOPT_RFC1393", IPOPT_RFC1393.into()),
            ("IPOPT_SECURITY", IPOPT_SECURITY.into()),
            ("IPOPT_LSRR", IPOPT_LSRR.into()),
            ("IPOPT_SSRR", IPOPT_SSRR.into()),
            ("IPOPT_RA", IPOPT_RA.into()),
            ("IPOPT_TS_TSONLY", IPOPT_TS_TSONLY.into()),
            ("IPOPT_TS_TSANDADDR", IPOPT_TS_TSANDADDR.into()),
            ("IPOPT_TS_PRESPEC", IPOPT_TS_PRESPEC.into()),
        ];
        for (name, value) in ported {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }

    #[test]
    fn tables_match_the_sources_of_the_original() {
        let (source, defines) = sources();
        let rows = |table: &[(u32, &str)]| -> Vec<(u32, String)> {
            table.iter().map(|&(v, t)| (v, t.to_owned())).collect()
        };
        let options: Vec<_> = IP_OPTION_VALUES
            .iter()
            .map(|&(v, t)| (u32::from(v), t))
            .collect();
        let frag: Vec<_> = IP_FRAG_VALUES
            .iter()
            .map(|&(v, t)| (u32::from(v), t))
            .collect();
        assert_eq!(
            c_table(&source, "ip_option_values", &defines),
            rows(&options)
        );
        assert_eq!(c_table(&source, "ip_frag_values", &defines), rows(&frag));
    }
}
