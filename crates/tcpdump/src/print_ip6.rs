// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994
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

//! IPv6 and its extension headers, after print-ip6.c.
//!
//! Like in print_ip, a printer gets the bytes up to the end of the captured
//! data, cut shorter where the original pushes a smaller snapshot length.

#![deny(clippy::indexing_slicing)]

use std::rc::Rc;

use crate::addrtoname::get_ip6addr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, ttest_len};
use crate::in_cksum::in_cksum;
use crate::ipproto::*;
use crate::netdissect::{End, Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print_frag6::frag6_print;
use crate::print_ip_demux::ip_demux_print;
use crate::print_ip6opts::{Jumbo, dstopt_process, hbhopt_process};
use crate::print_mobility::mobility_print;
use crate::print_rt6::rt6_print;
use crate::util_print::{nd_print_invalid, nd_print_protocol_caps, nd_print_trunc, tok2str};

/// The length of the IPv6 header, `sizeof(struct ip6_hdr)`.
pub const IP6_HDRLEN: u32 = 40;
/// The offsets of the header fields.
pub const IP6_FLOW: usize = 0;
pub const IP6_PLEN: usize = 4;
pub const IP6_NXT: usize = 6;
pub const IP6_HLIM: usize = 7;
pub const IP6_SRC: usize = 8;
pub const IP6_DST: usize = 24;
/// The length of an IPv6 address.
const IP6_ADDR_LEN: usize = 16;
/// The length of the fragment header, `sizeof(struct ip6_frag)`.
pub const IP6_FRAG_LEN: usize = 8;

// The values below are defines of ip6.h, a test compares them.
const IPV6_RTHDR_TYPE_0: u8 = 0;
const IPV6_RTHDR_TYPE_2: u8 = 2;
const IPV6_RTHDR_TYPE_4: u8 = 4;

/// The offset of the destination address in the routing header at `cp` of
/// `ip6`, or `None` when the header is cut or damaged. The last address of
/// a type 0 or 2 header and the first segment of a type 4 header are the
/// final destination. print-ip6.c, the IPPROTO_ROUTING case of ip6_finddst.
fn routing_dst(ip6: &[u8], cp: usize) -> Option<usize> {
    // The fixed part of struct ip6_rthdr.
    if !ttest_len(ip6, cp, 4) {
        return None;
    }
    let len = get_u8(ip6, cp + 1).ok()?;
    let mut dst = None;
    match get_u8(ip6, cp + 2).ok()? {
        IPV6_RTHDR_TYPE_0 | IPV6_RTHDR_TYPE_2 => {
            if len % 2 == 1 {
                return None;
            }
            // The addresses follow 4 reserved bytes.
            for i in 0..usize::from(len / 2) {
                let p = cp + 8 + i * IP6_ADDR_LEN;
                if !ttest_len(ip6, p, IP6_ADDR_LEN) {
                    break;
                }
                dst = Some(p);
            }
        }
        IPV6_RTHDR_TYPE_4 => {
            if len % 2 == 1 {
                return None;
            }
            // The segments are in reverse order, the first one is the
            // final destination.
            let p = cp + 8;
            if ttest_len(ip6, p, IP6_ADDR_LEN) {
                dst = Some(p);
            }
        }
        _ => {}
    }
    dst
}

/// The final destination of the IPv6 header `ip6`, which a routing header
/// may name. TCP and UDP use it in the pseudo-header of the checksum.
/// print-ip6.c, ip6_finddst.
fn ip6_finddst(ip6: &[u8]) -> Result<[u8; IP6_ADDR_LEN], Truncated> {
    let mut dst = IP6_DST;
    let mut cp = 0;
    let mut advance = IP6_HDRLEN as usize;
    let mut nh = get_u8(ip6, IP6_NXT)?;
    while cp < ip6.len() {
        cp += advance;
        match nh {
            IPPROTO_HOPOPTS | IPPROTO_DSTOPTS | IPPROTO_MOBILITY_OLD | IPPROTO_MOBILITY => {
                // The length is in units of 8 bytes after the first 8.
                advance = (usize::from(get_u8(ip6, cp + 1)?) + 1) << 3;
                nh = get_u8(ip6, cp)?;
            }
            IPPROTO_FRAGMENT => {
                advance = IP6_FRAG_LEN;
                nh = get_u8(ip6, cp)?;
            }
            IPPROTO_ROUTING => {
                // Only one routing header counts.
                if let Some(p) = routing_dst(ip6, cp) {
                    dst = p;
                }
                break;
            }
            // AH, ESP, IPComp and the other protocols end the search.
            _ => break,
        }
    }
    let mut addr = [0; IP6_ADDR_LEN];
    addr.copy_from_slice(get_bytes(ip6, dst, IP6_ADDR_LEN)?);
    Ok(addr)
}

/// The checksum of `covlen` bytes of `data` after the pseudo-header of the
/// IPv6 header `ip6`, with `len` in its length field. TCP and UDP use it.
/// print-ip6.c, nextproto6_cksum.
pub fn nextproto6_cksum(
    ip6: &[u8],
    data: &[u8],
    len: u32,
    covlen: usize,
    next_proto: u8,
) -> Result<u16, Truncated> {
    let src = get_bytes(ip6, IP6_SRC, IP6_ADDR_LEN)?;
    let dst = match get_u8(ip6, IP6_NXT)? {
        // A routing header may follow these headers.
        IPPROTO_HOPOPTS | IPPROTO_DSTOPTS | IPPROTO_MOBILITY_OLD | IPPROTO_MOBILITY
        | IPPROTO_FRAGMENT | IPPROTO_ROUTING => ip6_finddst(ip6)?,
        _ => {
            let mut addr = [0; IP6_ADDR_LEN];
            addr.copy_from_slice(get_bytes(ip6, IP6_DST, IP6_ADDR_LEN)?);
            addr
        }
    };
    let mut tail = [0; 8];
    let (len_bytes, rest) = tail.split_at_mut(4);
    len_bytes.copy_from_slice(&len.to_be_bytes());
    if let Some(last) = rest.last_mut() {
        *last = next_proto;
    }
    Ok(in_cksum(&[src, &dst, &tail, get_bytes(data, 0, covlen)?]))
}

/// The protocol after the IPv4 or IPv6 header `ip`, the first next header
/// for IPv6. TCP and UDP print the addresses only when it is their own.
pub(crate) fn ip_next_proto(ip: &[u8]) -> Result<u8, Truncated> {
    if get_u8(ip, 0)? >> 4 == 6 {
        get_u8(ip, IP6_NXT)
    } else {
        get_u8(ip, crate::print_ip::IP_P)
    }
}

/// Prints the source and destination addresses of the IPv6 header `ip6`,
/// followed by `sep`.
pub(crate) fn ip6_addresses_print(ndo: &mut Netdissect, ip6: &[u8], sep: &str) -> PrintResult {
    let src = get_ip6addr_string(ndo, ip6, IP6_SRC)?;
    let dst = get_ip6addr_string(ndo, ip6, IP6_DST)?;
    nd_print!(ndo, "{src} > {dst}{sep}")
}

/// Prints an IPv6 datagram. print-ip6.c, ip6_print.
pub fn ip6_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ip6";
    if ndo.eflag == 0 {
        nd_print_protocol_caps(ndo)?;
        nd_print!(ndo, " ")?;
    }
    ndo.push_snaplen(bp);
    let end = ip6_print_body(ndo, bp, length);
    ndo.pop_packet_info();
    match end? {
        End::Done => Ok(()),
        End::Trunc => nd_print_trunc(ndo),
        End::Invalid => nd_print_invalid(ndo),
    }
}

/// The part of `ip6_print` that may jump to its labels.
fn ip6_print_body(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<End, Stop> {
    if length < IP6_HDRLEN {
        nd_print!(ndo, " [length {length} < {IP6_HDRLEN}]")?;
        return Ok(End::Invalid);
    }
    let version = get_u8(bp, 0)? >> 4;
    if version != 6 {
        nd_print!(ndo, " [version {version} != 6]")?;
        return Ok(End::Invalid);
    }

    let mut payload_len = u32::from(get_be_u16(bp, IP6_PLEN)?);
    // A payload length of 0 announces a Jumbo Payload option, RFC 2675.
    // Until the option is found, the length is what is left of the packet.
    let mut len = if payload_len != 0 {
        let len = payload_len + IP6_HDRLEN;
        if len > length {
            nd_print!(ndo, "[header+payload length {len} > length {length}]")?;
            nd_print_invalid(ndo)?;
            nd_print!(ndo, " ")?;
        }
        len
    } else {
        length.wrapping_add(IP6_HDRLEN)
    };

    let mut ph = 255;
    let mut nh = get_u8(bp, IP6_NXT)?;
    if ndo.vflag != 0 {
        let flow = get_be_u32(bp, IP6_FLOW)?;
        nd_print!(ndo, "(")?;
        // RFC 2460.
        if flow & 0x0ff0_0000 != 0 {
            nd_print!(ndo, "class 0x{:02x}, ", (flow & 0x0ff0_0000) >> 20)?;
        }
        if flow & 0x000f_ffff != 0 {
            nd_print!(ndo, "flowlabel 0x{:05x}, ", flow & 0x000f_ffff)?;
        }
        let hlim = get_u8(bp, IP6_HLIM)?;
        let name = tok2str(IPPROTO_VALUES, nh).unwrap_or("unknown");
        nd_print!(
            ndo,
            "hlim {hlim}, next-header {name} ({nh}), payload length {payload_len}) "
        )?;
    }
    if !ttest_len(bp, 0, IP6_HDRLEN as usize) {
        return Ok(End::Trunc);
    }

    // The data ends with the datagram or with the data around it,
    // nd_push_snaplen in the original. nd_change_snaplen below moves the
    // end again, and the packet lets it reach past the received data.
    let packet = Rc::clone(&ndo.packet);
    let mut bp = bp.get(..length.min(len) as usize).unwrap_or(bp);

    let mut cp = 0;
    let mut advance = IP6_HDRLEN;
    let mut total_advance: u32 = 0;
    let mut fragmented = false;
    let mut found_extension_header = false;
    let mut found_jumbo = false;
    let mut found_hbh = false;
    while cp < bp.len() && advance > 0 {
        if len < advance {
            return Ok(End::Trunc);
        }
        cp += advance as usize;
        len -= advance;
        total_advance += advance;

        if cp == IP6_HDRLEN as usize
            && ![IPPROTO_TCP, IPPROTO_UDP, IPPROTO_DCCP, IPPROTO_SCTP].contains(&nh)
        {
            ip6_addresses_print(ndo, bp, ": ")?;
        }

        match nh {
            IPPROTO_HOPOPTS => {
                // The Hop-by-Hop Options header comes right after the IPv6
                // header, RFC 8200.
                if found_hbh {
                    nd_print!(ndo, "[The Hop-by-Hop Options header was already found]")?;
                    nd_print_invalid(ndo)?;
                    return Ok(End::Done);
                }
                if ph != 255 {
                    nd_print!(
                        ndo,
                        "[The Hop-by-Hop Options header don't follow the IPv6 header]"
                    )?;
                    nd_print_invalid(ndo)?;
                    return Ok(End::Done);
                }
                let jumbo = Jumbo {
                    found: &mut found_jumbo,
                    payload_len: &mut payload_len,
                };
                let hbh = hbhopt_process(ndo, after(bp, cp), jumbo)?;
                // The original checks the Jumbo Payload option before the
                // result of the header.
                if payload_len == 0 && !found_jumbo {
                    nd_print!(ndo, "[No valid Jumbo Payload Hop-by-Hop option found]")?;
                    nd_print_invalid(ndo)?;
                    return Ok(End::Done);
                }
                let Some(hbh) = hbh else {
                    return Ok(End::Done);
                };
                advance = hbh;
                found_extension_header = true;
                found_hbh = true;
                nh = get_u8(bp, cp)?;
            }
            IPPROTO_DSTOPTS => {
                let Some(dstopt) = dstopt_process(ndo, after(bp, cp))? else {
                    return Ok(End::Done);
                };
                advance = dstopt;
                found_extension_header = true;
                nh = get_u8(bp, cp)?;
            }
            IPPROTO_FRAGMENT => {
                let Some(frag) = frag6_print(ndo, after(bp, cp), bp, cp)? else {
                    return Ok(End::Done);
                };
                if bp.len() <= cp + frag {
                    return Ok(End::Done);
                }
                advance = frag as u32;
                found_extension_header = true;
                nh = get_u8(bp, cp)?;
                fragmented = true;
            }
            IPPROTO_MOBILITY_OLD | IPPROTO_MOBILITY => {
                // The original stops after the mobility header, whose
                // next header should be IPPROTO_NONE.
                mobility_print(ndo, after(bp, cp))?;
                return Ok(End::Done);
            }
            IPPROTO_ROUTING => {
                // print-ip6.c, ip6_print, checks the byte with ND_TCHECK_1
                // and so ends at its own trunc label.
                if get_u8(bp, cp).is_err() {
                    return Ok(End::Trunc);
                }
                let Some(rt6) = rt6_print(ndo, after(bp, cp))? else {
                    return Ok(End::Done);
                };
                advance = rt6;
                found_extension_header = true;
                nh = get_u8(bp, cp)?;
            }
            _ => {
                // Not an extension header, the payload goes to the
                // printer of its protocol.
                if found_jumbo {
                    // The length of the Jumbo Payload option counts, but
                    // not less than the headers so far.
                    len = payload_len.wrapping_add(IP6_HDRLEN);
                    if len < total_advance {
                        return Ok(End::Trunc);
                    }
                    if len > length {
                        nd_print!(ndo, "[header+payload length {len} > length {length}]")?;
                        nd_print_invalid(ndo)?;
                        nd_print!(ndo, " ")?;
                    }
                    bp = change_snaplen(ndo, &packet, bp, len);
                    len -= total_advance;
                } else if payload_len == 0 {
                    // No payload, so an extension header cannot fit.
                    if found_extension_header {
                        return Ok(End::Trunc);
                    }
                    len = IP6_HDRLEN;
                    bp = change_snaplen(ndo, &packet, bp, len);
                    len -= total_advance;
                }
                let hlim = get_u8(bp, IP6_HLIM)?;
                ip_demux_print(ndo, after(bp, cp), len, 6, fragmented, hlim, nh, bp)?;
                return Ok(End::Done);
            }
        }
        ph = nh;
        // The printers of the extension headers set their own names.
        ndo.protocol = "ip6";
    }
    Ok(End::Done)
}

/// `current` with its end moved to `newlen` bytes from its start. The end
/// may move past the received data up to the end before the cut under
/// the one of this datagram. Without such a cut it may only come closer.
/// `packet` is the packet of `ndo`. netdissect.c, nd_change_snaplen.
fn change_snaplen<'a>(
    ndo: &Netdissect,
    packet: &'a [u8],
    current: &'a [u8],
    newlen: u32,
) -> &'a [u8] {
    let Ok(newlen) = usize::try_from(newlen) else {
        return current;
    };
    let previous = ndo
        .snapends
        .len()
        .checked_sub(2)
        .and_then(|under| ndo.snapends.get(under).copied());
    let closer = || current.get(..newlen).unwrap_or(current);
    match previous {
        None => closer(),
        Some(end) => match end.zip(ndo.packet_offset(current)) {
            Some((end, start)) => end
                .checked_sub(start)
                .filter(|&remaining| newlen <= remaining)
                .and_then(|_| packet.get(start..start + newlen))
                .unwrap_or(current),
            // A buffer of its own, such as the unescaped frame of ppp_hdlc.
            // The end before the cut is at or past the end of `current`, so
            // the end may still come closer.
            None => closer(),
        },
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, read};

    const SRC: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const DST: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const ADDRS: &str = "2001:db8::1 > 2001:db8::2";

    /// An IPv6 header with the next header `nh` and the payload length
    /// `plen`, from 2001:db8::1 to 2001:db8::2 with the hop limit 64.
    fn header(nh: u8, plen: u16) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0];
        h.extend_from_slice(&plen.to_be_bytes());
        h.extend_from_slice(&[nh, 64]);
        h.extend_from_slice(&SRC);
        h.extend_from_slice(&DST);
        h
    }

    /// The Internet checksum of the bytes, computed here apart from
    /// in_cksum, RFC 1071.
    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|pair| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0)))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// `segment` behind an IPv6 header, with its checksum at `sum_at`.
    fn with_checksum(nh: u8, mut segment: Vec<u8>, sum_at: usize) -> (Vec<u8>, u16) {
        let len = segment.len() as u32;
        let pseudo = [&SRC[..], &DST, &len.to_be_bytes(), &[0, 0, 0, nh], &segment].concat();
        let sum = checksum(&pseudo);
        segment[sum_at..sum_at + 2].copy_from_slice(&sum.to_be_bytes());
        let mut packet = header(nh, len as u16);
        packet.extend_from_slice(&segment);
        (packet, sum)
    }

    /// A UDP datagram from port 1000 to 2000 with a correct checksum.
    fn udp(payload: &[u8]) -> (Vec<u8>, u16) {
        let len = 8 + payload.len() as u16;
        let mut u = [
            1000u16.to_be_bytes(),
            2000u16.to_be_bytes(),
            len.to_be_bytes(),
            [0, 0],
        ]
        .concat();
        u.extend_from_slice(payload);
        with_checksum(IPPROTO_UDP, u, 6)
    }

    /// The output, whether the printer stopped and the protocol it names.
    fn print(
        bp: &[u8],
        length: u32,
        options: impl Fn(&mut Netdissect),
    ) -> (String, bool, &'static str) {
        let mut out = Vec::new();
        let (stopped, protocol);
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            options(&mut ndo);
            let result = ip6_print(&mut ndo, bp, length);
            assert!(!matches!(result, Err(Stop::Write(_))));
            stopped = result.is_err();
            protocol = ndo.protocol;
        }
        (String::from_utf8(out).expect("text"), stopped, protocol)
    }

    fn plain(bp: &[u8]) -> String {
        let (text, stopped, _) = print(bp, bp.len() as u32, |_| {});
        assert!(!stopped);
        text
    }

    fn verbose(bp: &[u8]) -> String {
        let (text, stopped, _) = print(bp, bp.len() as u32, |ndo| ndo.vflag = 1);
        assert!(!stopped);
        text
    }

    #[test]
    fn the_header_is_printed_with_v() {
        let mut h = header(IPPROTO_NONE, 0);
        assert_eq!(plain(&h), format!("IP6 {ADDRS}: no next header"));
        // Traffic class 0xc0 and flow label 0xb2100.
        h[..4].copy_from_slice(&[0x6c, 0x0b, 0x21, 0x00]);
        h[4..6].copy_from_slice(&4u16.to_be_bytes());
        h.extend_from_slice(&[0; 4]);
        assert_eq!(
            verbose(&h),
            format!(
                "IP6 (class 0xc0, flowlabel 0xb2100, hlim 64, next-header unknown (59), \
                 payload length 4) {ADDRS}: no next header"
            )
        );
        let (text, _, _) = print(&h, 44, |ndo| ndo.eflag = 1);
        assert_eq!(text, format!("{ADDRS}: no next header"));
    }

    #[test]
    fn bad_lengths_and_versions_are_invalid() {
        let h = header(IPPROTO_NONE, 0);
        let (text, _, _) = print(&h, 39, |_| {});
        assert_eq!(text, "IP6  [length 39 < 40] (invalid)");
        let mut v4 = h.clone();
        v4[0] = 0x45;
        assert_eq!(plain(&v4), "IP6  [version 4 != 6] (invalid)");
        let long = header(IPPROTO_NONE, 100);
        assert_eq!(
            plain(&long),
            format!(
                "IP6 [header+payload length 140 > length 40] (invalid) {ADDRS}: no next header"
            )
        );
    }

    #[test]
    fn a_routing_header_cut_at_its_start_is_truncated_by_ip6() {
        // ND_TCHECK_1 in ip6_print jumps to its own trunc label, so the
        // printer returns normally and the dumps keep the link header.
        let h = header(IPPROTO_ROUTING, 8);
        let (text, stopped, _) = print(&h, 48, |_| {});
        assert_eq!(
            (text.as_str(), stopped),
            (format!("IP6 {ADDRS}:  [|ip6]").as_str(), false)
        );
    }

    #[test]
    fn a_cut_header_is_truncated() {
        let h = header(IPPROTO_NONE, 0);
        let (text, stopped, _) = print(&h[..30], 40, |_| {});
        assert_eq!((text.as_str(), stopped), ("IP6  [|ip6]", false));
        // The fields that -v prints are read before the check.
        let (text, stopped, _) = print(&h[..8], 40, |ndo| ndo.vflag = 1);
        assert_eq!(
            (text.as_str(), stopped),
            (
                "IP6 (hlim 64, next-header unknown (59), payload length 0)  [|ip6]",
                false
            )
        );
        // The next header is read even without -v.
        let (text, stopped, protocol) = print(&h[..6], 40, |_| {});
        assert_eq!((text.as_str(), stopped, protocol), ("IP6 ", true, "ip6"));
    }

    #[test]
    fn the_payload_goes_to_the_printer_of_its_protocol() {
        let mut h = header(IPPROTO_ICMPV6, 8);
        h.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 2]);
        assert_eq!(
            plain(&h),
            format!("IP6 {ADDRS}: ICMP6, echo request, id 1, seq 2, length 8")
        );
        // Padding after the payload does not count.
        let (mut padded, _) = udp(&[1, 2, 3, 4]);
        padded.extend_from_slice(&[0; 6]);
        assert_eq!(
            plain(&padded),
            "IP6 2001:db8::1.1000 > 2001:db8::2.2000: UDP, length 4"
        );
    }

    #[test]
    fn udp_checksums_are_checked_from_v_on() {
        let (packet, _) = udp(&[1, 2, 3, 4]);
        let ports = "2001:db8::1.1000 > 2001:db8::2.2000: ";
        assert_eq!(plain(&packet), format!("IP6 {ports}UDP, length 4"));
        assert_eq!(
            verbose(&packet),
            format!(
                "IP6 (hlim 64, next-header UDP (17), payload length 12) \
                 {ports}[udp sum ok] UDP, length 4"
            )
        );
        let (mut bad, good) = udp(&[1, 2, 3, 4]);
        bad[46..48].copy_from_slice(&[0, 0]);
        assert_eq!(
            verbose(&bad),
            format!(
                "IP6 (hlim 64, next-header UDP (17), payload length 12) \
                 {ports}[bad udp cksum 0x0000 -> 0x{good:04x}!] UDP, length 4"
            )
        );
        // A cut payload is not checked.
        let (text, _, _) = print(&packet[..50], 52, |ndo| ndo.vflag = 1);
        assert!(text.ends_with(&format!("{ports}UDP, length 4")), "{text}");
    }

    #[test]
    fn tcp_checksums_and_addresses_use_ipv6() {
        // SYN with sequence number 7, window 512 and a header of 20 bytes.
        let mut segment = [1000u16.to_be_bytes(), 2000u16.to_be_bytes()].concat();
        segment.extend_from_slice(&[0, 0, 0, 7, 0, 0, 0, 0, 0x50, 0x02, 0x02, 0x00, 0, 0, 0, 0]);
        let (packet, good) = with_checksum(IPPROTO_TCP, segment, 16);
        assert_eq!(
            verbose(&packet),
            format!(
                "IP6 (hlim 64, next-header TCP (6), payload length 20) \
                 2001:db8::1.1000 > 2001:db8::2.2000: \
                 Flags [S], cksum 0x{good:04x} (correct), seq 7, win 512, length 0"
            )
        );
    }

    #[test]
    fn fragments_are_printed() {
        // The first fragment of a UDP datagram, identification 0x12345678.
        let (datagram, _) = udp(&[]);
        let mut first = header(IPPROTO_FRAGMENT, 16);
        first.extend_from_slice(&[IPPROTO_UDP, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]);
        first.extend_from_slice(&datagram[40..]);
        // The UDP header follows another header, so it shows only ports.
        assert_eq!(
            plain(&first),
            format!("IP6 {ADDRS}: frag (0|8) 1000 > 2000: UDP, length 0")
        );
        assert_eq!(
            verbose(&first),
            format!(
                "IP6 (hlim 64, next-header Fragment (44), payload length 16) \
                 {ADDRS}: frag (0x12345678:0|8) 1000 > 2000: UDP, length 0"
            )
        );
        // A later fragment has no header to print.
        let mut later = first.clone();
        later[42..44].copy_from_slice(&[0, 8]);
        assert_eq!(plain(&later), format!("IP6 {ADDRS}: frag (8|8)"));
        // A first fragment without data after its header ends there.
        let (text, _, _) = print(&first[..48], 56, |_| {});
        assert_eq!(text, format!("IP6 {ADDRS}: frag (0|8) "));
    }

    #[test]
    fn damaged_fragments_are_reported() {
        let mut frag = header(IPPROTO_FRAGMENT, 0);
        frag.extend_from_slice(&[IPPROTO_UDP, 0, 0x05, 0, 0, 0, 0, 0]);
        assert_eq!(
            plain(&frag),
            format!("IP6 {ADDRS}: frag (1280|[length < 0] (invalid))")
        );
        // Payload length 0 leaves no room for an extension header.
        frag[42..44].copy_from_slice(&[0, 0]);
        frag.extend_from_slice(&[0; 8]);
        assert_eq!(
            plain(&frag),
            format!("IP6 {ADDRS}: frag (0|[length < 0] (invalid))  [|ip6]")
        );
        // A cut fragment header stops the printer.
        let (text, stopped, protocol) = print(&frag[..43], 56, |_| {});
        assert_eq!(
            (text, stopped, protocol),
            (format!("IP6 {ADDRS}: frag ("), true, "frag6")
        );
    }

    #[test]
    fn hop_by_hop_options_come_first() {
        let mut packet = header(IPPROTO_FRAGMENT, 16);
        packet.extend_from_slice(&[IPPROTO_HOPOPTS, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&[0; 8]);
        assert_eq!(
            plain(&packet),
            format!(
                "IP6 {ADDRS}: frag (0|8) \
                 [The Hop-by-Hop Options header don't follow the IPv6 header] (invalid)"
            )
        );
    }

    #[test]
    fn the_final_destination_follows_a_routing_header() {
        let other = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        // A destination options header of 8 bytes, then a type 0 routing
        // header with two addresses.
        let mut h = header(IPPROTO_DSTOPTS, 0);
        h.extend_from_slice(&[IPPROTO_ROUTING, 0, 1, 4, 0, 0, 0, 0]);
        h.extend_from_slice(&[IPPROTO_UDP, 4, 0, 2, 0, 0, 0, 0]);
        h.extend_from_slice(&SRC);
        h.extend_from_slice(&other);
        assert_eq!(ip6_finddst(&h), Ok(other));
        // A cut address leaves the last good one.
        assert_eq!(ip6_finddst(&h[..h.len() - 1]), Ok(SRC));
        // An odd length leaves the destination of the IPv6 header.
        h[49] = 5;
        assert_eq!(ip6_finddst(&h), Ok(DST));
        // A type 4 header names the final destination first.
        h[49] = 4;
        h[50] = 4;
        assert_eq!(ip6_finddst(&h), Ok(SRC));
        // Without a routing header the destination stays.
        h[40] = IPPROTO_UDP;
        assert_eq!(ip6_finddst(&h), Ok(DST));
        // The header after the IPv6 header is cut.
        assert_eq!(ip6_finddst(&h[..40]), Err(Truncated));
    }

    #[test]
    fn constants_match_the_header_of_the_original() {
        let header = read("ip6.h");
        let defines = c_defines(&header);
        for (name, value) in [
            ("IPV6_RTHDR_TYPE_0", IPV6_RTHDR_TYPE_0),
            ("IPV6_RTHDR_TYPE_2", IPV6_RTHDR_TYPE_2),
            ("IPV6_RTHDR_TYPE_4", IPV6_RTHDR_TYPE_4),
        ] {
            assert_eq!(defines.get(name), Some(&u64::from(value)), "{name}");
        }
        let mask = u64::from(crate::print_frag6::IP6F_OFF_MASK);
        assert_eq!(defines.get("IP6F_OFF_MASK"), Some(&mask));
    }

    /// A jumbogram inside a shorter datagram may reach past the end of the
    /// outer datagram up to the end of the captured data, which the outer
    /// cut saved. nd_change_snaplen takes the end before the cut under the
    /// one of the inner datagram. The UDP checksum is checked only when the
    /// whole datagram is there, print-udp.c, udp_print.
    #[test]
    fn a_nested_jumbogram_reaches_past_the_outer_datagram() {
        let payload = vec![0x5a; 65520];
        let (udp_packet, _) = udp(&payload);
        let segment = &udp_packet[40..];
        let jumbo_len = (8 + segment.len()) as u32;
        assert_eq!(jumbo_len, 65536);
        let mut inner = header(0, 0);
        inner.extend_from_slice(&[IPPROTO_UDP, 0, 0xc2, 4]);
        inner.extend_from_slice(&jumbo_len.to_be_bytes());
        inner.extend_from_slice(segment);
        let mut outer = header(41, 100);
        outer.extend_from_slice(&inner);

        let print_packet = |bytes: &[u8]| {
            let mut out = Vec::new();
            {
                let mut ndo = Netdissect::new(&mut out);
                ndo.nflag = 1;
                ndo.vflag = 1;
                ndo.packet = Rc::from(bytes);
                let packet = Rc::clone(&ndo.packet);
                let result = ip6_print(&mut ndo, &packet, bytes.len() as u32);
                assert!(result.is_ok());
                assert!(ndo.snapends.is_empty());
            }
            String::from_utf8(out).expect("text")
        };
        let whole = print_packet(&outer);
        assert!(whole.contains("[header+payload length 65576 > length 100] (invalid) "));
        assert!(whole.ends_with("1000 > 2000: [udp sum ok] UDP, length 65520"));
        // One byte short of the jumbogram, the end stays with the outer
        // datagram and the checksum is not checked.
        let cut = print_packet(&outer[..outer.len() - 1]);
        assert!(cut.ends_with("1000 > 2000: UDP, length 65520"), "{cut}");
    }
}

/// Proofs for the Kani model checker.
#[cfg(kani)]
mod proofs {
    use super::*;

    const MAX: usize = 72;

    /// The destination in a routing header is always inside the data.
    #[kani::proof]
    #[kani::unwind(6)]
    fn routing_dst_stays_inside() {
        let buf: [u8; MAX] = kani::any();
        let len = kani::any_where(|&len: &usize| len <= MAX);
        let ip6 = buf.get(..len).unwrap_or_default();
        if let Some(p) = routing_dst(ip6, kani::any()) {
            assert!(p + IP6_ADDR_LEN <= len);
        }
    }

    /// The walk over the extension headers never panics.
    #[kani::proof]
    #[kani::unwind(12)]
    fn ip6_finddst_never_panics() {
        let buf: [u8; MAX] = kani::any();
        let len = kani::any_where(|&len: &usize| len <= MAX);
        let _ = ip6_finddst(buf.get(..len).unwrap_or_default());
    }
}
