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

//! The payload of an IPv4 or IPv6 datagram by its protocol, after
//! print-ip-demux.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_u8};
use crate::ipproto::*;
use crate::netdissect::{Netdissect, PacketType, PrintResult, nd_print};
use crate::print_ah::ah_print;
use crate::print_carp::carp_print;
use crate::print_dccp::dccp_print;
use crate::print_egp::egp_print;
use crate::print_eigrp::eigrp_print;
use crate::print_esp::esp_print;
use crate::print_ether::ether_print;
use crate::print_gre::gre_print;
use crate::print_icmp::icmp_print;
use crate::print_icmp6::icmp6_print;
use crate::print_igmp::igmp_print;
use crate::print_igrp::igrp_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ipcomp::ipcomp_print;
use crate::print_mobile::mobile_print;
use crate::print_ospf::ospf_print;
use crate::print_ospf6::ospf6_print;
use crate::print_pgm::pgm_print;
use crate::print_pim::pim_print;
use crate::print_rsvp::rsvp_print;
use crate::print_sctp::sctp_print;
use crate::print_tcp::tcp_print;
use crate::print_udp::udp_print;
use crate::print_vrrp::vrrp_print;
use crate::util_print::{nd_print_invalid, nd_print_trunc, tok2str};

/// Prints that the protocol `nh` needs the other IP version.
fn requires(ndo: &mut Netdissect, nh: u8, version: &str) -> PrintResult {
    let name = tok2str(IPPROTO_VALUES, nh).unwrap_or("unknown");
    nd_print!(ndo, "[{name} requires {version}]")?;
    nd_print_invalid(ndo)
}

/// Prints the payload `bp` of a datagram of IP version `ver`. `iph` is the
/// IP header, `fragmented` tells whether more fragments follow and
/// `ttl_hl` is the TTL or the hop limit. print-ip-demux.c, ip_demux_print.
#[allow(
    clippy::too_many_arguments,
    reason = "the arguments of ip_demux_print in the original"
)]
pub fn ip_demux_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    ver: u32,
    fragmented: bool,
    ttl_hl: u8,
    nh: u8,
    iph: &[u8],
) -> PrintResult {
    let (mut bp, mut length, mut nh) = (bp, length, nh);
    // The header after AH is printed next, the jump back to `again` in
    // the original. The length is unsigned there and wraps.
    while nh == IPPROTO_AH {
        if bp.is_empty() {
            ndo.protocol = "ah";
            return nd_print_trunc(ndo);
        }
        nh = get_u8(bp, 0)?;
        let advance = ah_print(ndo, bp)?;
        bp = after(bp, advance as usize);
        length = length.wrapping_sub(advance);
    }
    match nh {
        IPPROTO_ESP => esp_print(ndo, bp, length, iph, ver, fragmented, ttl_hl),
        IPPROTO_IPCOMP => ipcomp_print(ndo, bp),
        IPPROTO_SCTP => sctp_print(ndo, bp, iph, length),
        IPPROTO_DCCP => dccp_print(ndo, bp, iph, length),
        IPPROTO_TCP => tcp_print(ndo, bp, length, iph, fragmented),
        IPPROTO_UDP => udp_print(ndo, bp, length, iph, fragmented, ttl_hl),
        IPPROTO_ICMP if ver == 4 => icmp_print(ndo, bp, length, fragmented),
        IPPROTO_ICMP => requires(ndo, nh, "IPv4"),
        IPPROTO_ICMPV6 if ver == 6 => icmp6_print(ndo, bp, length, iph, fragmented),
        IPPROTO_ICMPV6 => requires(ndo, nh, "IPv6"),
        // Cisco uses the number of any private interior gateway protocol
        // for IGRP.
        IPPROTO_PIGP => igrp_print(ndo, bp, length),
        IPPROTO_EIGRP => eigrp_print(ndo, bp, length),
        IPPROTO_ND => nd_print!(ndo, " nd {length}"),
        IPPROTO_EGP => egp_print(ndo, bp, length),
        IPPROTO_OSPF if ver == 6 => ospf6_print(ndo, bp, length),
        IPPROTO_OSPF => ospf_print(ndo, bp, length),
        IPPROTO_IGMP if ver == 4 => igmp_print(ndo, bp, length),
        IPPROTO_IGMP => requires(ndo, nh, "IPv4"),
        IPPROTO_IPV4 => ip_print(ndo, bp, length),
        IPPROTO_IPV6 => ip6_print(ndo, bp, length),
        IPPROTO_RSVP => rsvp_print(ndo, bp, length),
        IPPROTO_GRE => gre_print(ndo, bp, length),
        IPPROTO_MOBILE => mobile_print(ndo, bp, length),
        IPPROTO_PIM => pim_print(ndo, bp, length, iph),
        IPPROTO_VRRP if ndo.packettype == Some(PacketType::Carp) => {
            carp_print(ndo, bp, length, ttl_hl)
        }
        IPPROTO_VRRP => vrrp_print(ndo, bp, length, iph, ttl_hl, ver),
        IPPROTO_PGM => pgm_print(ndo, bp, length, iph),
        IPPROTO_ETHERNET if ver == 6 => {
            let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
            ether_print(ndo, bp, length, caplen).map(|_| ())
        }
        IPPROTO_ETHERNET => requires(ndo, nh, "IPv6"),
        IPPROTO_NONE => nd_print!(ndo, "no next header"),
        _ => {
            match netdb_protoname(nh) {
                Some(name) if ndo.nflag == 0 => nd_print!(ndo, " {name}")?,
                _ => nd_print!(ndo, " ip-proto-{nh}")?,
            }
            nd_print!(ndo, " {length}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demux(bp: &[u8], ver: u32, nh: u8) -> String {
        demux_n(bp, ver, nh, 1)
    }

    fn demux_n(bp: &[u8], ver: u32, nh: u8, nflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = nflag;
            ip_demux_print(&mut ndo, bp, 7, ver, false, 64, nh, &[]).expect("printed");
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn protocols_without_a_printer_show_their_number_and_length() {
        assert_eq!(demux(&[], 4, 200), " ip-proto-200 7");
        assert_eq!(demux(&[], 4, IPPROTO_ND), " nd 7");
        assert_eq!(demux(&[], 6, IPPROTO_NONE), "no next header");
    }

    #[test]
    fn without_n_protocols_show_their_names_from_the_table() {
        // ipproto.c, netdb_protocol_names. 252 is unassigned.
        assert_eq!(demux_n(&[], 4, 7, 0), " cbt 7");
        assert_eq!(demux_n(&[], 4, 252, 0), " ip-proto-252 7");
    }

    #[test]
    fn protocols_of_the_other_version_are_invalid() {
        assert_eq!(
            demux(&[], 6, IPPROTO_ICMP),
            "[ICMP requires IPv4] (invalid)"
        );
        assert_eq!(
            demux(&[], 6, IPPROTO_IGMP),
            "[IGMP requires IPv4] (invalid)"
        );
        assert_eq!(
            demux(&[], 4, IPPROTO_ICMPV6),
            "[ICMPv6 requires IPv6] (invalid)"
        );
        assert_eq!(
            demux(&[], 4, IPPROTO_ETHERNET),
            "[Ethernet requires IPv6] (invalid)"
        );
    }

    #[test]
    fn an_empty_authentication_header_is_truncated() {
        assert_eq!(demux(&[], 4, IPPROTO_AH), " [|ah]");
    }

    #[test]
    fn the_header_after_authentication_headers_is_printed() {
        // Two headers of 12 bytes, then protocol 200. The headers are
        // longer than the length of 7, which wraps.
        let mut bp = vec![IPPROTO_AH, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
        bp.extend_from_slice(&[200, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4]);
        assert_eq!(
            demux(&bp, 4, IPPROTO_AH),
            "AH(spi=0x00000001,seq=0x2,icv=0x): AH(spi=0x00000003,seq=0x4,icv=0x):  ip-proto-200 4294967279"
        );
    }
}
