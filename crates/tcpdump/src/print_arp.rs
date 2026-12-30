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

//! ARP and RARP, also over ATM (RFC 2225), after print-arp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{LinkAddr, get_ipaddr_string, get_linkaddr_string};
use crate::ethertype::{ETHERTYPE_IP, ETHERTYPE_TRAIL};
use crate::extract::{get_be_u16, get_bytes, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print::nd_default_print;
use crate::print_ether::ETHERTYPE_VALUES;
use crate::util_print::tok2str;

/// Hardware types of `ar_hrd`.
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_IEEE802: u16 = 6;
pub const ARPHRD_ARCNET: u16 = 7;
pub const ARPHRD_FRELAY: u16 = 15;
pub const ARPHRD_ATM2225: u16 = 19;
pub const ARPHRD_STRIP: u16 = 23;
pub const ARPHRD_IEEE1394: u16 = 24;
pub const ARPHRD_INFINIBAND: u16 = 32;

/// Operations of `ar_op`.
pub const ARPOP_REQUEST: u16 = 1;
pub const ARPOP_REPLY: u16 = 2;
pub const ARPOP_REVREQUEST: u16 = 3;
pub const ARPOP_REVREPLY: u16 = 4;
pub const ARPOP_INVREQUEST: u16 = 8;
pub const ARPOP_INVREPLY: u16 = 9;
pub const ARPOP_NAK: u16 = 10;

/// The fixed part of an ARP packet before the addresses.
pub const ARP_HDRLEN: usize = 8;

/// The E.164 flag and the length in the type and length bytes of ATM ARP.
#[cfg(test)]
pub const ATMARP_IS_E164: u8 = 0x40;
pub const ATMARP_LEN_MASK: u8 = 0x3F;

/// The fixed part of an ATM ARP packet, `sizeof(struct atmarp_pkthdr)`.
const ATMARP_HDRLEN: usize = 12;

/// print-arp.c, arpop_values.
pub const ARPOP_VALUES: &[(u16, &str)] = &[
    (ARPOP_REQUEST, "Request"),
    (ARPOP_REPLY, "Reply"),
    (ARPOP_REVREQUEST, "Reverse Request"),
    (ARPOP_REVREPLY, "Reverse Reply"),
    (ARPOP_INVREQUEST, "Inverse Request"),
    (ARPOP_INVREPLY, "Inverse Reply"),
    (ARPOP_NAK, "NACK Reply"),
];

/// print-arp.c, arphrd_values.
pub const ARPHRD_VALUES: &[(u16, &str)] = &[
    (ARPHRD_ETHER, "Ethernet"),
    (ARPHRD_IEEE802, "TokenRing"),
    (ARPHRD_ARCNET, "ArcNet"),
    (ARPHRD_FRELAY, "FrameRelay"),
    (ARPHRD_STRIP, "Strip"),
    (ARPHRD_IEEE1394, "IEEE 1394"),
    (ARPHRD_ATM2225, "ATM"),
    (ARPHRD_INFINIBAND, "InfiniBand"),
];

fn hardware_name(hrd: u16) -> String {
    tok2str(ARPHRD_VALUES, hrd).map_or_else(|| format!("Unknown Hardware ({hrd})"), String::from)
}

fn protocol_name(pro: u16) -> String {
    tok2str(ETHERTYPE_VALUES, pro)
        .map_or_else(|| format!("Unknown Protocol (0x{pro:04x})"), String::from)
}

/// Prints the operation, after a comma with -v.
fn op_print(ndo: &mut Netdissect, op: u16) -> PrintResult {
    let sep = if ndo.vflag != 0 { ", " } else { "" };
    let name = tok2str(ARPOP_VALUES, op).map_or_else(|| format!("Unknown ({op})"), String::from);
    nd_print!(ndo, "{sep}{name} ")
}

/// Prints the IPv4 address of `len` bytes at `offset`, or why it is not
/// one. The original has a copy of this for each of the four addresses,
/// which differ only in `wrong_len`. print-arp.c, tpaddr_print_ip,
/// spaddr_print_ip, atmarp_tpaddr_print and atmarp_spaddr_print.
fn paddr_print(
    ndo: &mut Netdissect,
    p: &[u8],
    offset: usize,
    len: usize,
    pro: u16,
    wrong_len: &str,
) -> PrintResult {
    if pro != ETHERTYPE_IP && pro != ETHERTYPE_TRAIL {
        nd_print!(ndo, "<wrong proto type>")
    } else if len != 4 {
        nd_print!(ndo, "{wrong_len}")
    } else {
        let addr = get_ipaddr_string(ndo, p, offset)?;
        nd_print!(ndo, "{addr}")
    }
}

/// Prints an ATM number and its subaddress. print-arp.c, atmarp_addr_print.
fn atmarp_addr_print(
    ndo: &mut Netdissect,
    p: &[u8],
    (ha, ha_len): (usize, usize),
    (srca, srca_len): (usize, usize),
) -> PrintResult {
    if ha_len == 0 {
        return nd_print!(ndo, "<No address>");
    }
    let addr = get_linkaddr_string(ndo, p, ha, LinkAddr::Atm, ha_len)?;
    nd_print!(ndo, "{addr}")?;
    if srca_len != 0 {
        let addr = get_linkaddr_string(ndo, p, srca, LinkAddr::Atm, srca_len)?;
        nd_print!(ndo, ",{addr}")?;
    }
    Ok(())
}

/// Prints ATM ARP of RFC 2225. print-arp.c, atmarp_print.
fn atmarp_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> PrintResult {
    tcheck_len_longjmp(p, 0, ATMARP_HDRLEN)?;
    let hrd = get_be_u16(p, 0)?;
    let pro = get_be_u16(p, 2)?;
    let op = get_be_u16(p, 6)?;
    let masked = |offset| get_u8(p, offset).map(|len| usize::from(len & ATMARP_LEN_MASK));
    let sha_len = masked(4)?;
    let ssa_len = masked(5)?;
    let spa_len = usize::from(get_u8(p, 8)?);
    let tha_len = masked(9)?;
    let tsa_len = masked(10)?;
    let tpa_len = usize::from(get_u8(p, 11)?);
    let sha = (ATMARP_HDRLEN, sha_len);
    let ssa = (sha.0 + sha_len, ssa_len);
    let spa = ssa.0 + ssa_len;
    let tha = (spa + spa_len, tha_len);
    let tsa = (tha.0 + tha_len, tsa_len);
    let tpa = tsa.0 + tsa_len;
    tcheck_len_longjmp(p, tpa, tpa_len)?;

    if ndo.eflag == 0 {
        nd_print!(ndo, "ARP, ")?;
    }
    let is_ip = pro == ETHERTYPE_IP || pro == ETHERTYPE_TRAIL;
    if !is_ip || spa_len != 4 || tpa_len != 4 || ndo.vflag != 0 {
        nd_print!(
            ndo,
            "{}, {} (len {spa_len}/{tpa_len})",
            hardware_name(hrd),
            protocol_name(pro)
        )?;
        if ndo.vflag == 0 {
            return nd_print!(ndo, ", length {length}");
        }
    }
    op_print(ndo, op)?;
    match op {
        ARPOP_REQUEST => {
            nd_print!(ndo, "who-has ")?;
            paddr_print(ndo, p, tpa, tpa_len, pro, "<wrong tplen>")?;
            if tha_len != 0 {
                nd_print!(ndo, " (")?;
                atmarp_addr_print(ndo, p, tha, tsa)?;
                nd_print!(ndo, ")")?;
            }
            nd_print!(ndo, " tell ")?;
            paddr_print(ndo, p, spa, spa_len, pro, "<wrong splen>")?;
        }
        ARPOP_REPLY => {
            paddr_print(ndo, p, spa, spa_len, pro, "<wrong splen>")?;
            nd_print!(ndo, " is-at ")?;
            atmarp_addr_print(ndo, p, sha, ssa)?;
        }
        ARPOP_INVREQUEST => {
            nd_print!(ndo, "who-is ")?;
            atmarp_addr_print(ndo, p, tha, tsa)?;
            nd_print!(ndo, " tell ")?;
            atmarp_addr_print(ndo, p, sha, ssa)?;
        }
        ARPOP_INVREPLY => {
            atmarp_addr_print(ndo, p, sha, ssa)?;
            nd_print!(ndo, "at ")?;
            paddr_print(ndo, p, spa, spa_len, pro, "<wrong splen>")?;
        }
        ARPOP_NAK => {
            nd_print!(ndo, "for ")?;
            paddr_print(ndo, p, spa, spa_len, pro, "<wrong splen>")?;
        }
        _ => return nd_default_print(ndo, p, caplen),
    }
    nd_print!(ndo, ", length {length}")
}

/// Prints an ARP or RARP packet. print-arp.c, arp_print.
pub fn arp_print(ndo: &mut Netdissect, p: &[u8], length: u32, caplen: u32) -> PrintResult {
    ndo.protocol = "arp";
    tcheck_len_longjmp(p, 0, ARP_HDRLEN)?;
    let hrd = get_be_u16(p, 0)?;
    let pro = get_be_u16(p, 2)?;
    let op = get_be_u16(p, 6)?;
    // Frame Relay ARP looks like the Ethernet one apart from the format of
    // the hardware addresses.
    let linkaddr = match hrd {
        ARPHRD_ATM2225 => return atmarp_print(ndo, p, length, caplen),
        ARPHRD_FRELAY => LinkAddr::Frelay,
        _ => LinkAddr::Ether,
    };
    let hrd_len = usize::from(get_u8(p, 4)?);
    let proto_len = usize::from(get_u8(p, 5)?);
    let sha = ARP_HDRLEN;
    let spa = sha + hrd_len;
    let tha = spa + proto_len;
    let tpa = tha + hrd_len;
    tcheck_len_longjmp(p, tpa, proto_len)?;

    if ndo.eflag == 0 {
        nd_print!(ndo, "ARP, ")?;
    }
    let is_ip = pro == ETHERTYPE_IP || pro == ETHERTYPE_TRAIL;
    if !is_ip || proto_len != 4 || hrd_len == 0 || ndo.vflag != 0 {
        nd_print!(
            ndo,
            "{} (len {hrd_len}), {} (len {proto_len})",
            hardware_name(hrd),
            protocol_name(pro)
        )?;
        if ndo.vflag == 0 {
            return nd_print!(ndo, ", length {length}");
        }
    }
    op_print(ndo, op)?;
    let haddr = |ndo: &Netdissect, offset| get_linkaddr_string(ndo, p, offset, linkaddr, hrd_len);
    match op {
        ARPOP_REQUEST => {
            nd_print!(ndo, "who-has ")?;
            paddr_print(ndo, p, tpa, proto_len, pro, "<wrong len>")?;
            if get_bytes(p, tha, hrd_len)?.iter().any(|&b| b != 0) {
                let addr = haddr(ndo, tha)?;
                nd_print!(ndo, " ({addr})")?;
            }
            nd_print!(ndo, " tell ")?;
            paddr_print(ndo, p, spa, proto_len, pro, "<wrong len>")?;
        }
        ARPOP_REPLY => {
            paddr_print(ndo, p, spa, proto_len, pro, "<wrong len>")?;
            let addr = haddr(ndo, sha)?;
            nd_print!(ndo, " is-at {addr}")?;
        }
        ARPOP_REVREQUEST | ARPOP_INVREQUEST => {
            let (target, sender) = (haddr(ndo, tha)?, haddr(ndo, sha)?);
            nd_print!(ndo, "who-is {target} tell {sender}")?;
        }
        ARPOP_REVREPLY => {
            let addr = haddr(ndo, tha)?;
            nd_print!(ndo, "{addr} at ")?;
            paddr_print(ndo, p, tpa, proto_len, pro, "<wrong len>")?;
        }
        ARPOP_INVREPLY => {
            let addr = haddr(ndo, sha)?;
            nd_print!(ndo, "{addr} at ")?;
            paddr_print(ndo, p, spa, proto_len, pro, "<wrong len>")?;
        }
        _ => return nd_default_print(ndo, p, caplen),
    }
    nd_print!(ndo, ", length {length}")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};
    use crate::util_print::nd_print_trunc;

    /// Prints a packet with -n and the given options.
    fn print(p: &[u8], options: impl Fn(&mut Netdissect)) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        options(&mut ndo);
        let len = p.len() as u32;
        if let Err(Stop::Truncated) = arp_print(&mut ndo, p, len, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// An Ethernet ARP packet for IPv4.
    fn ether_arp(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0, 1, 8, 0, 6, 4];
        p.extend(op.to_be_bytes());
        for part in [&sha[..], &spa, &tha, &tpa] {
            p.extend(part);
        }
        p
    }

    const SHA: [u8; 6] = [0x00, 0x1f, 0x29, 0xda, 0x2d, 0x79];
    const SPA: [u8; 4] = [192, 168, 1, 104];
    const TPA: [u8; 4] = [192, 168, 1, 1];

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-arp.c");
        let defines = c_defines(&source);
        assert_eq!(rust_constants(include_str!("print_arp.rs")), defines);
        assert_eq!(
            values(ARPOP_VALUES),
            c_table_values(&source, "arpop_values", &defines)
        );
        assert_eq!(
            values(ARPHRD_VALUES),
            c_table_values(&source, "arphrd_values", &defines)
        );
    }

    #[test]
    fn requests_name_a_known_target_hardware_address() {
        let p = ether_arp(1, SHA, SPA, [0; 6], TPA);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Request who-has 192.168.1.1 tell 192.168.1.104, length 28"
        );
        // arp-too-long-tha.out, with -e and -v.
        let p = ether_arp(1, SHA, SPA, [0, 0x55, 0, 0, 0, 0], TPA);
        assert_eq!(
            print(&p, |ndo| {
                ndo.eflag = 1;
                ndo.vflag = 1;
            }),
            "Ethernet (len 6), IPv4 (len 4), Request who-has 192.168.1.1 \
             (00:55:00:00:00:00) tell 192.168.1.104, length 28"
        );
    }

    #[test]
    fn replies_and_reverse_operations() {
        let tha = [2, 0, 0, 0, 0, 1];
        let p = ether_arp(2, SHA, SPA, tha, TPA);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Reply 192.168.1.104 is-at 00:1f:29:da:2d:79, length 28"
        );
        let p = ether_arp(3, SHA, SPA, tha, TPA);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Reverse Request who-is 02:00:00:00:00:01 tell 00:1f:29:da:2d:79, length 28"
        );
        let p = ether_arp(4, SHA, SPA, tha, TPA);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Reverse Reply 02:00:00:00:00:01 at 192.168.1.1, length 28"
        );
        let p = ether_arp(9, SHA, SPA, tha, TPA);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Inverse Reply 00:1f:29:da:2d:79 at 192.168.1.104, length 28"
        );
    }

    #[test]
    fn odd_headers_are_described() {
        // Without -v the description ends the line.
        let mut p = ether_arp(1, SHA, SPA, [0; 6], TPA);
        p[2..4].copy_from_slice(&[0x86, 0xdd]);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Ethernet (len 6), IPv6 (len 4), length 28"
        );
        // arp-oobr.out has this line with -v.
        let p = [0, 9, 0x1b, 0x00, 0, 2, 0, 4, 1, 2, 3, 4];
        assert_eq!(
            print(&p, |ndo| ndo.vflag = 1),
            "ARP, Unknown Hardware (9) (len 0), Unknown Protocol (0x1b00) (len 2), \
             Reverse Reply <empty> at <wrong proto type>, length 12"
        );
        let mut p = ether_arp(2, SHA, SPA, [0; 6], TPA);
        p[5] = 3;
        p.truncate(26);
        assert_eq!(
            print(&p, |ndo| ndo.vflag = 1),
            "ARP, Ethernet (len 6), IPv4 (len 3), Reply <wrong len> is-at \
             00:1f:29:da:2d:79, length 26"
        );
    }

    #[test]
    fn unknown_operations_are_dumped() {
        let p = ether_arp(7, SHA, SPA, [0; 6], TPA);
        let out = print(&p, |_| {});
        assert!(out.starts_with("ARP, Unknown (7) \n\t0x0000:  0001 0800 0604 0007"));
        assert!(!out.contains("length 28"));
    }

    #[test]
    fn short_packets_are_cut() {
        let p = ether_arp(1, SHA, SPA, [0; 6], TPA);
        assert_eq!(print(&p[..7], |_| {}), " [|arp]");
        // The whole packet is checked before anything is printed.
        assert_eq!(print(&p[..27], |_| {}), " [|arp]");
    }

    #[test]
    fn frame_relay_addresses_are_dlcis() {
        let mut p = ether_arp(2, SHA, SPA, [0; 6], TPA);
        p[1] = ARPHRD_FRELAY as u8;
        p[4] = 2;
        p.drain(10..14);
        p.drain(16..20);
        // The address 0x001f has the DLCI 1 and ends with its EA bit.
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Reply 192.168.1.104 is-at DLCI 1, length 20"
        );
        p[8] = 0x01;
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Reply 192.168.1.104 is-at <Invalid DLCI>, length 20"
        );
    }

    /// An ATM ARP packet with the given operation and addresses.
    fn atm_arp(op: u16, sha: &[u8], ssa: &[u8], spa: &[u8], tha: &[u8], tpa: &[u8]) -> Vec<u8> {
        let len = |a: &[u8]| a.len() as u8;
        let mut p = vec![0, 19, 8, 0, len(sha) | ATMARP_IS_E164, len(ssa)];
        p.extend(op.to_be_bytes());
        p.extend([len(spa), len(tha), 0, len(tpa)]);
        for part in [sha, ssa, spa, tha, tpa] {
            p.extend(part);
        }
        p
    }

    #[test]
    fn atm_arp_prints_numbers_and_subaddresses() {
        let p = atm_arp(1, &[0x47, 1], &[], &[10, 0, 0, 1], &[0xab], &[10, 0, 0, 2]);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Request who-has 10.0.0.2 (ab) tell 10.0.0.1, length 23"
        );
        let p = atm_arp(2, &[0x47, 1], &[5], &[10, 0, 0, 1], &[], &[10, 0, 0, 2]);
        assert_eq!(
            print(&p, |ndo| ndo.vflag = 1),
            "ARP, ATM, IPv4 (len 4/4), Reply 10.0.0.1 is-at 47:01,05, length 23"
        );
        let p = atm_arp(8, &[], &[], &[10, 0, 0, 1], &[], &[10, 0, 0, 2]);
        assert_eq!(
            print(&p, |_| {}),
            "ARP, Inverse Request who-is <No address> tell <No address>, length 20"
        );
        let p = atm_arp(10, &[1], &[], &[10, 0, 0, 1], &[], &[10, 0]);
        assert_eq!(
            print(&p, |ndo| ndo.vflag = 1),
            "ARP, ATM, IPv4 (len 4/2), NACK Reply for 10.0.0.1, length 19"
        );
        assert_eq!(print(&p[..18], |_| {}), " [|arp]");
    }
}
