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
//
// From: NetBSD: print-arcnet.c,v 1.2 2000/04/24 13:02:28 itojun Exp

//! ARCNET link layer. print-arcnet.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_arp::arp_print;
use crate::print_atalk::atalk_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ipx::ipx_print;
use crate::util_print::tok2str;

const ARC_HDRLEN: u32 = 3;
const ARC_HDRNEWLEN: u32 = 6;
const ARC_HDRNEWLEN_EXC: u32 = 10;

// RFC 1051.
const ARCTYPE_IP_OLD: u8 = 240;
const ARCTYPE_ARP_OLD: u8 = 241;

// RFC 1201.
const ARCTYPE_IP: u8 = 212;
const ARCTYPE_ARP: u8 = 213;
const ARCTYPE_REVARP: u8 = 214;
const ARCTYPE_ATALK: u8 = 221;
const ARCTYPE_BANIAN: u8 = 247;
const ARCTYPE_IPX: u8 = 250;
const ARCTYPE_INET6: u8 = 0xc4;
const ARCTYPE_DIAGNOSE: u8 = 0x80;

const ARC_LINUX_HDRLEN: u32 = 5;
const ARC_LINUX_HDRNEWLEN: u32 = 8;

const ARCTYPEMAP: &[(u8, &str)] = &[
    (ARCTYPE_IP_OLD, "oldip"),
    (ARCTYPE_ARP_OLD, "oldarp"),
    (ARCTYPE_IP, "ip"),
    (ARCTYPE_ARP, "arp"),
    (ARCTYPE_REVARP, "rarp"),
    (ARCTYPE_ATALK, "atalk"),
    (ARCTYPE_BANIAN, "banyan"),
    (ARCTYPE_IPX, "ipx"),
    (ARCTYPE_INET6, "ipv6"),
    (ARCTYPE_DIAGNOSE, "diag"),
];

/// The offset of the type in the BSD header.
const ARC_TYPE: usize = 2;

/// Prints the addresses and the type of the header at `bp`. The Linux
/// header is printed with the same offsets, so its type is the high byte
/// of its offset field. print-arcnet.c, arcnet_print.
fn arcnet_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    phds: bool,
    flag: u8,
    seqid: u16,
) -> PrintResult {
    ndo.protocol = "arcnet";
    let (shost, dhost) = (get_u8(bp, 0)?, get_u8(bp, 1)?);
    if ndo.qflag != 0 {
        return nd_print!(ndo, "{shost:02x} {dhost:02x} {length}: ");
    }
    let arc_type = get_u8(bp, ARC_TYPE)?;
    let name =
        tok2str(ARCTYPEMAP, arc_type).map_or_else(|| format!("{arc_type:02x}"), str::to_string);
    if !phds {
        return nd_print!(ndo, "{shost:02x} {dhost:02x} {name} {length}: ");
    }
    if flag == 0 {
        return nd_print!(
            ndo,
            "{shost:02x} {dhost:02x} {name} seqid {seqid:04x} {length}: "
        );
    }
    let flag = u32::from(flag);
    if flag & 1 != 0 {
        nd_print!(
            ndo,
            "{shost:02x} {dhost:02x} {name} seqid {seqid:04x} (first of {} fragments) {length}: ",
            (flag + 3) / 2
        )
    } else {
        nd_print!(
            ndo,
            "{shost:02x} {dhost:02x} {name} seqid {seqid:04x} (fragment {}) {length}: ",
            flag / 2 + 1
        )
    }
}

/// The end of a header cut by the capture. print-arcnet.c,
/// nd_trunc_longjmp in arcnet_if_print and arcnet_linux_if_print. The jump
/// goes to pretty_print_packet, which marks the cut and dumps the whole
/// packet for `-x`.
const fn trunc() -> PrintResult {
    Err(Stop::Truncated)
}

/// The printer for `DLT_ARCNET`. print-arcnet.c, arcnet_if_print.
pub fn arcnet_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let (length, caplen) = (h.len, h.caplen);
    ndo.protocol = "arcnet";
    if caplen < ARC_HDRLEN {
        return trunc();
    }
    let arc_type = get_u8(p, ARC_TYPE)?;
    // Only the old types have no fragmentation header.
    let phds = !matches!(
        arc_type,
        ARCTYPE_IP_OLD | ARCTYPE_ARP_OLD | ARCTYPE_DIAGNOSE
    );
    let (mut flag, mut seqid, mut archdrlen) = (0, 0, ARC_HDRLEN);
    if phds {
        if caplen < ARC_HDRNEWLEN {
            arcnet_print(ndo, p, length, false, 0, 0)?;
            nd_print!(ndo, " phds")?;
            return trunc();
        }
        flag = get_u8(p, 3)?;
        if flag == 0xff {
            // An exception packet repeats the header after the flag.
            if caplen < ARC_HDRNEWLEN_EXC {
                arcnet_print(ndo, p, length, false, 0, 0)?;
                nd_print!(ndo, " phds extended")?;
                return trunc();
            }
            flag = get_u8(p, 7)?;
            seqid = get_be_u16(p, 8)?;
            archdrlen = ARC_HDRNEWLEN_EXC;
        } else {
            seqid = get_be_u16(p, 4)?;
            archdrlen = ARC_HDRNEWLEN;
        }
    }
    if ndo.eflag != 0 {
        arcnet_print(ndo, p, length, phds, flag, seqid)?;
    }
    // The lengths are unsigned in the original and wrap around the same.
    let length = length.wrapping_sub(archdrlen);
    let caplen = caplen - archdrlen;
    let p = after(p, archdrlen as usize);
    // A middle fragment is not printed.
    if !(phds && flag != 0 && flag & 1 == 0)
        && !arcnet_encap_print(ndo, arc_type, p, length, caplen)?
    {
        nd_default_print(ndo, p, caplen)?;
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(archdrlen);
    Ok(())
}

/// The printer for `DLT_ARCNET_LINUX`, whose header has an offset field
/// before the type and never comes as an exception packet.
/// print-arcnet.c, arcnet_linux_if_print.
pub fn arcnet_linux_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let (length, caplen) = (h.len, h.caplen);
    ndo.protocol = "arcnet_linux";
    if caplen < ARC_LINUX_HDRLEN {
        return trunc();
    }
    let arc_type = get_u8(p, 4)?;
    let archdrlen = match arc_type {
        ARCTYPE_IP_OLD | ARCTYPE_ARP_OLD | ARCTYPE_DIAGNOSE => ARC_LINUX_HDRLEN,
        _ if caplen < ARC_LINUX_HDRNEWLEN => return trunc(),
        _ => ARC_LINUX_HDRNEWLEN,
    };
    if ndo.eflag != 0 {
        arcnet_print(ndo, p, length, false, 0, 0)?;
    }
    let length = length.wrapping_sub(archdrlen);
    let caplen = caplen - archdrlen;
    let p = after(p, archdrlen as usize);
    if !arcnet_encap_print(ndo, arc_type, p, length, caplen)? {
        nd_default_print(ndo, p, caplen)?;
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(archdrlen);
    Ok(())
}

/// Prints the packet in an ARCNET data field of type `arctype`. Returns
/// false for an unknown type. print-arcnet.c, arcnet_encap_print.
fn arcnet_encap_print(
    ndo: &mut Netdissect,
    arctype: u8,
    p: &[u8],
    length: u32,
    caplen: u32,
) -> Result<bool, Stop> {
    match arctype {
        ARCTYPE_IP_OLD | ARCTYPE_IP => ip_print(ndo, p, length)?,
        ARCTYPE_INET6 => ip6_print(ndo, p, length)?,
        ARCTYPE_ARP_OLD | ARCTYPE_ARP | ARCTYPE_REVARP => arp_print(ndo, p, length, caplen)?,
        ARCTYPE_ATALK => {
            if ndo.vflag != 0 {
                nd_print!(ndo, "et1 ")?;
            }
            atalk_print(ndo, p, length)?;
        }
        ARCTYPE_IPX => ipx_print(ndo, p, length)?,
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints a frame and returns the text and the length of the link-layer
    /// header. A jump to pretty_print_packet marks the cut there and sets
    /// the length to 0, so `-x` dumps the whole frame.
    fn print(linux: bool, data: &[u8], len: u32, eflag: u32, qflag: u32) -> (String, u32) {
        let mut out = Vec::new();
        let hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.eflag = eflag;
            ndo.qflag = qflag;
            let h = PacketHeader {
                caplen: data.len() as u32,
                len,
                ..PacketHeader::default()
            };
            let result = if linux {
                arcnet_linux_if_print(&mut ndo, &h, data)
            } else {
                arcnet_if_print(&mut ndo, &h, data)
            };
            hdr_len = match result {
                Ok(()) => ndo.ll_hdr_len,
                Err(stop) => {
                    assert!(matches!(stop, Stop::Truncated));
                    nd_print_trunc(&mut ndo).expect("output");
                    0
                }
            };
        }
        (String::from_utf8(out).expect("text"), hdr_len)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-arcnet.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_arcnet.rs"));
        assert_eq!(constants.len(), 16);
        for (name, value) in constants {
            if name != "ARC_TYPE" {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        assert_eq!(
            values(ARCTYPEMAP),
            c_table_values(&source, "arctypemap", &defines)
        );
    }

    #[test]
    fn headers() {
        // Unknown types with the fragmentation header.
        let (text, hdr_len) = print(false, &[1, 2, 0x99, 0, 0x12, 0x34], 6, 1, 0);
        assert_eq!((text.as_str(), hdr_len), ("01 02 99 seqid 1234 6: ", 6));
        let (text, _) = print(false, &[1, 2, 0x99, 3, 0, 1], 6, 1, 0);
        assert_eq!(text, "01 02 99 seqid 0001 (first of 3 fragments) 6: ");
        // A middle fragment prints its header alone.
        let (text, hdr_len) = print(false, &[1, 2, 0x99, 4, 0, 1, 0xab], 7, 1, 0);
        assert_eq!(
            (text.as_str(), hdr_len),
            ("01 02 99 seqid 0001 (fragment 3) 7: ", 6)
        );
        let exc = [
            1,
            2,
            ARCTYPE_BANIAN,
            0xff,
            0,
            0,
            ARCTYPE_BANIAN,
            0,
            0xa,
            0xb,
        ];
        let (text, hdr_len) = print(false, &exc, 10, 1, 0);
        assert_eq!(
            (text.as_str(), hdr_len),
            ("01 02 banyan seqid 0a0b 10: ", 10)
        );
        let (text, hdr_len) = print(false, &[1, 2, ARCTYPE_DIAGNOSE], 3, 1, 0);
        assert_eq!((text.as_str(), hdr_len), ("01 02 diag 3: ", 3));
        let (text, _) = print(false, &[1, 2, ARCTYPE_DIAGNOSE], 3, 1, 1);
        assert_eq!(text, "01 02 3: ");
        let (text, hdr_len) = print(true, &[1, 2, 0, 0, ARCTYPE_BANIAN, 0, 0, 0], 8, 1, 0);
        // The Linux header puts its offset where the type is printed from.
        assert_eq!((text.as_str(), hdr_len), ("01 02 00 8: ", 8));
    }

    #[test]
    fn short_headers() {
        let (text, hdr_len) = print(false, &[1, 2], 2, 1, 0);
        assert_eq!((text.as_str(), hdr_len), (" [|arcnet]", 0));
        let (text, hdr_len) = print(false, &[1, 2, 0x99, 0], 4, 0, 0);
        assert_eq!((text.as_str(), hdr_len), ("01 02 99 4:  phds [|arcnet]", 0));
        let (text, _) = print(false, &[1, 2, 0x99, 0xff, 0, 0], 6, 0, 0);
        assert_eq!(text, "01 02 99 6:  phds extended [|arcnet]");
        let (text, hdr_len) = print(true, &[1, 2, 0, 0], 4, 1, 0);
        assert_eq!((text.as_str(), hdr_len), (" [|arcnet_linux]", 0));
        let (text, hdr_len) = print(true, &[1, 2, 0, 0, 0x99, 0, 0], 7, 1, 0);
        assert_eq!((text.as_str(), hdr_len), (" [|arcnet_linux]", 0));
    }
}
