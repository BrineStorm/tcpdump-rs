// Copyright (c) 1995, 1996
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

//! Distance Vector Multicast Routing Protocol printer, after
//! print-dvmrp.c. See RFC 1075 and draft-ietf-idmr-dvmrp-v3.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{addrtostr, get_ipaddr_string};
use crate::extract::{after, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, tok2str, unsigned_relts_print};

// The message types and flags of mrouted/dvmrp.h.
const DVMRP_PROBE: u8 = 1;
const DVMRP_REPORT: u8 = 2;
const DVMRP_ASK_NEIGHBORS: u8 = 3;
const DVMRP_NEIGHBORS: u8 = 4;
const DVMRP_ASK_NEIGHBORS2: u8 = 5;
const DVMRP_NEIGHBORS2: u8 = 6;
const DVMRP_PRUNE: u8 = 7;
const DVMRP_GRAFT: u8 = 8;
const DVMRP_GRAFT_ACK: u8 = 9;

/// print-dvmrp.c, dvmrp_msgtype_str.
const DVMRP_MSGTYPE_STR: &[(u8, &str)] = &[
    (DVMRP_PROBE, "Probe"),
    (DVMRP_REPORT, "Report"),
    (DVMRP_ASK_NEIGHBORS, "Ask-neighbors(old)"),
    (DVMRP_NEIGHBORS, "Neighbors(old)"),
    (DVMRP_ASK_NEIGHBORS2, "Ask-neighbors2"),
    (DVMRP_NEIGHBORS2, "Neighbors2"),
    (DVMRP_PRUNE, "Prune"),
    (DVMRP_GRAFT, "Graft"),
    (DVMRP_GRAFT_ACK, "Graft-ACK"),
];

// The flags of a neighbor in a DVMRP_NEIGHBORS2 reply.
/// Reached through a tunnel.
const DVMRP_NF_TUNNEL: u8 = 0x01;
/// The tunnel uses IP source routing.
const DVMRP_NF_SRCRT: u8 = 0x02;
/// The interface is down.
const DVMRP_NF_DOWN: u8 = 0x10;
/// Administratively disabled.
const DVMRP_NF_DISABLED: u8 = 0x20;
/// The querier of the subnet.
const DVMRP_NF_QUERIER: u8 = 0x40;

/// Prints the DVMRP message of `len` bytes in `bp`, which starts with the
/// IGMP header. print-dvmrp.c, dvmrp_print.
pub fn dvmrp_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "dvmrp";
    if len < 8 {
        nd_print!(ndo, " [length {len} < 8]")?;
        return nd_print_invalid(ndo);
    }
    // The type is in the code field of the IGMP header.
    let msg_type = get_u8(bp, 1)?;
    let body = after(bp, 8);
    let len = len - 8;
    match tok2str(DVMRP_MSGTYPE_STR, msg_type) {
        Some(name) => nd_print!(ndo, " {name}")?,
        None => nd_print!(ndo, " [type {msg_type}]")?,
    }
    match msg_type {
        DVMRP_PROBE if ndo.vflag != 0 => print_probe(ndo, body, len),
        DVMRP_REPORT if ndo.vflag > 1 => print_report(ndo, body, len),
        DVMRP_NEIGHBORS => print_neighbors(ndo, body, len),
        DVMRP_NEIGHBORS2 => {
            // The version is in the group address field of the IGMP
            // header.
            let major_version = get_u8(bp, 7)?;
            let minor_version = get_u8(bp, 6)?;
            print_neighbors2(ndo, body, len, major_version, minor_version)
        }
        DVMRP_PRUNE => {
            print_src_grp(ndo, body)?;
            nd_print!(ndo, " timer ")?;
            unsigned_relts_print(ndo, get_be_u32(body, 8)?)
        }
        DVMRP_GRAFT | DVMRP_GRAFT_ACK => print_src_grp(ndo, body),
        _ => Ok(()),
    }
}

/// The source and group of a prune or graft.
fn print_src_grp(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let src = get_ipaddr_string(ndo, bp, 0)?;
    let grp = get_ipaddr_string(ndo, bp, 4)?;
    nd_print!(ndo, " src {src} grp {grp}")
}

/// The routes of a report, each a mask and origins with their metrics.
/// print-dvmrp.c, print_report.
fn print_report(ndo: &mut Netdissect, mut bp: &[u8], mut len: u32) -> PrintResult {
    while len > 0 {
        if len < 3 {
            nd_print!(ndo, " [length {len} < 3]")?;
            return nd_print_invalid(ndo);
        }
        // The mask leaves out its first byte, which is always 255. The
        // origins have as many bytes as the mask has up to its last byte
        // that is not zero.
        let mask_bytes = [get_u8(bp, 0)?, get_u8(bp, 1)?, get_u8(bp, 2)?];
        let width = 1 + mask_bytes
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |i| i + 1);
        let [m1, m2, m3] = mask_bytes;
        nd_print!(ndo, "\n\tMask {}", addrtostr([0xff, m1, m2, m3]))?;
        bp = after(bp, 3);
        len -= 3;
        loop {
            if len < width as u32 + 1 {
                nd_print!(ndo, "\n\t  [Truncated Report]")?;
                return nd_print_invalid(ndo);
            }
            let mut origin = [0; 4];
            for (i, byte) in origin.iter_mut().take(width).enumerate() {
                *byte = get_u8(bp, i)?;
            }
            let metric = get_u8(bp, width)?;
            bp = after(bp, width + 1);
            nd_print!(ndo, "\n\t  {} metric {}", addrtostr(origin), metric & 0x7f)?;
            len -= width as u32 + 1;
            // The high bit marks the last origin of the mask.
            if metric & 0x80 != 0 {
                break;
            }
        }
    }
    Ok(())
}

/// print-dvmrp.c, print_probe.
fn print_probe(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    if len < 4 {
        nd_print!(ndo, " [full length {len} < 4]")?;
        return nd_print_invalid(ndo);
    }
    // The separator goes out before the genid is read, so a cut packet
    // shows it before the marker.
    nd_print!(ndo, "{}", if ndo.vflag > 1 { "\n\t" } else { " " })?;
    nd_print!(ndo, "genid {}", get_be_u32(bp, 0)?)?;
    if ndo.vflag < 2 {
        return Ok(());
    }
    let mut at = 4;
    let mut len = len - 4;
    while len > 0 {
        if len < 4 {
            nd_print!(ndo, "[remaining length {len} < 4]")?;
            return nd_print_invalid(ndo);
        }
        let neighbor = get_ipaddr_string(ndo, bp, at)?;
        nd_print!(ndo, "\n\tneighbor {neighbor}")?;
        at += 4;
        len -= 4;
    }
    Ok(())
}

/// The neighbors of the old format. print-dvmrp.c, print_neighbors.
fn print_neighbors(ndo: &mut Netdissect, bp: &[u8], mut len: u32) -> PrintResult {
    let mut at = 0;
    while len > 0 {
        if len < 7 {
            nd_print!(ndo, " [length {len} < 7]")?;
            return nd_print_invalid(ndo);
        }
        let laddr = at;
        let metric = get_u8(bp, at + 4)?;
        let thresh = get_u8(bp, at + 5)?;
        let ncount = get_u8(bp, at + 6)?;
        at += 7;
        len -= 7;
        for _ in 0..ncount {
            if len < 4 {
                nd_print!(ndo, " [length {len} < 4]")?;
                return nd_print_invalid(ndo);
            }
            let local = get_ipaddr_string(ndo, bp, laddr)?;
            nd_print!(ndo, " [{local} ->")?;
            let neighbor = get_ipaddr_string(ndo, bp, at)?;
            nd_print!(ndo, " {neighbor}, ({metric}/{thresh})]")?;
            at += 4;
            len -= 4;
        }
    }
    Ok(())
}

/// The neighbors of the new format with their flags. print-dvmrp.c,
/// print_neighbors2.
fn print_neighbors2(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut len: u32,
    major_version: u8,
    minor_version: u8,
) -> PrintResult {
    nd_print!(ndo, " (v {major_version}.{minor_version}):")?;
    let mut at = 0;
    while len > 0 {
        if len < 8 {
            nd_print!(ndo, " [length {len} < 8]")?;
            return nd_print_invalid(ndo);
        }
        let laddr = at;
        let metric = get_u8(bp, at + 4)?;
        let thresh = get_u8(bp, at + 5)?;
        let flags = get_u8(bp, at + 6)?;
        let mut ncount = i32::from(get_u8(bp, at + 7)?);
        at += 8;
        len -= 8;
        // The original counts down with `--ncount >= 0 && len > 0`, so a
        // list cut by the end of the message leaves ncount at 0 or more.
        loop {
            ncount -= 1;
            if ncount < 0 || len == 0 {
                break;
            }
            if len < 4 {
                nd_print!(ndo, " [length {len} < 4]")?;
                return nd_print_invalid(ndo);
            }
            let local = get_ipaddr_string(ndo, bp, laddr)?;
            nd_print!(ndo, " [{local} -> ")?;
            let neighbor = get_ipaddr_string(ndo, bp, at)?;
            nd_print!(ndo, "{neighbor} ({metric}/{thresh}")?;
            for (flag, name) in [
                (DVMRP_NF_TUNNEL, "/tunnel"),
                (DVMRP_NF_SRCRT, "/srcrt"),
                (DVMRP_NF_QUERIER, "/querier"),
                (DVMRP_NF_DISABLED, "/disabled"),
                (DVMRP_NF_DOWN, "/down"),
            ] {
                if flags & flag != 0 {
                    nd_print!(ndo, "{name}")?;
                }
            }
            nd_print!(ndo, ")]")?;
            at += 4;
            len -= 4;
        }
        if ncount != -1 {
            nd_print!(ndo, " [ncount {ncount}]")?;
            return nd_print_invalid(ndo);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-dvmrp.c");
        let defines = c_defines(&source);
        assert_eq!(
            c_table_values(&source, "dvmrp_msgtype_str", &defines),
            values(DVMRP_MSGTYPE_STR)
        );
        for (name, value) in [
            ("DVMRP_NF_TUNNEL", DVMRP_NF_TUNNEL),
            ("DVMRP_NF_SRCRT", DVMRP_NF_SRCRT),
            ("DVMRP_NF_DOWN", DVMRP_NF_DOWN),
            ("DVMRP_NF_DISABLED", DVMRP_NF_DISABLED),
            ("DVMRP_NF_QUERIER", DVMRP_NF_QUERIER),
        ] {
            assert_eq!(defines[name], u64::from(value), "{name}");
        }
    }

    /// The output of dvmrp_print for `data` of `len` bytes with `-n` and
    /// `vflag`, with the marker of the original for a cut packet.
    fn print_with(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = dvmrp_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// The message of `msg_type` with `body` after the IGMP header, whose
    /// group field has version 3.5.
    fn print(msg_type: u8, body: &[u8], vflag: u32) -> String {
        let data = [&[0x13, msg_type, 0, 0, 0, 0, 5, 3][..], body].concat();
        print_with(&data, u32::try_from(data.len()).expect("small"), vflag)
    }

    #[test]
    fn probes() {
        let probe = [0, 0, 0, 5, 10, 0, 0, 1];
        assert_eq!(print(DVMRP_PROBE, &probe, 0), " Probe");
        assert_eq!(print(DVMRP_PROBE, &probe, 1), " Probe genid 5");
        assert_eq!(
            print(DVMRP_PROBE, &probe, 2),
            " Probe\n\tgenid 5\n\tneighbor 10.0.0.1"
        );
        assert_eq!(
            print(DVMRP_PROBE, &probe[..6], 2),
            " Probe\n\tgenid 5[remaining length 2 < 4] (invalid)"
        );
        assert_eq!(
            print(DVMRP_PROBE, &probe[..3], 1),
            " Probe [full length 3 < 4] (invalid)"
        );
        // A cut genid, after the separator.
        let cut = [&[0x13, DVMRP_PROBE, 0, 0, 0, 0, 5, 3][..], &probe[..2]].concat();
        assert_eq!(print_with(&cut, 16, 1), " Probe  [|dvmrp]");
        assert_eq!(print_with(&cut, 16, 2), " Probe\n\t [|dvmrp]");
    }

    #[test]
    fn reports() {
        // A mask of 255.255.255.0 has origins of three bytes, one of 255.0.0.0
        // origins of a byte.
        let report = [
            255, 255, 0, 10, 1, 2, 0x02, 10, 1, 3, 0x81, 0, 0, 0, 10, 0x85,
        ];
        assert_eq!(print(DVMRP_REPORT, &report, 1), " Report");
        assert_eq!(
            print(DVMRP_REPORT, &report, 2),
            " Report\n\tMask 255.255.255.0\n\t  10.1.2.0 metric 2\n\t  10.1.3.0 metric 1\
             \n\tMask 255.0.0.0\n\t  10.0.0.0 metric 5"
        );
        assert_eq!(
            print(DVMRP_REPORT, &[0, 0, 1, 10, 1, 2, 3, 0x81], 2),
            " Report\n\tMask 255.0.0.1\n\t  10.1.2.3 metric 1"
        );
        assert_eq!(
            print(DVMRP_REPORT, &report[..10], 2),
            " Report\n\tMask 255.255.255.0\n\t  10.1.2.0 metric 2\n\t  [Truncated Report] (invalid)"
        );
        assert_eq!(
            print(DVMRP_REPORT, &report[..13], 2),
            " Report\n\tMask 255.255.255.0\n\t  10.1.2.0 metric 2\n\t  10.1.3.0 metric 1 \
             [length 2 < 3] (invalid)"
        );
    }

    #[test]
    fn neighbors() {
        let old = [10, 0, 0, 1, 1, 2, 2, 10, 0, 0, 2, 10, 0, 0, 3];
        assert_eq!(
            print(DVMRP_NEIGHBORS, &old, 0),
            " Neighbors(old) [10.0.0.1 -> 10.0.0.2, (1/2)] [10.0.0.1 -> 10.0.0.3, (1/2)]"
        );
        assert_eq!(
            print(DVMRP_NEIGHBORS, &old[..11], 0),
            " Neighbors(old) [10.0.0.1 -> 10.0.0.2, (1/2)] [length 0 < 4] (invalid)"
        );
        assert_eq!(
            print(DVMRP_NEIGHBORS, &old[..5], 0),
            " Neighbors(old) [length 5 < 7] (invalid)"
        );
        let new = [10, 0, 0, 1, 1, 2, 0x73, 1, 10, 0, 0, 2];
        assert_eq!(
            print(DVMRP_NEIGHBORS2, &new, 0),
            " Neighbors2 (v 3.5): [10.0.0.1 -> 10.0.0.2 (1/2/tunnel/srcrt/querier/disabled/down)]"
        );
        let mut two = new;
        two[7] = 2;
        assert_eq!(
            print(DVMRP_NEIGHBORS2, &two, 0),
            " Neighbors2 (v 3.5): [10.0.0.1 -> 10.0.0.2 (1/2/tunnel/srcrt/querier/disabled/down)] \
             [ncount 0] (invalid)"
        );
        assert_eq!(
            print(DVMRP_NEIGHBORS2, &new[..10], 0),
            " Neighbors2 (v 3.5): [length 2 < 4] (invalid)"
        );
        assert_eq!(
            print(DVMRP_NEIGHBORS2, &new[..7], 0),
            " Neighbors2 (v 3.5): [length 7 < 8] (invalid)"
        );
        assert_eq!(print(DVMRP_NEIGHBORS2, &[], 0), " Neighbors2 (v 3.5):");
    }

    #[test]
    fn prunes_grafts_and_other_types() {
        let prune = [10, 0, 0, 1, 239, 1, 1, 1, 0, 0, 0, 90];
        assert_eq!(
            print(DVMRP_PRUNE, &prune, 0),
            " Prune src 10.0.0.1 grp 239.1.1.1 timer 1m30s"
        );
        assert_eq!(
            print(DVMRP_PRUNE, &prune[..10], 0),
            " Prune src 10.0.0.1 grp 239.1.1.1 timer  [|dvmrp]"
        );
        assert_eq!(
            print(DVMRP_GRAFT, &prune[..8], 0),
            " Graft src 10.0.0.1 grp 239.1.1.1"
        );
        assert_eq!(
            print(DVMRP_GRAFT_ACK, &prune[..8], 0),
            " Graft-ACK src 10.0.0.1 grp 239.1.1.1"
        );
        assert_eq!(print(DVMRP_ASK_NEIGHBORS2, &[], 0), " Ask-neighbors2");
        assert_eq!(print(0x20, &[], 0), " [type 32]");
        assert_eq!(
            print_with(&[0x13, 1, 0, 0], 4, 0),
            " [length 4 < 8] (invalid)"
        );
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let bodies: [&[u8]; 4] = [
            &[255, 255, 255, 1, 2, 3, 4, 0x01, 1, 2, 3, 4, 0x80],
            &[10, 0, 0, 1, 1, 2, 0xff, 0xff, 10, 0, 0, 2, 1],
            &[0, 0, 0, 5, 10, 0, 0, 1, 10, 0, 0, 2],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        ];
        for body in bodies {
            for msg_type in 0..=10 {
                let data = [&[0x13, msg_type, 0, 0, 0, 0, 0, 0][..], body].concat();
                for cut in 0..=data.len() {
                    for len in [0, 8, 9, 12, 20, u32::MAX] {
                        for vflag in 0..3 {
                            print_with(&data[..cut], len, vflag);
                        }
                    }
                }
            }
        }
    }
}
