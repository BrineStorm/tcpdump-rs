// Copyright (c) 1988, 1989, 1990, 1991, 1993, 1994, 1995, 1996
//  The Regents of the University of California.  All rights reserved.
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
// specification:
//
//	RFC 2236 for IGMPv2
//	RFC 3376 for IGMPv3
//	draft-asaeda-mboned-mtrace-v2 for the mtrace message

//! Internet Group Management Protocol (IGMP) printer, after print-igmp.c,
//! with multicast traceroute.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{get_be_u16, get_be_u24, get_be_u32, get_bytes, get_u8};
use crate::in_cksum::in_cksum;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print::not_implemented;
use crate::print_pim::pimv1_print;
use crate::util_print::{printf_fixed, tok2str, unsigned_relts_print};

/// The size of `struct tr_query` of a traceroute request. It comes after
/// the 8 bytes of the IGMP header.
const TR_QUERY_LEN: u32 = 16;

/// The record types of IGMPv3 reports. print-igmp.c, igmpv3report2str.
const IGMPV3REPORT2STR: &[(u8, &str)] = &[
    (1, "is_in"),
    (2, "is_ex"),
    (3, "to_in"),
    (4, "to_ex"),
    (5, "allow"),
    (6, "block"),
];

/// A multicast traceroute request or response. print-igmp.c, print_mtrace.
fn print_mtrace(ndo: &mut Netdissect, typename: &str, bp: &[u8], len: u32) -> PrintResult {
    if len < 8 + TR_QUERY_LEN {
        return nd_print!(ndo, " [invalid len {len}]");
    }
    // tr_src, tr_dst, tr_raddr, tr_rttl and tr_qid of struct tr_query.
    let qid = get_be_u24(bp, 21)?;
    let src = get_ipaddr_string(ndo, bp, 8)?;
    let dst = get_ipaddr_string(ndo, bp, 12)?;
    let raddr = get_ipaddr_string(ndo, bp, 16)?;
    nd_print!(ndo, "{typename} {qid}: {src} to {dst} reply-to {raddr}")?;
    // A multicast response address, IN_CLASSD, has a TTL.
    if get_be_u32(bp, 16)? & 0xf000_0000 == 0xe000_0000 {
        nd_print!(ndo, " with-ttl {}", get_u8(bp, 20)?)?;
    }
    Ok(())
}

/// print-igmp.c, print_igmpv3_report.
fn print_igmpv3_report(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    // At least 16 bytes in words of 4.
    if len < 16 || len & 0x03 != 0 {
        return nd_print!(ndo, " [invalid len {len}]");
    }
    let ngroups = get_be_u16(bp, 6)?;
    nd_print!(ndo, ", {ngroups} group record(s)")?;
    if ndo.vflag == 0 {
        return Ok(());
    }
    // The offsets are unsigned ints in the original, which only a length
    // far beyond an IP datagram makes wrap.
    let mut group: u32 = 8;
    for _ in 0..ngroups {
        if len < group.wrapping_add(8) {
            return nd_print!(ndo, " [invalid number of groups]");
        }
        let gaddr = get_ipaddr_string(ndo, bp, group as usize + 4)?;
        nd_print!(ndo, " [gaddr {gaddr}")?;
        let rtype = get_u8(bp, group as usize)?;
        match tok2str(IGMPV3REPORT2STR, rtype) {
            Some(name) => nd_print!(ndo, " {name}")?,
            None => nd_print!(ndo, "  [v3-report-#{rtype}]")?,
        }
        let nsrcs = u32::from(get_be_u16(bp, group as usize + 2)?);
        let end = group.wrapping_add(8).wrapping_add(nsrcs << 2);
        if len < end {
            return nd_print!(ndo, " [invalid number of sources {nsrcs}]");
        }
        if ndo.vflag == 1 {
            nd_print!(ndo, ", {nsrcs} source(s)")?;
        } else {
            nd_print!(ndo, " {{")?;
            for j in 0..nsrcs {
                let at = group as usize + 8 + (j as usize) * 4;
                let source = get_ipaddr_string(ndo, bp, at)?;
                nd_print!(ndo, " {source}")?;
            }
            nd_print!(ndo, " }}")?;
        }
        group = end;
        nd_print!(ndo, "]")?;
    }
    Ok(())
}

/// print-igmp.c, print_igmpv3_query.
fn print_igmpv3_query(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, " v3")?;
    // At least 12 bytes in words of 4.
    if len < 12 || len & 0x03 != 0 {
        return nd_print!(ndo, " [invalid len {len}]");
    }
    // The maximum response code is a time in tenths of a second, from 128
    // on as a mantissa and an exponent.
    let mrc = u32::from(get_u8(bp, 1)?);
    let mrt = if mrc < 128 {
        mrc
    } else {
        ((mrc & 0x0f) | 0x10) << (((mrc & 0x70) >> 4) + 3)
    };
    // 100 is the default of 10 seconds.
    if mrc != 100 {
        nd_print!(ndo, " [max resp time ")?;
        if mrt < 600 {
            nd_print!(ndo, "{}s", printf_fixed(f64::from(mrt) * 0.1, 1))?;
        } else {
            unsigned_relts_print(ndo, mrt / 10)?;
        }
        nd_print!(ndo, "]")?;
    }
    if get_be_u32(bp, 4)? == 0 {
        return Ok(());
    }
    let gaddr = get_ipaddr_string(ndo, bp, 4)?;
    nd_print!(ndo, " [gaddr {gaddr}")?;
    let nsrcs = u32::from(get_be_u16(bp, 10)?);
    if nsrcs > 0 {
        if len < 12 + (nsrcs << 2) {
            nd_print!(ndo, " [invalid number of sources]")?;
        } else if ndo.vflag > 1 {
            nd_print!(ndo, " {{")?;
            for i in 0..nsrcs as usize {
                let source = get_ipaddr_string(ndo, bp, 12 + i * 4)?;
                nd_print!(ndo, " {source}")?;
            }
            nd_print!(ndo, " }}")?;
        } else {
            nd_print!(ndo, ", {nsrcs} source(s)")?;
        }
    }
    nd_print!(ndo, "]")
}

/// Prints the IGMP message in `bp` of `len` bytes. print-igmp.c,
/// igmp_print.
pub fn igmp_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "igmp";
    if ndo.qflag != 0 {
        return nd_print!(ndo, "igmp");
    }
    let igmp_type = get_u8(bp, 0)?;
    match igmp_type {
        0x11 => {
            nd_print!(ndo, "igmp query")?;
            if len >= 12 {
                print_igmpv3_query(ndo, bp, len)?;
            } else {
                // A version 1 query has no maximum response time.
                let mrt = get_u8(bp, 1)?;
                if mrt != 0 {
                    nd_print!(ndo, " v2")?;
                    if mrt != 100 {
                        nd_print!(ndo, " [max resp time {mrt}]")?;
                    }
                } else {
                    nd_print!(ndo, " v1")?;
                }
                if get_be_u32(bp, 4)? != 0 {
                    let gaddr = get_ipaddr_string(ndo, bp, 4)?;
                    nd_print!(ndo, " [gaddr {gaddr}]")?;
                }
                if len != 8 {
                    nd_print!(ndo, " [len {len}]")?;
                }
            }
        }
        0x12 => {
            let group = get_ipaddr_string(ndo, bp, 4)?;
            nd_print!(ndo, "igmp v1 report {group}")?;
            if len != 8 {
                nd_print!(ndo, " [len {len}]")?;
            }
        }
        0x16 => {
            let group = get_ipaddr_string(ndo, bp, 4)?;
            nd_print!(ndo, "igmp v2 report {group}")?;
        }
        0x22 => {
            nd_print!(ndo, "igmp v3 report")?;
            print_igmpv3_report(ndo, bp, len)?;
        }
        0x17 => {
            let group = get_ipaddr_string(ndo, bp, 4)?;
            nd_print!(ndo, "igmp leave {group}")?;
        }
        0x13 => {
            nd_print!(ndo, "igmp dvmrp")?;
            if len < 8 {
                nd_print!(ndo, " [len {len}]")?;
            } else {
                not_implemented(ndo, "dvmrp_print")?;
            }
        }
        0x14 => {
            nd_print!(ndo, "igmp pimv1")?;
            pimv1_print(ndo, bp, len)?;
        }
        0x1e => print_mtrace(ndo, "mresp", bp, len)?,
        0x1f => print_mtrace(ndo, "mtrace", bp, len)?,
        _ => nd_print!(ndo, "igmp-{igmp_type}")?,
    }
    // The checksum covers the whole message when it was captured.
    if ndo.vflag != 0
        && len >= 4
        && let Ok(data) = get_bytes(bp, 0, len as usize)
        && in_cksum(&[data]) != 0
    {
        nd_print!(ndo, " bad igmp cksum {:x}!", get_be_u16(bp, 2)?)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_table, read};
    use crate::util_print::nd_print_trunc;

    #[test]
    fn report_types_match_the_original() {
        let source = read("print-igmp.c");
        let rows: Vec<(String, &str)> = IGMPV3REPORT2STR
            .iter()
            .map(|(value, name)| (value.to_string(), *name))
            .collect();
        let c: Vec<(String, &str)> = c_table(&source, "igmpv3report2str")
            .into_iter()
            .map(|(value, name)| (value.to_string(), name))
            .collect();
        assert_eq!(c, rows);
        assert!(source.contains("if (len < 8 + sizeof (struct tr_query))"));
    }

    /// The output of igmp_print for `data` of `len` bytes with `-n` and
    /// `vflag`, with the marker of the original for a cut packet.
    fn print_with(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = igmp_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_with(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A message of `igmp_type` and `code` with a correct checksum.
    fn message(igmp_type: u8, code: u8, rest: &[u8]) -> Vec<u8> {
        let mut data = [&[igmp_type, code, 0, 0][..], rest].concat();
        let sum = in_cksum(&[&data]);
        data[2..4].copy_from_slice(&sum.to_be_bytes());
        data
    }

    const GROUP: [u8; 4] = [239, 1, 1, 1];

    #[test]
    fn queries_of_versions_1_and_2() {
        assert_eq!(print(&message(0x11, 0, &[0; 4]), 1), "igmp query v1");
        assert_eq!(
            print(&message(0x11, 100, &[224, 0, 0, 1]), 1),
            "igmp query v2 [gaddr 224.0.0.1]"
        );
        assert_eq!(
            print(&message(0x11, 50, &[0; 6]), 0),
            "igmp query v2 [max resp time 50] [len 10]"
        );
        let mut quiet = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut quiet);
            ndo.qflag = 1;
            igmp_print(&mut ndo, &[0x11], 8).expect("printed");
        }
        assert_eq!(quiet, b"igmp");
    }

    #[test]
    fn queries_of_version_3() {
        let query = |mrc, group: [u8; 4], nsrcs: u8, sources: &[u8]| {
            message(
                0x11,
                mrc,
                &[&group[..], &[0, 0, 0, nsrcs], sources].concat(),
            )
        };
        assert_eq!(print(&query(100, [0; 4], 0, &[]), 0), "igmp query v3");
        assert_eq!(
            print(&query(10, [0; 4], 0, &[]), 0),
            "igmp query v3 [max resp time 1.0s]"
        );
        // From 128 on the code is a mantissa and an exponent.
        assert_eq!(
            print(&query(0x80, [0; 4], 0, &[]), 0),
            "igmp query v3 [max resp time 12.8s]"
        );
        assert_eq!(
            print(&query(0xff, [0; 4], 0, &[]), 0),
            "igmp query v3 [max resp time 52m54s]"
        );
        let sources = [10, 0, 0, 1, 10, 0, 0, 2];
        assert_eq!(
            print(&query(100, GROUP, 2, &sources), 1),
            "igmp query v3 [gaddr 239.1.1.1, 2 source(s)]"
        );
        assert_eq!(
            print(&query(100, GROUP, 2, &sources), 2),
            "igmp query v3 [gaddr 239.1.1.1 { 10.0.0.1 10.0.0.2 }]"
        );
        assert_eq!(
            print(&query(100, GROUP, 3, &sources), 2),
            "igmp query v3 [gaddr 239.1.1.1 [invalid number of sources]]"
        );
        assert_eq!(
            print(&query(100, GROUP, 0, &[]), 0),
            "igmp query v3 [gaddr 239.1.1.1]"
        );
        assert_eq!(
            print(&query(100, GROUP, 0, &[0]), 0),
            "igmp query v3 [invalid len 13]"
        );
    }

    #[test]
    fn reports_and_leaves() {
        assert_eq!(
            print(&message(0x12, 0, &GROUP), 0),
            "igmp v1 report 239.1.1.1"
        );
        assert_eq!(
            print(&message(0x12, 0, &[&GROUP[..], &[0; 4]].concat()), 0),
            "igmp v1 report 239.1.1.1 [len 12]"
        );
        assert_eq!(
            print(&message(0x16, 0, &GROUP), 0),
            "igmp v2 report 239.1.1.1"
        );
        assert_eq!(print(&message(0x17, 0, &GROUP), 0), "igmp leave 239.1.1.1");
        assert_eq!(print(&message(0x16, 0, &GROUP[..2]), 0), " [|igmp]");
    }

    #[test]
    fn reports_of_version_3() {
        let record = |rtype, nsrcs: u8, sources: &[u8]| {
            [&[rtype, 0, 0, nsrcs][..], &GROUP, sources].concat()
        };
        let report = |ngroups: u8, records: &[u8]| {
            message(0x22, 0, &[&[0, 0, 0, ngroups][..], records].concat())
        };
        let one = report(1, &record(2, 1, &[10, 0, 0, 1]));
        assert_eq!(print(&one, 0), "igmp v3 report, 1 group record(s)");
        assert_eq!(
            print(&one, 1),
            "igmp v3 report, 1 group record(s) [gaddr 239.1.1.1 is_ex, 1 source(s)]"
        );
        assert_eq!(
            print(&one, 2),
            "igmp v3 report, 1 group record(s) [gaddr 239.1.1.1 is_ex { 10.0.0.1 }]"
        );
        let two = report(2, &[record(9, 0, &[]), record(6, 0, &[])].concat());
        assert_eq!(
            print(&two, 1),
            "igmp v3 report, 2 group record(s) [gaddr 239.1.1.1  [v3-report-#9], \
             0 source(s)] [gaddr 239.1.1.1 block, 0 source(s)]"
        );
        assert_eq!(
            print(&report(2, &record(1, 0, &[])), 1),
            "igmp v3 report, 2 group record(s) [gaddr 239.1.1.1 is_in, 0 source(s)] \
             [invalid number of groups]"
        );
        assert_eq!(
            print(&report(1, &record(1, 1, &[])), 1),
            "igmp v3 report, 1 group record(s) [gaddr 239.1.1.1 is_in \
             [invalid number of sources 1]"
        );
        assert_eq!(
            print(&message(0x22, 0, &[0; 8]), 0),
            "igmp v3 report [invalid len 12]"
        );
    }

    #[test]
    fn traceroutes_and_other_types() {
        let query = |raddr: [u8; 4]| {
            let mut rest = vec![0; 4];
            rest.extend([10, 0, 0, 1, 10, 0, 0, 2]);
            rest.extend(raddr);
            rest.extend([7, 1, 2, 3]);
            rest
        };
        assert_eq!(
            print(&message(0x1f, 0, &query([224, 0, 0, 5])), 0),
            "mtrace 66051: 10.0.0.1 to 10.0.0.2 reply-to 224.0.0.5 with-ttl 7"
        );
        assert_eq!(
            print(&message(0x1e, 0, &query([10, 0, 0, 3])), 0),
            "mresp 66051: 10.0.0.1 to 10.0.0.2 reply-to 10.0.0.3"
        );
        assert_eq!(
            print(&message(0x1f, 0, &query([0; 4])[..19]), 0),
            " [invalid len 23]"
        );
        assert_eq!(print(&[0x13, 0, 0, 0], 0), "igmp dvmrp [len 4]");
        assert_eq!(print(&message(0x30, 0, &[0; 4]), 0), "igmp-48");
    }

    #[test]
    fn checksums() {
        let mut data = message(0x16, 0, &GROUP);
        assert_eq!(print(&data, 0), "igmp v2 report 239.1.1.1");
        data[2] = 0;
        data[3] = 0x12;
        assert_eq!(print(&data, 0), "igmp v2 report 239.1.1.1");
        assert_eq!(
            print(&data, 1),
            "igmp v2 report 239.1.1.1 bad igmp cksum 12!"
        );
        // A message cut by the capture is not checked.
        assert_eq!(print_with(&data, 12, 1), "igmp v2 report 239.1.1.1");
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let messages = [
            message(0x11, 0xff, &[239, 1, 1, 1, 0, 0, 0xff, 0xff, 1, 2, 3, 4]),
            message(0x22, 0, &[0, 0, 0xff, 0xff, 1, 0, 0xff, 0xff, 239, 1, 1, 1]),
            message(0x1f, 0, &[0; 20]),
            message(0x14, 0, &[0; 8]),
            message(0x13, 0, &[0; 8]),
        ];
        for data in messages {
            for cut in 0..=data.len() {
                for len in [0, 4, 8, 12, 16, 24, u32::MAX - 3, u32::MAX] {
                    for vflag in 0..3 {
                        print_with(&data[..cut], len, vflag);
                    }
                }
            }
        }
    }
}
