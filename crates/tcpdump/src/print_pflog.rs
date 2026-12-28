// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996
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

//! The log of the packet filter pf of the BSDs and Darwin. print-pflog.c.

#![deny(clippy::indexing_slicing)]

use crate::af::{
    BSD_AFNUM_INET, BSD_AFNUM_INET6_BSD, BSD_AFNUM_INET6_DARWIN, BSD_AFNUM_INET6_FREEBSD,
};
use crate::extract::{after, get_be_u32, get_u8, ttest_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::util_print::{nd_print_trunc, nd_printjnp, tok2str_or_else};

// pflog.h, the sizes of the names in struct pfloghdr.
const PFLOG_IFNAMSIZ: u32 = 16;
const PFLOG_RULESET_NAME_SIZE: u32 = 16;

// The offsets in struct pfloghdr.
const LENGTH: usize = 0;
const AF: usize = 1;
const ACTION: usize = 2;
const REASON: usize = 3;
const IFNAME: usize = 4;
const RULESET: usize = 20;
const RULENR: usize = 36;
const SUBRULENR: usize = 40;
const DIR: usize = 60;

/// pflog.h, MIN_PFLOG_HDRLEN.
const MIN_PFLOG_HDRLEN: u32 = 61;
/// The size of struct pfloghdr. FreeBSD and OpenBSD add fields after the
/// direction, which are not printed.
const PFLOGHDR_LEN: usize = if cfg!(target_os = "freebsd") {
    72
} else if cfg!(target_os = "openbsd") {
    100
} else {
    64
};

// pflog.h has values that only some systems define.
const PF_REASONS: &[(u8, &str)] = &[
    (0, "0(match)"),
    (1, "1(bad-offset)"),
    (2, "2(fragment)"),
    (3, "3(short)"),
    (4, "4(normalize)"),
    (5, "5(memory)"),
    (6, "6(bad-timestamp)"),
    (7, "7(congestion)"),
    (8, "8(ip-option)"),
    (9, "9(proto-cksum)"),
    (10, "10(state-mismatch)"),
    (11, "11(state-insert)"),
    (12, "12(state-limit)"),
    (13, "13(src-limit)"),
    (14, "14(synproxy)"),
    #[cfg(target_os = "freebsd")]
    (15, "15(map-failed)"),
    #[cfg(target_os = "netbsd")]
    (15, "15(state-locked)"),
    #[cfg(target_os = "openbsd")]
    (15, "15(translate)"),
    #[cfg(target_os = "openbsd")]
    (16, "16(no-route)"),
    #[cfg(target_vendor = "apple")]
    (15, "15(dummynet)"),
];

const PF_ACTIONS: &[(u8, &str)] = &[
    (0, "pass"),
    (1, "block"),
    (2, "scrub"),
    (3, "noscrub"),
    (4, "nat"),
    (5, "nonat"),
    (6, "binat"),
    (7, "nobinat"),
    (8, "rdr"),
    (9, "nordr"),
    (10, "synproxy-drop"),
    #[cfg(target_os = "freebsd")]
    (11, "defer"),
    #[cfg(target_os = "freebsd")]
    (12, "match"),
    #[cfg(target_os = "openbsd")]
    (11, "defer"),
    #[cfg(target_os = "openbsd")]
    (12, "match"),
    #[cfg(target_os = "openbsd")]
    (13, "divert"),
    #[cfg(target_os = "openbsd")]
    (14, "rt"),
    #[cfg(target_os = "openbsd")]
    (15, "afrt"),
    #[cfg(target_vendor = "apple")]
    (11, "dummynet"),
    #[cfg(target_vendor = "apple")]
    (12, "nodummynet"),
    #[cfg(target_vendor = "apple")]
    (13, "nat64"),
    #[cfg(target_vendor = "apple")]
    (14, "nonat64"),
];

const PF_DIRECTIONS: &[(u8, &str)] = &[
    (0, "in/out"),
    (1, "in"),
    (2, "out"),
    #[cfg(target_os = "openbsd")]
    (3, "fwd"),
];

fn unknown(v: u8) -> String {
    format!("unkn({v})")
}

/// print-pflog.c, pflog_print.
fn pflog_print(ndo: &mut Netdissect, hdr: &[u8]) -> PrintResult {
    ndo.protocol = "pflog";
    let rulenr = get_be_u32(hdr, RULENR)?;
    let subrulenr = get_be_u32(hdr, SUBRULENR)?;
    if subrulenr == u32::MAX {
        nd_print!(ndo, "rule {rulenr}/")?;
    } else {
        nd_print!(ndo, "rule {rulenr}.")?;
        nd_printjnp(ndo, hdr, RULESET, PFLOG_RULESET_NAME_SIZE)?;
        nd_print!(ndo, ".{subrulenr}/")?;
    }
    let reason = tok2str_or_else(PF_REASONS, get_u8(hdr, REASON)?, unknown);
    let action = tok2str_or_else(PF_ACTIONS, get_u8(hdr, ACTION)?, unknown);
    let dir = tok2str_or_else(PF_DIRECTIONS, get_u8(hdr, DIR)?, unknown);
    nd_print!(ndo, "{reason}: {action} {dir} on ")?;
    nd_printjnp(ndo, hdr, IFNAME, PFLOG_IFNAMSIZ)?;
    nd_print!(ndo, ": ")
}

/// The printer of the link type PFLOG. print-pflog.c, pflog_if_print.
pub fn pflog_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "pflog";
    if h.caplen < 1 {
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(h.caplen);
        return nd_print_trunc(ndo);
    }
    let hdr = p;
    let hdrlen = u32::from(get_u8(hdr, LENGTH)?);
    if hdrlen < MIN_PFLOG_HDRLEN {
        nd_print!(ndo, "[pflog: invalid header length!]")?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
        return Ok(());
    }
    // roundup2 to 4 bytes.
    let hdrlen = (hdrlen + 3) & !3;
    if h.caplen < hdrlen || !ttest_len(hdr, 0, PFLOGHDR_LEN) {
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
        return nd_print_trunc(ndo);
    }
    if ndo.eflag != 0 {
        pflog_print(ndo, hdr)?;
    }
    let af = get_u8(hdr, AF)?;
    let length = h.len.wrapping_sub(hdrlen);
    let caplen = h.caplen - hdrlen;
    let p = after(p, hdrlen as usize);
    match u32::from(af) {
        BSD_AFNUM_INET => ip_print(ndo, p, length)?,
        BSD_AFNUM_INET6_BSD | BSD_AFNUM_INET6_FREEBSD | BSD_AFNUM_INET6_DARWIN => {
            ip6_print(ndo, p, length)?;
        }
        _ => {
            // The original cannot print other address families.
            if ndo.eflag == 0 {
                pflog_print(ndo, hdr)?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, caplen)?;
            }
        }
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, of_this_system, read, values};

    #[test]
    fn tables_match_the_original() {
        let header = read("pflog.h");
        let source = of_this_system(&read("print-pflog.c"));
        let defines = c_defines(&header);
        for (name, table) in [
            ("pf_reasons", PF_REASONS),
            ("pf_actions", PF_ACTIONS),
            ("pf_directions", PF_DIRECTIONS),
        ] {
            assert_eq!(
                values(table),
                c_table_values(&source, name, &defines),
                "{name}"
            );
        }
    }
}
