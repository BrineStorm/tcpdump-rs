// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996, 1997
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

//! Cisco HDLC printer, with the SLARP keepalives. print-chdlc.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::chdlc::{CHDLC_BCAST, CHDLC_HDRLEN, CHDLC_TYPE_SLARP, CHDLC_UNICAST};
use crate::ethertype::{
    ETHERTYPE_IP, ETHERTYPE_IPV6, ETHERTYPE_ISO, ETHERTYPE_MPLS, ETHERTYPE_MPLS_MULTI,
};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::nlpid::{NLPID_CLNP, NLPID_ESIS, NLPID_ISIS};
use crate::pcap::PacketHeader;
use crate::print_ether::ETHERTYPE_VALUES;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_isoclns::isoclns_print;
use crate::print_mpls::mpls_print;
use crate::util_print::{nd_print_trunc, print_unknown_data, tok2str};

const CHDLC_CAST_VALUES: &[(u8, &str)] = &[(CHDLC_UNICAST, "unicast"), (CHDLC_BCAST, "bcast")];

/// The printer for `DLT_C_HDLC` and `DLT_HDLC`. print-chdlc.c,
/// chdlc_if_print.
pub fn chdlc_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "chdlc";
    let hdrlen = chdlc_print(ndo, p, h.len)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// Prints the frame in `p` of `length` bytes and gives the length of its
/// header. print-chdlc.c, chdlc_print.
pub fn chdlc_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<u32, Stop> {
    ndo.protocol = "chdlc";
    // A cut frame counts the captured bytes as its header.
    let available = u32::try_from(p.len()).unwrap_or(u32::MAX);
    if length < CHDLC_HDRLEN {
        nd_print_trunc(ndo)?;
        return Ok(available);
    }
    let proto = get_be_u16(p, 2)?;
    if ndo.eflag != 0 {
        let address = get_u8(p, 0)?;
        match tok2str(CHDLC_CAST_VALUES, address) {
            Some(cast) => nd_print!(ndo, "{cast}")?,
            None => nd_print!(ndo, "0x{address:02x}")?,
        }
        nd_print!(
            ndo,
            ", ethertype {} (0x{proto:04x}), length {length}: ",
            tok2str(ETHERTYPE_VALUES, proto).unwrap_or("Unknown")
        )?;
    }
    let length = length - CHDLC_HDRLEN;
    let p = after(p, CHDLC_HDRLEN as usize);
    match proto {
        ETHERTYPE_IP => ip_print(ndo, p, length)?,
        ETHERTYPE_IPV6 => ip6_print(ndo, p, length)?,
        CHDLC_TYPE_SLARP => slarp_print(ndo, p, length)?,
        ETHERTYPE_MPLS | ETHERTYPE_MPLS_MULTI => mpls_print(ndo, p, length)?,
        ETHERTYPE_ISO => {
            if length < 2 {
                nd_print_trunc(ndo)?;
                return Ok(available);
            }
            // A fudge byte may come before the ISO header.
            if matches!(get_u8(p, 1)?, NLPID_CLNP | NLPID_ESIS | NLPID_ISIS) {
                isoclns_print(ndo, after(p, 1), length - 1)?;
            } else {
                isoclns_print(ndo, p, length)?;
            }
        }
        _ => {
            if ndo.eflag == 0 {
                nd_print!(ndo, "unknown CHDLC protocol (0x{proto:04x})")?;
            }
        }
    }
    Ok(CHDLC_HDRLEN)
}

const SLARP_REQUEST: u32 = 0;
const SLARP_REPLY: u32 = 1;
const SLARP_KEEPALIVE: u32 = 2;

/// The code and either an address and mask or the sequence numbers and
/// the reliability of `struct cisco_slarp`.
const SLARP_MIN_LEN: u32 = 14;
/// With the optional uptime of a keepalive.
const SLARP_MAX_LEN: u32 = 18;

/// print-chdlc.c, chdlc_slarp_print.
fn slarp_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "chdlc_slarp";
    nd_print!(ndo, "SLARP (length: {length}), ")?;
    if length < SLARP_MIN_LEN || tcheck_len(cp, 0, SLARP_MIN_LEN as usize).is_err() {
        return nd_print_trunc(ndo);
    }
    // The offset of the dump with -vv. The original moves its pointer
    // past the fixed part to read the uptime and dumps from there.
    let mut dump_at = 4;
    let code = get_be_u32(cp, 0)?;
    match code {
        // The address and mask of a request are zero.
        SLARP_REQUEST => nd_print!(ndo, "request")?,
        SLARP_REPLY => nd_print!(
            ndo,
            "reply {}/{}",
            get_ipaddr_string(ndo, cp, 4)?,
            get_ipaddr_string(ndo, cp, 8)?
        )?,
        SLARP_KEEPALIVE => {
            nd_print!(
                ndo,
                "keepalive: mineseen=0x{:08x}, yourseen=0x{:08x}, reliability=0x{:04x}",
                get_be_u32(cp, 4)?,
                get_be_u32(cp, 8)?,
                get_be_u16(cp, 12)?
            )?;
            // The uptime is optional.
            if length >= SLARP_MAX_LEN {
                dump_at += SLARP_MIN_LEN as usize;
                let mut sec = get_be_u32(cp, SLARP_MIN_LEN as usize)? / 1000;
                let mut min = sec / 60;
                sec -= min * 60;
                let mut hrs = min / 60;
                min -= hrs * 60;
                let days = hrs / 24;
                hrs -= days * 24;
                nd_print!(ndo, ", link uptime={days}d{hrs}h{min}m{sec}s")?;
            }
        }
        _ => {
            nd_print!(ndo, "0x{code:02x} unknown")?;
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, cp, 4, "\n\t", length - 4)?;
            }
        }
    }
    if SLARP_MAX_LEN < length && ndo.vflag != 0 {
        nd_print!(ndo, ", (trailing junk: {} bytes)", length - SLARP_MAX_LEN)?;
    }
    if ndo.vflag > 1 {
        print_unknown_data(ndo, cp, dump_at, "\n\t", length - 4)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-chdlc.c");
        let defines = c_defines(&source);
        assert_eq!(defines["SLARP_REQUEST"], u64::from(SLARP_REQUEST));
        assert_eq!(defines["SLARP_REPLY"], u64::from(SLARP_REPLY));
        assert_eq!(defines["SLARP_KEEPALIVE"], u64::from(SLARP_KEEPALIVE));
        assert_eq!(defines["SLARP_MIN_LEN"], u64::from(SLARP_MIN_LEN));
        assert_eq!(defines["SLARP_MAX_LEN"], u64::from(SLARP_MAX_LEN));
        let header = read("chdlc.h");
        let chdlc = c_defines(&header);
        assert_eq!(
            c_table_values(&source, "chdlc_cast_values", &chdlc),
            values(CHDLC_CAST_VALUES)
        );
    }

    /// The output of chdlc_print for `data` of `len` bytes with `-n`,
    /// `eflag` and `vflag`, with the marker of the original for a stopped
    /// packet, and the length of the header it gives.
    fn print_with(data: &[u8], len: u32, eflag: u32, vflag: u32) -> (String, Option<u32>) {
        let mut out = Vec::new();
        let hdrlen;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.eflag = eflag;
            ndo.vflag = vflag;
            let result = chdlc_print(&mut ndo, data, len);
            if let Err(Stop::Truncated) = result {
                nd_print_trunc(&mut ndo).expect("printed");
            }
            hdrlen = result.ok();
        }
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    fn print(data: &[u8], eflag: u32, vflag: u32) -> String {
        let len = u32::try_from(data.len()).expect("small");
        print_with(data, len, eflag, vflag).0
    }

    /// A SLARP frame with `code` and `rest`.
    fn slarp(code: u8, rest: &[u8]) -> Vec<u8> {
        [&[0x8f, 0, 0x80, 0x35, 0, 0, 0, code][..], rest].concat()
    }

    const KEEPALIVE: [u8; 10] = [0, 0, 0, 5, 0, 0, 0, 2, 0xff, 0xff];

    #[test]
    fn frames() {
        let unknown = [0x0f, 0, 0x12, 0x34, 1, 2];
        assert_eq!(print(&unknown, 0, 0), "unknown CHDLC protocol (0x1234)");
        assert_eq!(
            print(&unknown, 1, 0),
            "unicast, ethertype Unknown (0x1234), length 6: "
        );
        let mut other = unknown;
        other[0] = 0x42;
        assert!(print(&other, 1, 0).starts_with("0x42, ethertype Unknown"));
        let request = slarp(0, &[0; 10]);
        assert_eq!(
            print(&request, 1, 0),
            "bcast, ethertype Reverse ARP (0x8035), length 18: SLARP (length: 14), request"
        );
        assert_eq!(print_with(&request, 18, 0, 0).1, Some(4));
        // A frame shorter than its header counts the captured bytes.
        assert_eq!(
            print_with(&[0x0f, 0], 3, 0, 0),
            (" [|chdlc]".to_string(), Some(2))
        );
        assert_eq!(print_with(&[0x0f, 0, 8], 4, 0, 0).0, " [|chdlc]");
        let iso = [0x0f, 0, 0xfe, 0xfe, 0x83];
        assert_eq!(
            print_with(&iso, 5, 0, 0),
            (" [|chdlc]".to_string(), Some(5))
        );
    }

    #[test]
    fn slarp_requests_and_replies() {
        let reply = slarp(1, &[10, 0, 0, 1, 255, 255, 255, 252, 0, 0]);
        assert_eq!(
            print(&reply, 0, 0),
            "SLARP (length: 14), reply 10.0.0.1/255.255.255.252"
        );
        assert_eq!(
            print(&slarp(0, &[0; 9]), 0, 0),
            "SLARP (length: 13),  [|chdlc_slarp]"
        );
        assert_eq!(
            print_with(&slarp(0, &[0; 9]), 18, 0, 0).0,
            "SLARP (length: 14),  [|chdlc_slarp]"
        );
    }

    #[test]
    fn keepalives() {
        let head = "SLARP (length: 14), keepalive: mineseen=0x00000005, \
                    yourseen=0x00000002, reliability=0xffff";
        assert_eq!(print(&slarp(2, &KEEPALIVE), 0, 1), head);
        assert_eq!(
            print(&slarp(2, &KEEPALIVE), 0, 2),
            format!(
                "{head}
	0x0000:  0000 0005 0000 0002 ffff"
            )
        );
        // One day, one hour, one minute and one second and a half.
        let uptime = [&KEEPALIVE[..], &90_061_500u32.to_be_bytes()].concat();
        assert_eq!(
            print(&slarp(2, &uptime), 0, 1),
            head.replace("14", "18") + ", link uptime=1d1h1m1s"
        );
        let junk = [&uptime[..], &[0xab, 0xcd]].concat();
        let long = head.replace("14", "20") + ", link uptime=1d1h1m1s, (trailing junk: 2 bytes)";
        assert_eq!(print(&slarp(2, &junk), 0, 1), long);
        assert_eq!(
            print(&slarp(2, &junk), 0, 0),
            head.replace("14", "20") + ", link uptime=1d1h1m1s"
        );
        // With -vv the dump starts past the uptime, as the original moved
        // its pointer there.
        assert_eq!(print(&slarp(2, &junk), 0, 2), long + "\n\t0x0000:  abcd");
        assert_eq!(
            print_with(&slarp(2, &uptime[..12]), 22, 0, 0).0,
            head.replace("14", "18") + " [|chdlc_slarp]"
        );
    }

    #[test]
    fn unknown_codes() {
        let data = slarp(7, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let unknown = "SLARP (length: 14), 0x07 unknown\n\t0x0000:  0102 0304 0506 0708 090a";
        assert_eq!(print(&data, 0, 0), unknown);
        assert_eq!(print(&data, 0, 1), unknown);
        assert_eq!(print(&data, 0, 2), unknown);
        let mut big = data.clone();
        big[4] = 1;
        assert!(print(&big, 0, 0).starts_with("SLARP (length: 14), 0x1000007 unknown"));
    }

    #[test]
    fn damaged_frames_do_not_panic() {
        let junk = slarp(2, &[&KEEPALIVE[..], &[1, 2, 3, 4, 5, 6]].concat());
        let frames = [
            junk,
            slarp(1, &[0; 12]),
            slarp(9, &[0; 2]),
            vec![0x0f, 0, 0xfe, 0xfe, 0, 0x81, 0x81, 1, 2],
            vec![0x0f, 0, 0x08, 0, 0x45, 0, 0, 20],
            vec![0x0f, 0, 0x88, 0x47, 0, 0, 1, 0xff],
        ];
        for data in frames {
            for cut in 0..=data.len() {
                for len in [0, 3, 4, 18, 30, u32::MAX] {
                    for vflag in 0..3 {
                        print_with(&data[..cut], len, 1, vflag);
                        print_with(&data[..cut], len, 0, vflag);
                    }
                }
            }
        }
    }
}
