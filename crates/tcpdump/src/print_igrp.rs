// Copyright (c) 1996, 1997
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
// Initial contribution from Francis Dupont (francis.dupont@inria.fr)

//! The Interior Gateway Routing Protocol of Cisco. print-igrp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u24, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, tok2str_or_else};

const IGRP_UPDATE: u8 = 1;
const IGRP_REQUEST: u8 = 2;
const IGRP_RTE_SIZE: u32 = 14;

/// The offsets of the fields of struct igrphdr.
struct Hdr;

impl Hdr {
    const VOP: usize = 0;
    const ED: usize = 1;
    const AS: usize = 2;
    const NI: usize = 4;
    const NS: usize = 6;
    const NX: usize = 8;
    const SUM: usize = 10;
    const SIZE: u32 = 12;
}

/// The offsets of the fields of struct igrprte after the 3 bytes of the
/// network.
struct Rte;

impl Rte {
    const DLY: usize = 3;
    const BW: usize = 6;
    const MTU: usize = 9;
    const REL: usize = 11;
    const LD: usize = 12;
    const HCT: usize = 13;
}

const OP2STR: &[(u8, &str)] = &[(IGRP_UPDATE, "update"), (IGRP_REQUEST, "request")];

/// Prints the metrics of the routing entry at `p`. print-igrp.c,
/// igrp_entry_print.
fn igrp_entry_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let delay = get_be_u24(bp, p + Rte::DLY)?;
    let bandwidth = get_be_u24(bp, p + Rte::BW)?;
    let metric = (bandwidth + delay).min(0xffffff);
    let mtu = get_be_u16(bp, p + Rte::MTU)?;
    let rate = 10_000_000u32.checked_div(bandwidth).unwrap_or(0);
    nd_print!(
        ndo,
        " d={} b={rate} r={} l={} M={metric} mtu={mtu} in {} hops",
        10 * delay,
        get_u8(bp, p + Rte::REL)?,
        get_u8(bp, p + Rte::LD)?,
        get_u8(bp, p + Rte::HCT)?
    )
}

/// Prints an IGRP message of `length` bytes. print-igrp.c, igrp_print.
pub fn igrp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "igrp";
    nd_print!(ndo, "igrp:")?;
    let mut nint = get_be_u16(bp, Hdr::NI)?;
    let mut nsys = get_be_u16(bp, Hdr::NS)?;
    let mut next = get_be_u16(bp, Hdr::NX)?;
    let vop = get_u8(bp, Hdr::VOP)?;
    let op = tok2str_or_else(OP2STR, vop & 0x0f, |op| format!("op-#{op}"));
    nd_print!(
        ndo,
        " {op} V{} edit={} AS={} ({nint}/{nsys}/{next})",
        (vop & 0xf0) >> 4,
        get_u8(bp, Hdr::ED)?,
        get_be_u16(bp, Hdr::AS)?
    )?;
    let cksum = get_be_u16(bp, Hdr::SUM)?;
    if ndo.vflag != 0 {
        nd_print!(ndo, " checksum=0x{cksum:04x}")?;
    }
    // The length is unsigned in the original and wraps around the same.
    let mut length = length.wrapping_sub(Hdr::SIZE);
    let mut p = Hdr::SIZE as usize;
    while length >= IGRP_RTE_SIZE {
        let net0 = get_u8(bp, p)?;
        let net1 = get_u8(bp, p + 1)?;
        let net2 = get_u8(bp, p + 2)?;
        if nint > 0 {
            nd_print!(ndo, " *.{net0}.{net1}.{net2}")?;
            nint -= 1;
        } else if nsys > 0 {
            nd_print!(ndo, " {net0}.{net1}.{net2}.0")?;
            nsys -= 1;
        } else if next > 0 {
            nd_print!(ndo, " X{net0}.{net1}.{net2}.0")?;
            next -= 1;
        } else {
            nd_print!(ndo, " [extra bytes {length}]")?;
            break;
        }
        igrp_entry_print(ndo, bp, p)?;
        p += IGRP_RTE_SIZE as usize;
        length -= IGRP_RTE_SIZE;
    }
    if nint != 0 || nsys != 0 || next != 0 || length != 0 {
        nd_print_invalid(ndo)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = igrp_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// A header of an update with `counts` of interior, system and
    /// exterior routes.
    fn header(counts: [u8; 3]) -> Vec<u8> {
        vec![
            0x11, 7, 0, 100, 0, counts[0], 0, counts[1], 0, counts[2], 0xab, 0xcd,
        ]
    }

    #[test]
    fn constants_tables_and_sizes_match_the_original() {
        let source = read("print-igrp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_igrp.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 3);
        assert_eq!(c_struct_size(&source, "igrphdr"), Hdr::SIZE);
        assert_eq!(c_struct_size(&source, "igrprte"), IGRP_RTE_SIZE);
        assert_eq!(values(OP2STR), c_table_values(&source, "op2str", &defines));
    }

    #[test]
    fn routes_are_printed_by_their_kind() {
        let mut data = header([1, 1, 1]);
        for net in [1u8, 2, 3] {
            // A delay of 2, a bandwidth of 1000, an MTU of 1500, and
            // reliability, load and hops.
            data.extend_from_slice(&[10, 0, net, 0, 0, 2, 0, 0x03, 0xe8, 0x05, 0xdc, 255, 1, net]);
        }
        let route = |kind: &str, hops: u8| {
            format!(" {kind} d=20 b=10000 r=255 l=1 M=1002 mtu=1500 in {hops} hops")
        };
        let expected = "igrp: update V1 edit=7 AS=100 (1/1/1) checksum=0xabcd".to_string()
            + &route("*.10.0.1", 1)
            + &route("10.0.2.0", 2)
            + &route("X10.0.3.0", 3);
        assert_eq!(print(&data, 54, 1).0, expected);
    }

    #[test]
    fn extra_bytes_and_missing_routes_are_invalid() {
        let mut data = header([0, 0, 0]);
        data.extend_from_slice(&[0; 14]);
        assert_eq!(
            print(&data, 26, 0).0,
            "igrp: update V1 edit=7 AS=100 (0/0/0) [extra bytes 14] (invalid)"
        );
        let mut data = header([0, 2, 0]);
        data.splice(0..1, [0x13]);
        data.extend_from_slice(&[1, 2, 3, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            print(&data, 26, 0).0,
            "igrp: op-#3 V1 edit=7 AS=100 (0/2/0) 1.2.3.0 d=10 b=0 r=0 l=0 M=1 mtu=0 in 0 hops \
             (invalid)"
        );
    }

    #[test]
    fn a_cut_route_stops() {
        let mut data = header([1, 0, 0]);
        data.extend_from_slice(&[1, 2, 3, 0, 0]);
        let (out, result) = print(&data, 26, 0);
        assert_eq!(out, "igrp: update V1 edit=7 AS=100 (1/0/0) *.1.2.3");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
