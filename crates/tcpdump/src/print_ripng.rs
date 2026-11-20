// Copyright (c) 1989, 1990, 1991, 1993, 1994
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
// specification: RFC 2080

//! RIPng, the Routing Information Protocol for IPv6, RFC 2080.
//! print-ripng.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ip6addr_string;
use crate::extract::{get_be_u16, get_bytes, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, nd_print_protocol};

const RIP6_VERSION: u8 = 1;
const RIP6_REQUEST: u8 = 1;
const RIP6_RESPONSE: u8 = 2;

const HOPCNT_INFINITY6: u8 = 16;

/// struct netinfo6, one route entry.
struct NetInfo6;

impl NetInfo6 {
    const DEST: usize = 0;
    const TAG: usize = 16;
    const PLEN: usize = 18;
    const METRIC: usize = 19;
    const SIZE: u32 = 20;
}

/// struct rip6 without its first entry,
/// `sizeof(struct rip6) - sizeof(struct netinfo6)` in the original.
struct Rip6;

impl Rip6 {
    const CMD: usize = 0;
    const VERS: usize = 1;
    const NETS: usize = 4;
    const HDR_LEN: u32 = 4;
}

/// Prints the entry at `off`. print-ripng.c, rip6_entry_print.
fn rip6_entry_print(
    ndo: &mut Netdissect,
    dat: &[u8],
    off: usize,
    print_metric: bool,
) -> PrintResult {
    let dest = get_ip6addr_string(ndo, dat, off + NetInfo6::DEST)?;
    let plen = get_u8(dat, off + NetInfo6::PLEN)?;
    nd_print!(ndo, "{dest}/{plen}")?;
    let tag = get_be_u16(dat, off + NetInfo6::TAG)?;
    if tag != 0 {
        nd_print!(ndo, " [{tag}]")?;
    }
    let metric = get_u8(dat, off + NetInfo6::METRIC)?;
    if metric != 0 && print_metric {
        nd_print!(ndo, " ({metric})")?;
    }
    Ok(())
}

/// Prints the route entries of a request or a response.
fn entries_print(
    ndo: &mut Netdissect,
    dat: &[u8],
    mut length_left: u32,
    print_metric: bool,
) -> PrintResult {
    let mut off = Rip6::NETS;
    while length_left >= NetInfo6::SIZE {
        nd_print!(ndo, "{}", if ndo.vflag > 1 { "\n\t" } else { " " })?;
        rip6_entry_print(ndo, dat, off, print_metric)?;
        length_left -= NetInfo6::SIZE;
        off += NetInfo6::SIZE as usize;
    }
    if length_left != 0 {
        return nd_print_invalid(ndo);
    }
    Ok(())
}

/// Prints a RIPng message of `length` bytes. print-ripng.c, ripng_print.
pub fn ripng_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ripng";
    let vers = get_u8(dat, Rip6::VERS)?;
    if vers != RIP6_VERSION {
        nd_print_protocol(ndo)?;
        nd_print!(ndo, " [version {vers}, must be {RIP6_VERSION}]")?;
        return nd_print_invalid(ndo);
    }
    let cmd = get_u8(dat, Rip6::CMD)?;
    let (name, print_metric) = match cmd {
        RIP6_REQUEST => ("req", false),
        RIP6_RESPONSE => ("resp", true),
        _ => {
            nd_print!(ndo, " ripng-{cmd} ?? {length}")?;
            return nd_print_invalid(ndo);
        }
    };
    if length < Rip6::HDR_LEN {
        return nd_print_invalid(ndo);
    }
    let length_left = length - Rip6::HDR_LEN;
    let j = length_left / NetInfo6::SIZE;
    if cmd == RIP6_REQUEST && j == 1 {
        let metric = get_u8(dat, Rip6::NETS + NetInfo6::METRIC)?;
        // The address comes before the metric, so it was captured.
        if metric == HOPCNT_INFINITY6
            && get_bytes(dat, Rip6::NETS + NetInfo6::DEST, 16)?
                .iter()
                .all(|&b| b == 0)
        {
            return nd_print!(ndo, " ripng-req dump");
        }
    }
    if j * NetInfo6::SIZE != length_left {
        nd_print!(ndo, " ripng-{name} {j}[{length}]:")?;
    } else {
        nd_print!(ndo, " ripng-{name} {j}:")?;
    }
    entries_print(ndo, dat, length_left, print_metric)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_struct_size, module_constants, read};

    fn print(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            result = ripng_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8], vflag: u32) -> String {
        let len = u32::try_from(data.len()).expect("length");
        let (out, result) = print(data, len, vflag);
        assert!(result.is_ok(), "{out}");
        out
    }

    fn entry(last: u8, tag: u16, plen: u8, metric: u8) -> Vec<u8> {
        let mut data = vec![0x20, 0x01, 0x0d, 0xb8];
        data.resize(15, 0);
        data.push(last);
        data.extend_from_slice(&tag.to_be_bytes());
        data.push(plen);
        data.push(metric);
        data
    }

    #[test]
    fn constants_and_sizes_match_the_original() {
        let source = read("print-ripng.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_ripng.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 4);
        assert_eq!(c_struct_size(&source, "netinfo6"), NetInfo6::SIZE);
    }

    #[test]
    fn requests_and_responses() {
        let mut dump = vec![1, 1, 0, 0];
        dump.extend_from_slice(&[0; 19]);
        dump.push(16);
        assert_eq!(whole(&dump, 0), " ripng-req dump");

        let mut data = vec![2, 1, 0, 0];
        data.extend(entry(1, 0, 64, 1));
        data.extend(entry(2, 7, 48, 0));
        assert_eq!(
            whole(&data, 0),
            " ripng-resp 2: 2001:db8::1/64 (1) 2001:db8::2/48 [7]"
        );
        data.splice(..1, [1]);
        assert_eq!(
            whole(&data, 2),
            " ripng-req 2:\n\t2001:db8::1/64\n\t2001:db8::2/48 [7]"
        );
        data.push(0);
        assert_eq!(
            whole(&data, 0),
            " ripng-req 2[45]: 2001:db8::1/64 2001:db8::2/48 [7] (invalid)"
        );
    }

    #[test]
    fn bad_messages() {
        // hoobr_ripng_print.out.
        assert_eq!(whole(b"0000", 0), "ripng [version 48, must be 1] (invalid)");
        assert_eq!(whole(&[3, 1, 0, 0], 0), " ripng-3 ?? 4 (invalid)");
        assert_eq!(print(&[2, 1, 0, 0], 3, 0).0, " (invalid)");
        let (out, result) = print(&[2, 1, 0, 0, 0x20], 24, 0);
        assert_eq!(out, " ripng-resp 1: ");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
