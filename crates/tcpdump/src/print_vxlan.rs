// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.
//
// Original code by Francesco Fondelli (francesco dot fondelli, gmail dot com)
//
// specification: RFC 7348

//! Virtual eXtensible Local Area Network, RFC 7348. print-vxlan.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u24, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print_ether::ether_print;
use crate::util_print::{bittok2str_nosep, nd_print_invalid, nd_print_protocol_caps};

const VXLAN_FLAGS: &[(u8, &str)] = &[(0x08, "I")];

const VXLAN_HDR_LEN: u32 = 8;

/// Prints a VXLAN header of 8 bytes and the Ethernet frame after it.
/// print-vxlan.c, vxlan_print.
pub fn vxlan_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "vxlan";
    nd_print_protocol_caps(ndo)?;
    if len < VXLAN_HDR_LEN {
        return nd_print_invalid(ndo);
    }
    let flags = get_u8(bp, 0)?;
    let names = bittok2str_nosep(VXLAN_FLAGS, flags.into());
    nd_print!(
        ndo,
        ", flags [{}] (0x{flags:02x}), ",
        names.as_deref().unwrap_or("invalid")
    )?;
    // Three reserved bytes before the VNI and one after it.
    let vni = get_be_u24(bp, 4)?;
    nd_print!(ndo, "vni {vni}\n")?;
    tcheck_len_longjmp(bp, 7, 1)?;
    let bp = after(bp, VXLAN_HDR_LEN as usize);
    let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
    ether_print(ndo, bp, len - VXLAN_HDR_LEN, caplen)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = vxlan_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn constants_and_the_table_match_the_original() {
        let source = read("print-vxlan.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_vxlan.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 1);
        assert_eq!(
            c_table_values(&source, "vxlan_flags", &defines),
            values(VXLAN_FLAGS)
        );
    }

    #[test]
    fn the_header() {
        assert_eq!(print(&[8; 7], 7).0, "VXLAN (invalid)");
        let (out, result) = print(&[0x08, 0, 0, 0, 0, 0x01, 0x02, 0], 20);
        assert_eq!(out, "VXLAN, flags [I] (0x08), vni 258\n [|ether]");
        assert!(result.is_ok());
        let (out, result) = print(&[0x10, 0, 0, 0, 0, 0, 1], 20);
        assert_eq!(out, "VXLAN, flags [invalid] (0x10), vni 1\n");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
