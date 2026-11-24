// Copyright (c) 2014 VMware, Inc. All Rights Reserved.
//
// Jesse Gross <jesse@nicira.com>
//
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

//! Generic Network Virtualization Encapsulation, draft-gross-geneve-02.
//! print-geneve.c.

#![deny(clippy::indexing_slicing)]

use crate::ethertype::ETHERTYPE_TEB;
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, tcheck, trunc_here};
use crate::print_ether::{ETHERTYPE_VALUES, ether_print, ethertype_print};
use crate::util_print::{bittok2str_nosep, nd_print_invalid, tok2str};

const VER_SHIFT: u8 = 6;
const HDR_OPTS_LEN_MASK: u8 = 0x3F;

const FLAG_OAM: u8 = 1 << 7;
const FLAG_CRITICAL: u8 = 1 << 6;
const FLAG_R1: u8 = 1 << 5;
const FLAG_R2: u8 = 1 << 4;
const FLAG_R3: u8 = 1 << 3;
const FLAG_R4: u8 = 1 << 2;
const FLAG_R5: u8 = 1 << 1;
const FLAG_R6: u8 = 1 << 0;

const OPT_TYPE_CRITICAL: u8 = 1 << 7;
const OPT_LEN_MASK: u8 = 0x1F;

const GENEVE_FLAG_VALUES: &[(u8, &str)] = &[
    (FLAG_OAM, "O"),
    (FLAG_CRITICAL, "C"),
    (FLAG_R1, "R1"),
    (FLAG_R2, "R2"),
    (FLAG_R3, "R3"),
    (FLAG_R4, "R4"),
    (FLAG_R5, "R5"),
    (FLAG_R6, "R6"),
];

/// The length of the fixed header.
const GENEVE_HDR_LEN: u32 = 8;

/// print-geneve.c, format_opt_class.
fn format_opt_class(opt_class: u16) -> &'static str {
    match opt_class {
        0x0100 => "Linux",
        0x0101 => "Open vSwitch",
        0x0102 => "Open Virtual Networking (OVN)",
        0x0103 => "In-band Network Telemetry (INT)",
        0x0104 => "VMware",
        0x0000..=0x00ff => "Standard",
        0xfff0..=0xffff => "Experimental",
        _ => "Unknown",
    }
}

/// Prints the options of `len` bytes. print-geneve.c, geneve_opts_print.
fn geneve_opts_print(ndo: &mut Netdissect, bp: &[u8], mut len: u32) -> PrintResult {
    let mut sep = "";
    let mut off = 0usize;
    while len > 0 {
        nd_print!(ndo, "{sep}")?;
        sep = ", ";
        let opt_class = get_be_u16(bp, off)?;
        let opt_type = get_u8(bp, off + 2)?;
        // At most 4 + 31 * 4, which fits the uint8_t of the original.
        let opt_len = 4 + u32::from(get_u8(bp, off + 3)? & OPT_LEN_MASK) * 4;
        nd_print!(
            ndo,
            "class {} (0x{opt_class:x}) type 0x{opt_type:x}{} len {opt_len}",
            format_opt_class(opt_class),
            if opt_type & OPT_TYPE_CRITICAL != 0 {
                "(C)"
            } else {
                ""
            }
        )?;
        if opt_len > len {
            return Ok(nd_print!(ndo, " [bad length]")?);
        }
        if ndo.vflag > 1 && opt_len > 4 {
            nd_print!(ndo, " data")?;
            for i in (4..opt_len).step_by(4) {
                let word = get_be_u32(bp, off + i as usize)?;
                nd_print!(ndo, " {word:08x}")?;
            }
        }
        off += opt_len as usize;
        len -= opt_len;
    }
    Ok(())
}

/// Prints a Geneve header and the packet after it. print-geneve.c,
/// geneve_print.
pub fn geneve_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| geneve_print_body(ndo, bp, len))
}

fn geneve_print_body(ndo: &mut Netdissect, bp: &[u8], len: u32) -> Result<(), Goto> {
    ndo.protocol = "geneve";
    nd_print!(ndo, "Geneve")?;
    if len < GENEVE_HDR_LEN {
        nd_print!(ndo, " [length {len} < 8]")?;
        return Ok(nd_print_invalid(ndo)?);
    }
    tcheck(bp, 0, GENEVE_HDR_LEN as usize)?;
    let ver_opt = get_u8(bp, 0)?;
    let version = ver_opt >> VER_SHIFT;
    if version != 0 {
        return Ok(nd_print!(ndo, " ERROR: unknown-version {version}")?);
    }
    let flags = get_u8(bp, 1)?;
    let prot = get_be_u16(bp, 2)?;
    let vni = get_be_u24(bp, 4)?;
    let reserved = get_u8(bp, 7)?;
    let mut len = len - GENEVE_HDR_LEN;
    let names = bittok2str_nosep(GENEVE_FLAG_VALUES, flags.into());
    nd_print!(ndo, ", Flags [{}]", names.as_deref().unwrap_or("none"))?;
    nd_print!(ndo, ", vni 0x{vni:x}")?;
    if reserved != 0 {
        nd_print!(ndo, ", rsvd 0x{reserved:x}")?;
    }
    if ndo.eflag != 0 {
        let name = tok2str(ETHERTYPE_VALUES, prot).unwrap_or("unknown");
        nd_print!(ndo, ", proto {name} (0x{prot:04x})")?;
    }
    let opts_len = u32::from(ver_opt & HDR_OPTS_LEN_MASK) * 4;
    if len < opts_len {
        return Ok(nd_print!(
            ndo,
            " truncated-geneve - {} bytes missing",
            opts_len - len
        )?);
    }
    let bp = after(bp, GENEVE_HDR_LEN as usize);
    tcheck(bp, 0, opts_len as usize)?;
    if opts_len > 0 {
        nd_print!(ndo, ", options [")?;
        if ndo.vflag != 0 {
            geneve_opts_print(ndo, bp, opts_len)?;
        } else {
            nd_print!(ndo, "{opts_len} bytes")?;
        }
        nd_print!(ndo, "]")?;
    }
    let bp = after(bp, opts_len as usize);
    len -= opts_len;
    nd_print!(ndo, "{}", if ndo.vflag < 1 { ": " } else { "\n\t" })?;
    let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
    if !ethertype_print(ndo, prot, bp, len, caplen, None, None)? {
        if prot == ETHERTYPE_TEB {
            ether_print(ndo, bp, len, caplen)?;
        } else {
            nd_print!(ndo, "geneve-proto-0x{prot:x}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], len: u32, vflag: u32, eflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.eflag = eflag;
            result = geneve_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8], vflag: u32, eflag: u32) -> String {
        let len = u32::try_from(data.len()).expect("length");
        let (out, result) = print(data, len, vflag, eflag);
        assert!(result.is_ok(), "{out}");
        out
    }

    #[test]
    fn constants_and_the_table_match_the_original() {
        let source = read("print-geneve.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_geneve.rs"));
        for (name, value) in &constants {
            if *name != "GENEVE_HDR_LEN" {
                assert_eq!(defines.get(name), Some(value), "{name}");
            }
        }
        assert_eq!(constants.len(), 13);
        assert_eq!(
            c_table_values(&source, "geneve_flag_values", &defines),
            values(GENEVE_FLAG_VALUES)
        );
    }

    #[test]
    fn option_classes() {
        assert_eq!(format_opt_class(0), "Standard");
        assert_eq!(format_opt_class(0xff), "Standard");
        assert_eq!(format_opt_class(0x0102), "Open Virtual Networking (OVN)");
        assert_eq!(format_opt_class(0x0105), "Unknown");
        assert_eq!(format_opt_class(0xfff0), "Experimental");
    }

    #[test]
    fn header_and_options() {
        // From geneve-vv.out, an option of 8 bytes and an unknown protocol.
        let data = [
            2, 0x40, 0x12, 0x34, 0, 0, 0x0a, 0, 0, 0, 0x80, 1, 0, 0, 0, 0x0c,
        ];
        assert_eq!(
            whole(&data, 2, 0),
            "Geneve, Flags [C], vni 0xa, options [class Standard (0x0) type 0x80(C) len 8 data 0000000c]\n\tgeneve-proto-0x1234"
        );
        assert_eq!(
            whole(&data, 0, 1),
            "Geneve, Flags [C], vni 0xa, proto unknown (0x1234), options [8 bytes]: geneve-proto-0x1234"
        );
        let mut bad = data;
        bad[11] = 2;
        assert_eq!(
            whole(&bad, 1, 0),
            "Geneve, Flags [C], vni 0xa, options [class Standard (0x0) type 0x80(C) len 12 [bad length]]\n\tgeneve-proto-0x1234"
        );
    }

    #[test]
    fn bad_headers() {
        assert_eq!(whole(&[0; 7], 0, 0), "Geneve [length 7 < 8] (invalid)");
        assert_eq!(
            whole(&[0x40, 0, 0, 0, 0, 0, 0, 0], 0, 0),
            "Geneve ERROR: unknown-version 1"
        );
        assert_eq!(
            whole(&[3, 0xff, 0x12, 0x34, 0, 0, 1, 9, 0, 0], 0, 0),
            "Geneve, Flags [OCR1R2R3R4R5R6], vni 0x1, rsvd 0x9 truncated-geneve - 10 bytes missing"
        );
        let (out, result) = print(&[1, 0, 0x12, 0x34, 0, 0, 1, 0, 0], 12, 0, 0);
        // ND_TCHECK_LEN goes to the label, which marks the cut and returns
        // normally.
        assert_eq!(out, "Geneve, Flags [none], vni 0x1 [|geneve]");
        assert!(result.is_ok());
    }
}
