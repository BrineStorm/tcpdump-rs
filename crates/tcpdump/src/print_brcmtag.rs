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

//! Broadcom Ethernet switch tags. print-brcmtag.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print_ether::{ether_print, ether_switch_tag_print};
use crate::util_print::tok2str;

const BRCM_TAG_LEN: u32 = 4;
const BRCM_OPCODE_SHIFT: u8 = 5;

// Ingress fields.
const BRCM_IG_TC_SHIFT: u8 = 2;
const BRCM_IG_TC_MASK: u8 = 0x7;
const BRCM_IG_TE_MASK: u8 = 0x3;
const BRCM_IG_TS_SHIFT: u8 = 7;
const BRCM_IG_DSTMAP_MASK: u16 = 0x1ff;

// Egress fields.
const BRCM_EG_TC_SHIFT: u8 = 5;
const BRCM_EG_TC_MASK: u8 = 0x7;
const BRCM_EG_PID_MASK: u8 = 0x1f;

const BRCM_TAG_TE_VALUES: &[(u8, &str)] =
    &[(0, "None"), (1, "Untag"), (2, "Header"), (3, "Reserved")];

const BRCM_TAG_RC_VALUES: &[(u8, &str)] = &[
    (1, "mirror"),
    (2, "MAC learning"),
    (4, "switching"),
    (8, "prot term"),
    (16, "prot snoop"),
    (32, "exception"),
];

/// print-brcmtag.c, brcm_tag_print.
fn brcm_tag_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    tcheck_len_longjmp(bp, 0, BRCM_TAG_LEN as usize)?;
    let (tag0, tag1) = (get_u8(bp, 0)?, get_u8(bp, 1)?);
    let (tag2, tag3) = (get_u8(bp, 2)?, get_u8(bp, 3)?);
    nd_print!(ndo, "BRCM tag OP: {}", if tag0 != 0 { "IG" } else { "EG" })?;
    if tag0 & (1 << BRCM_OPCODE_SHIFT) != 0 {
        // An ingress tag.
        let tc = (tag1 >> BRCM_IG_TC_SHIFT) & BRCM_IG_TC_MASK;
        nd_print!(ndo, ", TC: {tc}")?;
        let te = tok2str(BRCM_TAG_TE_VALUES, tag1 & BRCM_IG_TE_MASK).unwrap_or("unknown");
        nd_print!(ndo, ", TE: {te}")?;
        nd_print!(ndo, ", TS: {}", tag1 >> BRCM_IG_TS_SHIFT)?;
        let dst_map = u16::from_be_bytes([tag2, tag3]) & BRCM_IG_DSTMAP_MASK;
        nd_print!(ndo, ", DST map: 0x{dst_map:04x}")?;
    } else {
        // An egress tag.
        nd_print!(ndo, ", CID: {tag1}")?;
        let rc = tok2str(BRCM_TAG_RC_VALUES, tag2).unwrap_or("reserved");
        nd_print!(ndo, ", RC: {rc}")?;
        let tc = (tag3 >> BRCM_EG_TC_SHIFT) & BRCM_EG_TC_MASK;
        nd_print!(ndo, ", TC: {tc}")?;
        nd_print!(ndo, ", port: {}", tag3 & BRCM_EG_PID_MASK)?;
    }
    nd_print!(ndo, ", ")
}

/// The printer for `DLT_DSA_TAG_BRCM`, a tag after the addresses.
/// print-brcmtag.c, brcm_tag_if_print.
pub fn brcm_tag_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "brcm-tag";
    let hdrlen = ether_switch_tag_print(ndo, p, h.len, h.caplen, (brcm_tag_print, BRCM_TAG_LEN))?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// The printer for `DLT_DSA_TAG_BRCM_PREPEND`, a tag before the Ethernet
/// frame. print-brcmtag.c, brcm_tag_prepend_if_print.
pub fn brcm_tag_prepend_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "brcm-tag-prepend";
    tcheck_len_longjmp(p, 0, BRCM_TAG_LEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(BRCM_TAG_LEN);
    if ndo.eflag != 0 {
        brcm_tag_print(ndo, p)?;
    }
    // The lengths are unsigned in the original and wrap around the same.
    let length = h.len.wrapping_sub(BRCM_TAG_LEN);
    let caplen = h.caplen.wrapping_sub(BRCM_TAG_LEN);
    let hdrlen = ether_print(ndo, after(p, BRCM_TAG_LEN as usize), length, caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8]) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = brcm_tag_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-brcmtag.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_brcmtag.rs"));
        assert_eq!(constants.len(), 10);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(BRCM_TAG_TE_VALUES),
            c_table_values(&source, "brcm_tag_te_values", &defines)
        );
        assert_eq!(
            values(BRCM_TAG_RC_VALUES),
            c_table_values(&source, "brcm_tag_rc_values", &defines)
        );
    }

    #[test]
    fn tags() {
        let (text, result) = print(&[0x20, 0x9e, 0x01, 0x23]);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "BRCM tag OP: IG, TC: 7, TE: Header, TS: 1, DST map: 0x0123, "
        );
        let (text, _) = print(&[0x00, 0x05, 0x04, 0xe3]);
        assert_eq!(
            text,
            "BRCM tag OP: EG, CID: 5, RC: switching, TC: 7, port: 3, "
        );
        // A nonzero byte without the ingress bit is still printed as IG.
        let (text, _) = print(&[0x40, 0xff, 0x03, 0x00]);
        assert_eq!(
            text,
            "BRCM tag OP: IG, CID: 255, RC: reserved, TC: 0, port: 0, "
        );
        let (text, result) = print(&[0x20, 0, 0]);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
