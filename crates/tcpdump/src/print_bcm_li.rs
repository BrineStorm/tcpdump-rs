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

//! Broadcom lawful intercept shim. print-bcm-li.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print_ether::ether_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::util_print::{nd_print_invalid, tok2str};

const BCM_LI_SHIM_LEN: u32 = 4;

const BCM_LI_DIRECTION_VALUES: &[(u32, &str)] = &[(1, "unused"), (2, "egress"), (3, "ingress")];

const BCM_LI_PKT_TYPE_UNDECIDED: u32 = 4;
const BCM_LI_PKT_TYPE_IPV4: u32 = 5;
const BCM_LI_PKT_TYPE_IPV6: u32 = 6;
const BCM_LI_PKT_TYPE_ETHERNET: u32 = 7;

const BCM_LI_PKT_TYPE_VALUES: &[(u32, &str)] = &[
    (BCM_LI_PKT_TYPE_UNDECIDED, "undecided"),
    (BCM_LI_PKT_TYPE_IPV4, "ipv4"),
    (BCM_LI_PKT_TYPE_IPV6, "ipv6"),
    (BCM_LI_PKT_TYPE_ETHERNET, "ethernet"),
];

const BCM_LI_PKT_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "single VLAN tag"),
    (2, "double VLAN tag"),
    (3, "untagged"),
];

/// Prints the shim and the packet after it from the `length` bytes at
/// `bp`. print-bcm-li.c, bcm_li_print.
pub fn bcm_li_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "bcm_li";
    if length < BCM_LI_SHIM_LEN {
        nd_print!(ndo, " (length {length} < {BCM_LI_SHIM_LEN})")?;
        return nd_print_invalid(ndo);
    }
    let shim = get_be_u32(bp, 0)?;
    let direction = (shim >> 29) & 0x7;
    let pkt_type = (shim >> 25) & 0xf;
    let pkt_subtype = (shim >> 22) & 0x7;
    let li_id = shim & 0x3f_ffff;
    let length = length - BCM_LI_SHIM_LEN;
    let bp = after(bp, BCM_LI_SHIM_LEN as usize);
    let around = if ndo.vflag != 0 { "\n    " } else { "" };
    nd_print!(
        ndo,
        "{around}BCM-LI-SHIM: direction {}, pkt-type {}, pkt-subtype {}, li-id {li_id}{around}",
        tok2str(BCM_LI_DIRECTION_VALUES, direction).unwrap_or("unknown"),
        tok2str(BCM_LI_PKT_TYPE_VALUES, pkt_type).unwrap_or("unknown"),
        tok2str(BCM_LI_PKT_SUBTYPE_VALUES, pkt_subtype).unwrap_or("unknown")
    )?;
    if ndo.vflag == 0 {
        return Ok(tcheck_len_longjmp(bp, 0, length as usize)?);
    }
    match pkt_type {
        BCM_LI_PKT_TYPE_ETHERNET => {
            let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
            ether_print(ndo, bp, length, caplen).map(|_| ())
        }
        BCM_LI_PKT_TYPE_IPV4 => ip_print(ndo, bp, length),
        BCM_LI_PKT_TYPE_IPV6 => ip6_print(ndo, bp, length),
        // The first nibble tells the version of IP.
        BCM_LI_PKT_TYPE_UNDECIDED => match get_u8(bp, 0)? >> 4 {
            4 => ip_print(ndo, bp, length),
            6 => ip6_print(ndo, bp, length),
            _ => nd_print!(ndo, "unknown payload"),
        },
        _ => nd_print_invalid(ndo),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            result = bcm_li_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn shim(direction: u32, pkt_type: u32, subtype: u32, li_id: u32) -> Vec<u8> {
        (direction << 29 | pkt_type << 25 | subtype << 22 | li_id)
            .to_be_bytes()
            .to_vec()
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-bcm-li.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_bcm_li.rs"));
        assert_eq!(constants.len(), 5);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(BCM_LI_DIRECTION_VALUES), "bcm_li_direction_values"),
            (values(BCM_LI_PKT_TYPE_VALUES), "bcm_li_pkt_type_values"),
            (
                values(BCM_LI_PKT_SUBTYPE_VALUES),
                "bcm_li_pkt_subtype_values",
            ),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    #[test]
    fn shim_fields() {
        let mut data = shim(3, 4, 3, 0x3f_ffff);
        data.push(0x10);
        let (text, result) = print_with(&data, 5, 0);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "BCM-LI-SHIM: direction ingress, pkt-type undecided, pkt-subtype untagged, \
             li-id 4194303"
        );
        let (text, result) = print_with(&data, 5, 1);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "\n    BCM-LI-SHIM: direction ingress, pkt-type undecided, pkt-subtype untagged, \
             li-id 4194303\n    unknown payload"
        );
        let (text, _) = print_with(&shim(0, 9, 0, 1), 4, 1);
        assert_eq!(
            text,
            "\n    BCM-LI-SHIM: direction unknown, pkt-type unknown, pkt-subtype unknown, \
             li-id 1\n     (invalid)"
        );
    }

    #[test]
    fn short_packets() {
        let (text, result) = print_with(&[0; 3], 3, 0);
        assert!(result.is_ok());
        assert_eq!(text, " (length 3 < 4) (invalid)");
        assert!(matches!(print_with(&[0; 3], 9, 0).1, Err(Stop::Truncated)));
        // Without -v the payload must be captured whole.
        let (text, result) = print_with(&shim(2, 5, 1, 7), 9, 0);
        assert!(text.ends_with("li-id 7"), "{text}");
        assert!(matches!(result, Err(Stop::Truncated)));
        // The guess of the IP version reads the first byte.
        let (_, result) = print_with(&shim(2, 4, 1, 7), 9, 1);
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
