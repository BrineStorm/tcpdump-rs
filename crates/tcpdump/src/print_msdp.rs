// Copyright (c) 2001 William C. Fenner.
//                All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// The name of William C. Fenner may not be used to endorse or
// promote products derived from this software without specific prior
// written permission.  THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.

//! The Multicast Source Discovery Protocol of RFC 3618. print-msdp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{after, get_be_u16, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, trunc_here};
use crate::print_ip::ip_print;
use crate::util_print::nd_print_protocol;

const MSDP_TYPE_MAX: u8 = 7;

/// Prints the TLVs of an MSDP segment of `length` bytes. print-msdp.c,
/// msdp_print.
pub fn msdp_print(ndo: &mut Netdissect, sp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "msdp";
    nd_print!(ndo, ": ")?;
    nd_print_protocol(ndo)?;
    trunc_here(ndo, |ndo| msdp_tlvs(ndo, sp, length))
}

fn msdp_tlvs(ndo: &mut Netdissect, sp: &[u8], mut length: u32) -> Result<(), Goto> {
    // A segment that does not start with a TLV is not decoded.
    let ty = get_u8(sp, 0)?;
    let len = u32::from(get_be_u16(sp, 1)?);
    if !(3..=1500).contains(&len) || ty == 0 || ty > MSDP_TYPE_MAX {
        return Err(Goto::Trunc);
    }
    let mut off = 0;
    while length != 0 {
        if length < 3 {
            return Err(Goto::Trunc);
        }
        let ty = get_u8(sp, off)?;
        let len = u32::from(get_be_u16(sp, off + 1)?);
        if len > 1400 || ndo.vflag != 0 {
            nd_print!(ndo, " [len {len}]")?;
        }
        if len < 3 || length < len {
            return Err(Goto::Trunc);
        }
        match ty {
            1 | 3 => {
                let name = if ty == 1 { " SA" } else { " SA-Response" };
                nd_print!(ndo, "{name}")?;
                if len < 4 {
                    return Err(Goto::Trunc);
                }
                let entry_count = u32::from(get_u8(sp, off + 3)?);
                nd_print!(ndo, " {entry_count} entries")?;
                // The RP address, then the entries.
                if len < 8 {
                    return Err(Goto::Trunc);
                }
                tcheck_len_longjmp(sp, off + 4, 4)?;
                let entries = entry_count * 12;
                tcheck_len_longjmp(sp, off + 8, entries as usize)?;
                if len > 8 + entries {
                    // An encapsulated IP packet.
                    nd_print!(ndo, " [w/data]")?;
                    if ndo.vflag > 1 {
                        nd_print!(ndo, " ")?;
                        let data = after(sp, off + 8 + entries as usize);
                        ip_print(ndo, data, len - (8 + entries))?;
                    }
                }
            }
            2 => {
                // draft-ietf-msdp-spec-13
                nd_print!(ndo, " SA-Request")?;
                if len < 4 {
                    return Err(Goto::Trunc);
                }
                tcheck_len_longjmp(sp, off + 3, 1)?;
                if len < 8 {
                    return Err(Goto::Trunc);
                }
                if len != 8 {
                    nd_print!(ndo, "[len={len}] ")?;
                }
                let group = get_ipaddr_string(ndo, sp, off + 4)?;
                nd_print!(ndo, " for {group}")?;
            }
            4 => {
                nd_print!(ndo, " Keepalive")?;
                if len != 3 {
                    nd_print!(ndo, "[len={len}] ")?;
                }
            }
            5 => nd_print!(ndo, " Notification")?,
            _ => nd_print!(ndo, " [type={ty} len={len}]")?,
        }
        tcheck_len_longjmp(sp, off, len as usize)?;
        off += len as usize;
        length -= len;
    }
    Ok(())
}
