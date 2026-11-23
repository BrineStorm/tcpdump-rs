// Copyright (c) 1998-2006 The TCPDUMP project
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
//
// Original code by Hannes Gredler (hannes@gredler.at)

//! The Multi-Point Control Protocol of Ethernet in the first mile, IEEE
//! 802.3ah. print-mpcp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{bittok2str_or, print_unknown_data, tok2str};

/// The size of struct mpcp_common_header_t.
const MPCP_COMMON_HEADER_LEN: usize = 6;

const MPCP_OPCODE_PAUSE: u16 = 0x0001;
const MPCP_OPCODE_GATE: u16 = 0x0002;
const MPCP_OPCODE_REPORT: u16 = 0x0003;
const MPCP_OPCODE_REG_REQ: u16 = 0x0004;
const MPCP_OPCODE_REG: u16 = 0x0005;
const MPCP_OPCODE_REG_ACK: u16 = 0x0006;

const MPCP_OPCODE_VALUES: &[(u16, &str)] = &[
    (MPCP_OPCODE_PAUSE, "Pause"),
    (MPCP_OPCODE_GATE, "Gate"),
    (MPCP_OPCODE_REPORT, "Report"),
    (MPCP_OPCODE_REG_REQ, "Register Request"),
    (MPCP_OPCODE_REG, "Register"),
    (MPCP_OPCODE_REG_ACK, "Register ACK"),
];

const MPCP_GRANT_NUMBER_MASK: u8 = 0x7;

const MPCP_GRANT_FLAG_VALUES: &[(u8, &str)] = &[
    (0x08, "Discovery"),
    (0x10, "Force Grant #1"),
    (0x20, "Force Grant #2"),
    (0x40, "Force Grant #3"),
    (0x80, "Force Grant #4"),
];

/// The size of struct mpcp_grant_t.
const MPCP_GRANT_LEN: usize = 6;

const MPCP_REG_REQ_FLAG_VALUES: &[(u8, &str)] = &[(1, "Register"), (3, "De-Register")];

const MPCP_REG_FLAG_VALUES: &[(u8, &str)] = &[
    (1, "Re-Register"),
    (2, "De-Register"),
    (3, "ACK"),
    (4, "NACK"),
];

const MPCP_REPORT_BITMAP_VALUES: &[(u8, &str)] = &[
    (0x01, "Q0"),
    (0x02, "Q1"),
    (0x04, "Q2"),
    (0x08, "Q3"),
    (0x10, "Q4"),
    (0x20, "Q5"),
    (0x40, "Q6"),
    (0x80, "Q7"),
];

/// A row with the value 0 never matches in `bittok2str`, so "NACK" never
/// prints, like in the original.
const MPCP_REG_ACK_FLAG_VALUES: &[(u8, &str)] = &[(0, "NACK"), (1, "ACK")];

/// Prints an MPCP frame of `length` bytes. print-mpcp.c, mpcp_print.
pub fn mpcp_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "mpcp";
    let opcode = get_be_u16(pptr, 0)?;
    let timestamp = get_be_u32(pptr, 2)?;
    match tok2str(MPCP_OPCODE_VALUES, opcode) {
        Some(name) => nd_print!(ndo, "MPCP, Opcode {name}")?,
        None => nd_print!(ndo, "MPCP, Opcode Unknown ({opcode})")?,
    }
    if opcode != MPCP_OPCODE_PAUSE {
        nd_print!(ndo, ", Timestamp {timestamp} ticks")?;
    }
    nd_print!(ndo, ", length {length}")?;
    if ndo.vflag == 0 {
        return Ok(());
    }

    let mut tptr = MPCP_COMMON_HEADER_LEN;
    match opcode {
        MPCP_OPCODE_PAUSE => {}
        MPCP_OPCODE_GATE => {
            let first = get_u8(pptr, tptr)?;
            let grant_numbers = first & MPCP_GRANT_NUMBER_MASK;
            let flags = bittok2str_or(
                MPCP_GRANT_FLAG_VALUES,
                (first & !MPCP_GRANT_NUMBER_MASK).into(),
                "?",
            );
            nd_print!(ndo, "\n\tGrant Numbers {grant_numbers}, Flags [ {flags} ]")?;
            tptr += 1;
            for grant in 1..=grant_numbers {
                let (start, duration) = (get_be_u32(pptr, tptr)?, get_be_u16(pptr, tptr + 4)?);
                nd_print!(
                    ndo,
                    "\n\tGrant #{grant}, Start-Time {start} ticks, duration {duration} ticks"
                )?;
                tptr += MPCP_GRANT_LEN;
            }
            nd_print!(ndo, "\n\tSync-Time {} ticks", get_be_u16(pptr, tptr)?)?;
        }
        MPCP_OPCODE_REPORT => {
            let queue_sets = get_u8(pptr, tptr)?;
            tptr += 1;
            nd_print!(ndo, "\n\tTotal Queue-Sets {queue_sets}")?;
            // The original counts from 1 below the total and prints the
            // total as the number of each set.
            for _ in 1..queue_sets {
                let mut report_bitmap = get_u8(pptr, tptr)?;
                let bitmap =
                    bittok2str_or(MPCP_REPORT_BITMAP_VALUES, report_bitmap.into(), "Unknown");
                nd_print!(
                    ndo,
                    "\n\t  Queue-Set #{queue_sets}, Report-Bitmap [ {bitmap} ]"
                )?;
                tptr += 1;
                let mut report = 1;
                while report_bitmap != 0 {
                    if report_bitmap & 1 != 0 {
                        let duration = get_be_u16(pptr, tptr)?;
                        nd_print!(ndo, "\n\t    Q{report} Report, Duration {duration} ticks")?;
                        tptr += 2;
                    }
                    report += 1;
                    report_bitmap >>= 1;
                }
            }
        }
        MPCP_OPCODE_REG_REQ => {
            let flags = bittok2str_or(
                MPCP_REG_REQ_FLAG_VALUES,
                get_u8(pptr, tptr)?.into(),
                "Reserved",
            );
            let pending = get_u8(pptr, tptr + 1)?;
            nd_print!(ndo, "\n\tFlags [ {flags} ], Pending-Grants {pending}")?;
        }
        MPCP_OPCODE_REG => {
            let port = get_be_u16(pptr, tptr)?;
            let flags = bittok2str_or(
                MPCP_REG_FLAG_VALUES,
                get_u8(pptr, tptr + 2)?.into(),
                "Reserved",
            );
            let sync_time = get_be_u16(pptr, tptr + 3)?;
            let pending = get_u8(pptr, tptr + 5)?;
            nd_print!(
                ndo,
                "\n\tAssigned-Port {port}, Flags [ {flags} ]\
                 \n\tSync-Time {sync_time} ticks, Echoed-Pending-Grants {pending}"
            )?;
        }
        MPCP_OPCODE_REG_ACK => {
            let flags = bittok2str_or(
                MPCP_REG_ACK_FLAG_VALUES,
                get_u8(pptr, tptr)?.into(),
                "Reserved",
            );
            let port = get_be_u16(pptr, tptr + 1)?;
            let sync_time = get_be_u16(pptr, tptr + 3)?;
            nd_print!(
                ndo,
                "\n\tEchoed-Assigned-Port {port}, Flags [ {flags} ]\
                 \n\tEchoed-Sync-Time {sync_time} ticks"
            )?;
        }
        _ => {
            // An unknown opcode gets a dump.
            print_unknown_data(ndo, pptr, 0, "\n\t", length)?;
        }
    }
    Ok(())
}
