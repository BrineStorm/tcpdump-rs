// Copyright (c) 2000 Ben Smithurst <ben@scientia.demon.co.uk>
// All rights reserved.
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

//! Berkeley UNIX Time Synchronization Protocol,
//! https://docs.freebsd.org/44doc/smm/12.timed/paper.pdf. print-timed.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_printjnp, tok2str_or_else};

const TSP_ANY: u8 = 0;
const TSP_ADJTIME: u8 = 1;
const TSP_ACK: u8 = 2;
const TSP_MASTERREQ: u8 = 3;
const TSP_MASTERACK: u8 = 4;
const TSP_SETTIME: u8 = 5;
const TSP_MASTERUP: u8 = 6;
const TSP_SLAVEUP: u8 = 7;
const TSP_ELECTION: u8 = 8;
const TSP_ACCEPT: u8 = 9;
const TSP_REFUSE: u8 = 10;
const TSP_CONFLICT: u8 = 11;
const TSP_RESOLVE: u8 = 12;
const TSP_QUIT: u8 = 13;
const TSP_DATE: u8 = 14;
const TSP_DATEREQ: u8 = 15;
const TSP_DATEACK: u8 = 16;
const TSP_TRACEON: u8 = 17;
const TSP_TRACEOFF: u8 = 18;
const TSP_MSITE: u8 = 19;
const TSP_MSITEREQ: u8 = 20;
const TSP_TEST: u8 = 21;
const TSP_SETDATE: u8 = 22;
const TSP_SETDATEREQ: u8 = 23;
const TSP_LOOP: u8 = 24;

const TSPTYPE_STR: &[(u8, &str)] = &[
    (TSP_ANY, "TSP_ANY"),
    (TSP_ADJTIME, "TSP_ADJTIME"),
    (TSP_ACK, "TSP_ACK"),
    (TSP_MASTERREQ, "TSP_MASTERREQ"),
    (TSP_MASTERACK, "TSP_MASTERACK"),
    (TSP_SETTIME, "TSP_SETTIME"),
    (TSP_MASTERUP, "TSP_MASTERUP"),
    (TSP_SLAVEUP, "TSP_SLAVEUP"),
    (TSP_ELECTION, "TSP_ELECTION"),
    (TSP_ACCEPT, "TSP_ACCEPT"),
    (TSP_REFUSE, "TSP_REFUSE"),
    (TSP_CONFLICT, "TSP_CONFLICT"),
    (TSP_RESOLVE, "TSP_RESOLVE"),
    (TSP_QUIT, "TSP_QUIT"),
    (TSP_DATE, "TSP_DATE"),
    (TSP_DATEREQ, "TSP_DATEREQ"),
    (TSP_DATEACK, "TSP_DATEACK"),
    (TSP_TRACEON, "TSP_TRACEON"),
    (TSP_TRACEOFF, "TSP_TRACEOFF"),
    (TSP_MSITE, "TSP_MSITE"),
    (TSP_MSITEREQ, "TSP_MSITEREQ"),
    (TSP_TEST, "TSP_TEST"),
    (TSP_SETDATE, "TSP_SETDATE"),
    (TSP_SETDATEREQ, "TSP_SETDATEREQ"),
    (TSP_LOOP, "TSP_LOOP"),
];

/// Where the fields are, after struct tsp of print-timed.c. The hop count
/// and the time share the place after the sequence number.
const TSP_HOPCNT: usize = 4;
const TSP_SEC: usize = 4;
const TSP_USEC: usize = 8;
const TSP_NAME: usize = 12;
const TSP_NAME_LEN: u32 = 256;

/// Prints the message at `bp`. print-timed.c, timed_print.
pub fn timed_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    ndo.protocol = "timed";
    let tsp_type = get_u8(bp, 0)?;
    let name = tok2str_or_else(TSPTYPE_STR, tsp_type, |t| format!("(tsp_type {t:#x})"));
    nd_print!(ndo, "{name}")?;
    nd_print!(ndo, " vers {}", get_u8(bp, 1)?)?;
    nd_print!(ndo, " seq {}", get_be_u16(bp, 2)?)?;
    match tsp_type {
        TSP_LOOP => nd_print!(ndo, " hopcnt {}", get_u8(bp, TSP_HOPCNT)?)?,
        TSP_SETTIME | TSP_ADJTIME | TSP_SETDATE | TSP_SETDATEREQ => {
            let mut sec = get_be_u32(bp, TSP_SEC)? as i32;
            let mut usec = get_be_u32(bp, TSP_USEC)? as i32;
            if usec < 0 {
                // Invalid, and the rest of the packet is skipped.
                return Ok(());
            }
            nd_print!(ndo, " time ")?;
            if sec < 0 && usec != 0 {
                sec += 1;
                if sec == 0 {
                    nd_print!(ndo, "-")?;
                }
                usec = 1_000_000 - usec;
            }
            nd_print!(ndo, "{sec}.{usec:06}")?;
        }
        _ => {}
    }
    nd_print!(ndo, " name ")?;
    nd_printjnp(ndo, bp, TSP_NAME, TSP_NAME_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8]) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = timed_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn message(tsp_type: u8, sec: i32, usec: i32, name: &[u8]) -> Vec<u8> {
        let mut data = vec![tsp_type, 1, 0x01, 0x02];
        data.extend_from_slice(&sec.to_be_bytes());
        data.extend_from_slice(&usec.to_be_bytes());
        data.extend_from_slice(name);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-timed.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_timed.rs"));
        let tsp: Vec<_> = constants
            .iter()
            .filter(|(n, _)| n.starts_with("TSP_"))
            .collect();
        let fields = [
            "TSP_HOPCNT",
            "TSP_SEC",
            "TSP_USEC",
            "TSP_NAME",
            "TSP_NAME_LEN",
        ];
        assert_eq!(tsp.len(), 25 + fields.len());
        for (name, value) in tsp {
            if !fields.contains(name) {
                assert_eq!(defines.get(name), Some(value), "{name}");
            }
        }
        assert_eq!(
            values(TSPTYPE_STR),
            c_table_values(&source, "tsptype_str", &defines)
        );
    }

    #[test]
    fn times_of_every_sign() {
        let cases = [
            (
                5,
                3,
                250,
                "TSP_SETTIME vers 1 seq 258 time 3.000250 name host",
            ),
            (
                1,
                -3,
                250,
                "TSP_ADJTIME vers 1 seq 258 time -2.999750 name host",
            ),
            (
                22,
                -1,
                250,
                "TSP_SETDATE vers 1 seq 258 time -0.999750 name host",
            ),
            (
                23,
                -1,
                0,
                "TSP_SETDATEREQ vers 1 seq 258 time -1.000000 name host",
            ),
            // A count of microseconds past a second goes below zero.
            (
                5,
                -2,
                1_500_000,
                "TSP_SETTIME vers 1 seq 258 time -1.-500000 name host",
            ),
        ];
        for (tsp_type, sec, usec, want) in cases {
            let (text, result) = print(&message(tsp_type, sec, usec, b"host\0junk"));
            assert_eq!(text, want);
            assert!(result.is_ok());
        }
        // A negative count of microseconds ends the message.
        let (text, result) = print(&message(5, 1, -1, b"host\0"));
        assert_eq!(text, "TSP_SETTIME vers 1 seq 258");
        assert!(result.is_ok());
    }

    #[test]
    fn the_hop_count_and_other_types() {
        let (text, _) = print(&message(24, 0x0700_0000, 0, b"a\0"));
        assert_eq!(text, "TSP_LOOP vers 1 seq 258 hopcnt 7 name a");
        let (text, _) = print(&message(2, 0, 0, b"a\0"));
        assert_eq!(text, "TSP_ACK vers 1 seq 258 name a");
        let (text, _) = print(&message(0x99, 0, 0, b"a\0"));
        assert_eq!(text, "(tsp_type 0x99) vers 1 seq 258 name a");
    }

    #[test]
    fn a_cut_message_stops_the_packet() {
        let (text, result) = print(&message(2, 0, 0, b"abc"));
        assert_eq!(text, "TSP_ACK vers 1 seq 258 name abc");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result) = print(&[5, 1, 0, 2, 0, 0, 0]);
        assert_eq!(text, "TSP_SETTIME vers 1 seq 2");
        assert!(matches!(result, Err(Stop::Truncated)));
        assert!(matches!(print(&[]).1, Err(Stop::Truncated)));
    }
}
