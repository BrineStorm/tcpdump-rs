// Copyright (c) 2018 Arista Networks, Inc.  All rights reserved.

//! The EtherType of Arista Networks with its timestamp header.
//! print-arista.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, Stop, nd_print};
use crate::util_print::{gmtime, nd_format_time, tok2str};

const ARISTA_SUBTYPE_TIMESTAMP: u16 = 0x0001;

const SUBTYPE_STR: &[(u16, &str)] = &[(ARISTA_SUBTYPE_TIMESTAMP, "Timestamp")];

const TS_TIMESCALE_STR: &[(u8, &str)] = &[(0, "TAI"), (1, "UTC")];

const FORMAT_64BIT: u8 = 0x1;
const FORMAT_48BIT: u8 = 0x2;

const TS_FORMAT_STR: &[(u8, &str)] = &[(FORMAT_64BIT, "64-bit"), (FORMAT_48BIT, "48-bit")];

const HW_INFO_STR: &[(u8, &str)] = &[(0, "R/R2"), (1, "R3")];

/// The largest count of nanoseconds in a second. netdissect.h,
/// ND_NANO_PER_SEC.
const MAX_NANOSECONDS: u32 = 999_999_999;

/// Prints the nanoseconds and whether they are too many for a second.
fn nanoseconds_print(ndo: &mut Netdissect, nanoseconds: u32) -> Result<(), Stop> {
    nd_print!(ndo, ".{nanoseconds:09}")?;
    if nanoseconds > MAX_NANOSECONDS {
        // timeval-operations.h, ND_INVALID_NANO_SEC_STR.
        nd_print!(ndo, " (invalid ns)")?;
    }
    Ok(())
}

/// Prints the header after the EtherType at `bp` and returns its length,
/// or `None` for a subtype or a format the original does not know.
/// print-arista.c, arista_ethertype_print.
pub fn arista_ethertype_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<Option<u32>, Stop> {
    ndo.protocol = "arista";
    let subtype = get_be_u16(bp, 0)?;
    let name = tok2str(SUBTYPE_STR, subtype).unwrap_or("Unknown");
    nd_print!(ndo, "SubType {name} (0x{subtype:04x}), ")?;
    if subtype != ARISTA_SUBTYPE_TIMESTAMP {
        return Ok(None);
    }
    // TapAgg header timestamping.
    let timescale = get_u8(bp, 2)?;
    let name = tok2str(TS_TIMESCALE_STR, timescale).unwrap_or("Unknown");
    nd_print!(ndo, "Timescale {name} ({timescale}), ")?;
    let version = get_u8(bp, 3)?;
    let (format, hw_info) = (version >> 4, version & 0x0f);
    nd_print!(
        ndo,
        "Format {} ({format}), HwInfo {} ({hw_info}), Timestamp ",
        tok2str(TS_FORMAT_STR, format).unwrap_or("Unknown"),
        tok2str(HW_INFO_STR, hw_info).unwrap_or("Unknown")
    )?;
    // The low 32 bits count nanoseconds, the high bits seconds.
    let consumed = match format {
        FORMAT_64BIT => {
            let seconds = get_be_u32(bp, 4)?;
            let nanoseconds = get_be_u32(bp, 8)?;
            let date = nd_format_time("%Y-%m-%d %H:%M:%S", gmtime(i64::from(seconds)).as_ref());
            nd_print!(ndo, "{date}")?;
            nanoseconds_print(ndo, nanoseconds)?;
            12
        }
        FORMAT_48BIT => {
            let seconds = get_be_u16(bp, 4)?;
            let nanoseconds = get_be_u32(bp, 6)?;
            nd_print!(ndo, "{seconds}")?;
            nanoseconds_print(ndo, nanoseconds)?;
            10
        }
        _ => return Ok(None),
    };
    nd_print!(ndo, ": ")?;
    Ok(Some(consumed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8]) -> (String, Result<Option<u32>, Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = arista_ethertype_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-arista.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_arista.rs"));
        for (name, value) in constants {
            if name != "MAX_NANOSECONDS" {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        for (table, name) in [
            (values(SUBTYPE_STR), "subtype_str"),
            (values(TS_TIMESCALE_STR), "ts_timescale_str"),
            (values(TS_FORMAT_STR), "ts_format_str"),
            (values(HW_INFO_STR), "hw_info_str"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    #[test]
    fn timestamps_of_both_formats() {
        let (text, result) = print(&[0, 1, 1, 0x11, 0, 0, 0, 86, 0, 0, 0, 5, 0x08, 0]);
        assert_eq!(
            text,
            "SubType Timestamp (0x0001), Timescale UTC (1), Format 64-bit (1), HwInfo R3 (1), \
             Timestamp 1970-01-01 00:01:26.000000005: "
        );
        assert!(matches!(result, Ok(Some(12))));
        let (text, result) = print(&[0, 1, 0, 0x20, 0, 7, 0x3b, 0x9a, 0xca, 0x00]);
        assert_eq!(
            text,
            "SubType Timestamp (0x0001), Timescale TAI (0), Format 48-bit (2), HwInfo R/R2 (0), \
             Timestamp 7.1000000000 (invalid ns): "
        );
        assert!(matches!(result, Ok(Some(10))));
    }

    #[test]
    fn unknown_subtypes_and_formats() {
        let (text, result) = print(&[0, 2]);
        assert_eq!(text, "SubType Unknown (0x0002), ");
        assert!(matches!(result, Ok(None)));
        let (text, result) = print(&[0, 1, 9, 0x3f]);
        assert_eq!(
            text,
            "SubType Timestamp (0x0001), Timescale Unknown (9), Format Unknown (3), \
             HwInfo Unknown (15), Timestamp "
        );
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn a_cut_header_stops_the_packet() {
        let header = [0, 1, 1, 0x11, 0, 0, 0, 86, 0, 0, 0, 5];
        for end in 0..header.len() {
            let data = header.get(..end).expect("prefix");
            assert!(matches!(print(data).1, Err(Stop::Truncated)), "{end}");
        }
    }
}
