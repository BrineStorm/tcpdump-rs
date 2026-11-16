// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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

//! NTP time stamps, after ntp.c and ntp.h, which the printers of NTP,
//! RADIUS, LSP ping and ZEP share.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_be_u32;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{gmtime, nd_format_time};

/// The floating point value of 2^32. netdissect.h, FMAXINT.
pub const FMAXINT: f64 = 4_294_967_296.0;

/// The seconds from the first NTP epoch, 1900, to 1970.
const DIFF_1970_1900: i64 = 2_208_988_800;
/// The seconds from 1970 to the second NTP epoch, 2036-02-07 06:28:16 UTC.
const DIFF_2036_1970: i64 = 2_085_978_496;

/// The fraction of a second of 32 bits as parts per billion.
pub fn fraction_ppb(fraction: u32) -> u32 {
    // The cast of the original truncates, like `as` for a value in range.
    (f64::from(fraction) / FMAXINT * 1_000_000_000.0) as u32
}

/// Prints the 64-bit time stamp at `offset` as seconds since 1900 with
/// the UTC date in `format` after it. ntp.c, p_ntp_time_fmt.
pub fn p_ntp_time_fmt(
    ndo: &mut Netdissect,
    format: &str,
    data: &[u8],
    offset: usize,
) -> PrintResult {
    let int_part = get_be_u32(data, offset)?;
    let fraction = get_be_u32(data, offset.saturating_add(4))?;
    nd_print!(ndo, "{int_part}.{:09}", fraction_ppb(fraction))?;
    if int_part != 0 {
        // Times with the high bit clear are taken to be after 2036. The
        // original prints "[timestamp overflow]" when the time does not
        // fit in a time_t, which has 64 bits on the systems of the tests.
        let seconds = if int_part & 0x8000_0000 != 0 {
            i64::from(int_part) - DIFF_1970_1900
        } else {
            i64::from(int_part) + DIFF_2036_1970
        };
        let text = nd_format_time(format, gmtime(seconds).as_ref());
        nd_print!(ndo, " ({text})")?;
    }
    Ok(())
}

/// Prints the time stamp at `offset` with an ISO 8601 date. ntp.c,
/// p_ntp_time.
pub fn p_ntp_time(ndo: &mut Netdissect, data: &[u8], offset: usize) -> PrintResult {
    p_ntp_time_fmt(ndo, "%Y-%m-%dT%H:%M:%SZ", data, offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::read;

    fn print(data: &[u8]) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            if let Err(Stop::Truncated) = p_ntp_time(&mut ndo, data, 0) {
                nd_print!(ndo, "|").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn constants_match_the_original() {
        let source = read("ntp.c");
        assert!(source.contains("#define DIFF_1970_1900 INT64_C(2208988800)"));
        assert!(source.contains("#define DIFF_2036_1970 INT64_C(2085978496)"));
        assert!(read("netdissect.h").contains("#define\tFMAXINT\t(4294967296.0)"));
    }

    #[test]
    fn time_stamps() {
        assert_eq!(print(&[0; 8]), "0.000000000");
        // 0x80000000 seconds since 1900 is 1968-01-20 03:14:08.
        assert_eq!(
            print(&[0x80, 0, 0, 0, 0x80, 0, 0, 0]),
            "2147483648.500000000 (1968-01-20T03:14:08Z)"
        );
        // 3786825600 is 2020-01-01 and a fraction of 1 is 0.23 ns.
        assert_eq!(
            print(&[0xe1, 0xb6, 0x5f, 0x80, 0, 0, 0, 1]),
            "3786825600.000000000 (2020-01-01T00:00:00Z)"
        );
        // Times below 2^31 belong to the second era, which starts in 2036.
        assert_eq!(
            print(&[0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]),
            "1.999999999 (2036-02-07T06:28:17Z)"
        );
        assert_eq!(print(&[0, 0, 0, 1, 0, 0, 0]), "|");
    }
}
