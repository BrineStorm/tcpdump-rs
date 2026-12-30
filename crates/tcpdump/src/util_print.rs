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
//
// txtproto_print() derived from original code by Hannes Gredler
// (hannes@gredler.at):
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

//! Shared printing helpers, after util-print.c.

#![deny(clippy::indexing_slicing)]

use std::ffi::OsString;

use crate::extract::{get_bytes, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::{Timeval, TstampPrecision};
use crate::print_ascii::hex_print;

const ND_MICRO_PER_SEC: i64 = 1_000_000;
const ND_NANO_PER_SEC: i64 = 1_000_000_000;

/// The parts of a `struct tm` that the time stamps print.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Tm {
    year: i64,
    month: u32,
    day: u32,
    /// The day of the week, 0 for Sunday.
    wday: i64,
    /// The day of the year, 0 for the first of January.
    yday: i64,
    hour: i64,
    min: i64,
    sec: i64,
    /// The seconds since 1970 that the date was made from, for `%s`.
    time: i64,
    /// The seconds that the zone is ahead of UTC, for `%z`.
    gmtoff: i64,
    /// The name of the zone, for `%Z`.
    zone: String,
}

/// The names that `ctime` and `%a` give the days of the week.
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
/// The names that `ctime` and `%b` give the months.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// The names that `%A` gives the days of the week in the C locale.
const WEEKDAY_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
/// The names that `%B` gives the months in the C locale.
const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// `gmtime`, for times before 1970 too. `None` when the year does not
/// fit in the `int` of `struct tm`, like in glibc.
pub(crate) fn gmtime(t: i64) -> Option<Tm> {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Days to a civil date, after the algorithm of Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).ok()?;
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).ok()?;
    let year = yoe + era * 400 + i64::from(month <= 2);
    i32::try_from(year - 1900).ok()?;
    // The count of doy starts on the first of March.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let yday = if month <= 2 {
        doy - 306
    } else {
        doy + 59 + i64::from(leap)
    };
    Some(Tm {
        year,
        month,
        day,
        // The first day of 1970 was a Thursday.
        wday: (days + 4).rem_euclid(7),
        yday,
        hour: secs / 3600,
        min: secs / 60 % 60,
        sec: secs % 60,
        time: t,
        gmtoff: 0,
        zone: "GMT".to_owned(),
    })
}

/// The days from 1970 to a civil date, after the algorithm of Howard
/// Hinnant, the inverse of the one in [`gmtime`].
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month = i64::from(month);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `localtime`, in the time zone of the machine or of the `TZ` variable,
/// which the C library knows.
///
/// A time whose year does not fit the C library is taken as UTC.
pub(crate) fn localtime(t: i64) -> Option<Tm> {
    let Some(c) = tcpdump_sys::localtime(t) else {
        return gmtime(t);
    };
    let year = i64::from(c.year) + 1900;
    let month = u32::try_from(c.mon + 1).ok()?;
    let day = u32::try_from(c.mday).ok()?;
    let (hour, min, sec) = (i64::from(c.hour), i64::from(c.min), i64::from(c.sec));
    let local = days_from_civil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec;
    Some(Tm {
        year,
        month,
        day,
        wday: i64::from(c.wday),
        yday: i64::from(c.yday),
        hour,
        min,
        sec,
        time: t,
        gmtoff: local - t,
        zone: c.zone,
    })
}

/// Prints the fraction of a second. util-print.c, ts_frac_print.
fn ts_frac_print(ndo: &mut Netdissect, tv: Timeval) -> PrintResult {
    // The original casts the field to `unsigned`.
    let frac = tv.usec as u32;
    match ndo.tstamp_precision {
        TstampPrecision::Micro => {
            write_fraction::<6>(ndo, frac)?;
            if i64::from(frac) > ND_MICRO_PER_SEC - 1 {
                nd_print!(ndo, " (invalid us)")?;
            }
        }
        TstampPrecision::Nano => {
            write_fraction::<9>(ndo, frac)?;
            if i64::from(frac) > ND_NANO_PER_SEC - 1 {
                nd_print!(ndo, " (invalid ns)")?;
            }
        }
    }
    Ok(())
}

/// `".%0Nu"` with N digits, which a printer writes for every packet. A value
/// wider than N digits prints in full, like `printf`.
fn write_fraction<const N: usize>(ndo: &mut Netdissect, frac: u32) -> PrintResult {
    if frac >= 10u32.pow(N as u32) {
        return nd_print!(ndo, ".{frac:0N$}");
    }
    let mut text = [b'0'; 10];
    let mut n = frac;
    for slot in text.iter_mut().take(N + 1).skip(1).rev() {
        *slot = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Some(dot) = text.first_mut() {
        *dot = b'.';
    }
    ndo.write_raw(text.get(..=N).unwrap_or_default())
}

/// Prints the time of day, after the date if `with_date` is set, in local
/// time if `local` is set and in UTC otherwise.
///
/// util-print.c, ts_date_hmsfrac_print.
fn ts_date_hmsfrac_print(
    ndo: &mut Netdissect,
    tv: Timeval,
    with_date: bool,
    local: bool,
) -> PrintResult {
    if tv.sec < 0 {
        return nd_print!(ndo, "[timestamp overflow]");
    }
    let key = (tv.sec, with_date, local);
    let last = match ndo.last_second.take() {
        Some(last) if (last.0, last.1, last.2) == key => last,
        _ => {
            let format = if with_date {
                "%Y-%m-%d %H:%M:%S"
            } else {
                "%H:%M:%S"
            };
            let tm = if local {
                localtime(tv.sec)
            } else {
                gmtime(tv.sec)
            };
            (
                tv.sec,
                with_date,
                local,
                nd_format_time(format, tm.as_ref()),
            )
        }
    };
    let result = ndo.write_raw(last.3.as_bytes());
    ndo.last_second = Some(last);
    result?;
    ts_frac_print(ndo, tv)
}

/// Formats `tm` like `strftime`, or tells that the time did not convert.
/// The formats of the printers always fit in their buffers. util-print.c,
/// nd_format_time.
pub(crate) fn nd_format_time(format: &str, tm: Option<&Tm>) -> String {
    let Some(tm) = tm else {
        return "[localtime() or gmtime() couldn't convert the date and time]".to_owned();
    };
    strftime(format.as_bytes(), tm, usize::MAX)
        .filter(|text| !text.is_empty())
        .map(|text| String::from_utf8_lossy(&text).into_owned())
        .unwrap_or_else(|| "[nd_format_time() buffer is too small]".to_owned())
}

/// `strftime` of glibc in the C locale, with its flags, widths and
/// modifiers. An unknown conversion is copied as it is. `None` when the
/// text and its NUL do not fit in `maxsize` bytes, where strftime returns
/// 0. glibc, time/strftime_l.c, __strftime_internal.
pub(crate) fn strftime(format: &[u8], tm: &Tm, maxsize: usize) -> Option<Vec<u8>> {
    let mut out = TimeText {
        text: Vec::new(),
        maxsize,
    };
    out.format(format, tm, false)?;
    Some(out.text)
}

/// A name for the system from the bytes of a C string.
pub(crate) fn os_string(bytes: Vec<u8>) -> OsString {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStringExt::from_vec(bytes)
    }
    #[cfg(not(unix))]
    {
        String::from_utf8_lossy(&bytes).into_owned().into()
    }
}

/// The flags and the width of one conversion of [`strftime`].
#[derive(Clone, Copy, Default)]
struct TimeSpec {
    /// `_`, `-`, `0` or 0, the last of these flags.
    pad: u8,
    width: usize,
    to_upper: bool,
    to_lower: bool,
}

/// The text that [`strftime`] makes and its limit.
struct TimeText {
    text: Vec<u8>,
    maxsize: usize,
}

impl TimeText {
    /// Whether `len` more bytes leave room for the NUL.
    fn fits(&self, len: usize) -> Option<()> {
        (len < self.maxsize.saturating_sub(self.text.len())).then_some(())
    }

    /// `add`, the text padded on the left to the width, with zeros for the
    /// `0` flag and with spaces otherwise.
    fn add(&mut self, spec: TimeSpec, text: &[u8]) -> Option<()> {
        let fill = spec.width.saturating_sub(text.len());
        self.fits(text.len() + fill)?;
        let byte = if spec.pad == b'0' { b'0' } else { b' ' };
        self.text.resize(self.text.len() + fill, byte);
        self.text.extend_from_slice(text);
        Some(())
    }

    /// `cpy`, [`Self::add`] in the case that the flags ask for.
    fn cpy(&mut self, spec: TimeSpec, text: &[u8]) -> Option<()> {
        let mut text = text.to_vec();
        if spec.to_lower {
            text.make_ascii_lowercase();
        } else if spec.to_upper {
            text.make_ascii_uppercase();
        }
        self.add(spec, &text)
    }

    /// `DO_NUMBER`, a number of at least `digits` digits, or of the width
    /// when it is wider.
    fn number(&mut self, spec: TimeSpec, digits: usize, value: i64) -> Option<()> {
        self.padded_number(spec, digits.max(spec.width), value)
    }

    /// `DO_NUMBER_SPACEPAD`, a number padded with spaces unless the flags
    /// ask for zeros or for no padding.
    fn spacepad_number(&mut self, mut spec: TimeSpec, digits: usize, value: i64) -> Option<()> {
        if spec.pad != b'0' && spec.pad != b'-' {
            spec.pad = b'_';
        }
        self.number(spec, digits, value)
    }

    /// `do_number_sign_and_padding`. The `-` flag drops the padding to
    /// `digits`, the `_` flag pads with spaces and the others with zeros
    /// after the sign. The width pads the result like [`Self::add`].
    fn padded_number(&mut self, spec: TimeSpec, digits: usize, value: i64) -> Option<()> {
        let sign = if value < 0 { "-" } else { "" };
        let magnitude = value.unsigned_abs().to_string();
        let len = sign.len() + magnitude.len();
        let text = if spec.pad == b'-' || len >= digits {
            format!("{sign}{magnitude}")
        } else {
            self.fits(digits)?;
            if spec.pad == b'_' {
                format!("{:>digits$}", format!("{sign}{magnitude}"))
            } else {
                format!("{sign}{magnitude:0>0$}", digits - sign.len())
            }
        };
        self.add(spec, text.as_bytes())
    }

    /// A conversion made of others, such as `%c`, padded as a whole and in
    /// capitals with the `^` flag.
    fn subformat(&mut self, spec: TimeSpec, format: &str, tm: &Tm) -> Option<()> {
        let mut inner = Self {
            text: Vec::new(),
            maxsize: self.maxsize,
        };
        inner.format(format.as_bytes(), tm, spec.to_upper)?;
        if spec.to_upper {
            inner.text.make_ascii_uppercase();
        }
        self.add(spec, &inner.text)
    }

    /// The loop of __strftime_internal. `upcase` is set in the conversions
    /// of a subformat with the `^` flag.
    fn format(&mut self, format: &[u8], tm: &Tm, upcase: bool) -> Option<()> {
        let mut i = 0;
        while let Some(&c) = format.get(i) {
            if c != b'%' {
                self.add(TimeSpec::default(), &[c])?;
                i += 1;
                continue;
            }
            let start = i;
            let mut spec = TimeSpec {
                to_upper: upcase,
                ..TimeSpec::default()
            };
            let mut change_case = false;
            i += 1;
            loop {
                match format.get(i) {
                    Some(&pad @ (b'_' | b'-' | b'0')) => spec.pad = pad,
                    Some(b'^') => spec.to_upper = true,
                    Some(b'#') => change_case = true,
                    _ => break,
                }
                i += 1;
            }
            // A width past INT_MAX stays at INT_MAX.
            while let Some(&digit @ b'0'..=b'9') = format.get(i) {
                spec.width = spec
                    .width
                    .saturating_mul(10)
                    .saturating_add(usize::from(digit - b'0'))
                    .min(i32::MAX as usize);
                i += 1;
            }
            let modifier = match format.get(i) {
                Some(&modifier @ (b'E' | b'O')) => {
                    i += 1;
                    modifier
                }
                _ => 0,
            };
            let conversion = format.get(i).copied();
            // A format that ends inside a conversion copies it up to the end.
            let end = if conversion.is_some() { i + 1 } else { i };
            if let Some(spec) = self.conversion(spec, change_case, modifier, conversion, tm)? {
                // bad_format, in the case that the conversion has set.
                self.cpy(spec, format.get(start..end).unwrap_or_default())?;
            }
            i = end;
        }
        Some(())
    }

    /// One conversion. `Some(Some(spec))` for an unknown one or a modifier
    /// that it does not take, which `bad_format` copies with `spec`.
    fn conversion(
        &mut self,
        mut spec: TimeSpec,
        change_case: bool,
        modifier: u8,
        conversion: Option<u8>,
        tm: &Tm,
    ) -> Option<Option<TimeSpec>> {
        let hour12 = if tm.hour % 12 == 0 { 12 } else { tm.hour % 12 };
        // Most numbers take the O modifier for the digits of the locale,
        // which the C locale lacks, and not E.
        let not_e = modifier != b'E';
        let month = i64::from(tm.month) - 1;
        match conversion {
            Some(b'%') => self.add(spec, b"%")?,
            Some(c @ (b'a' | b'A' | b'b' | b'h' | b'B')) => {
                // `#` turns the names to capitals. The days check the
                // modifier first and the months after.
                if modifier == 0 || !matches!(c, b'a' | b'A') {
                    spec.to_upper |= change_case;
                }
                let text = match c {
                    b'a' if modifier == 0 => name(&WEEKDAYS, tm.wday),
                    b'A' if modifier == 0 => name(&WEEKDAY_NAMES, tm.wday),
                    b'b' | b'h' if not_e => name(&MONTHS, month),
                    b'B' if not_e => name(&MONTH_NAMES, month),
                    _ => return Some(Some(spec)),
                };
                self.cpy(spec, text.as_bytes())?;
            }
            Some(b'c') if modifier != b'O' => self.subformat(spec, "%a %b %e %H:%M:%S %Y", tm)?,
            Some(b'C') => self.number(spec, 1, tm.year.div_euclid(100))?,
            Some(b'd') if not_e => self.number(spec, 2, i64::from(tm.day))?,
            Some(b'D') if modifier == 0 => self.subformat(spec, "%m/%d/%y", tm)?,
            Some(b'e') if not_e => self.spacepad_number(spec, 2, i64::from(tm.day))?,
            Some(b'F') if modifier == 0 => self.subformat(spec, "%Y-%m-%d", tm)?,
            Some(c @ (b'g' | b'G' | b'V')) if not_e => {
                let (year, week) = iso_week(tm);
                match c {
                    b'g' => self.number(spec, 2, year.rem_euclid(100))?,
                    b'G' => self.number(spec, 1, year)?,
                    _ => self.number(spec, 2, week)?,
                }
            }
            Some(b'H') if not_e => self.number(spec, 2, tm.hour)?,
            Some(b'I') if not_e => self.number(spec, 2, hour12)?,
            Some(b'j') if not_e => self.number(spec, 3, tm.yday + 1)?,
            Some(b'k') if not_e => self.spacepad_number(spec, 2, tm.hour)?,
            Some(b'l') if not_e => self.spacepad_number(spec, 2, hour12)?,
            Some(b'm') if not_e => self.number(spec, 2, i64::from(tm.month))?,
            Some(b'M') if not_e => self.number(spec, 2, tm.min)?,
            Some(b'n') => self.add(spec, b"\n")?,
            Some(c @ (b'p' | b'P')) => {
                // `#` turns the AM and PM of the locale to lower case, and
                // `%P` is always in lower case.
                if change_case || c == b'P' {
                    spec.to_upper = false;
                    spec.to_lower = true;
                }
                self.cpy(spec, if tm.hour < 12 { b"AM" } else { b"PM" })?;
            }
            Some(b'r') => self.subformat(spec, "%I:%M:%S %p", tm)?,
            Some(b'R') => self.subformat(spec, "%H:%M", tm)?,
            Some(b's') => self.padded_number(spec, 1, tm.time)?,
            Some(b'S') if not_e => self.number(spec, 2, tm.sec)?,
            Some(b't') => self.add(spec, b"\t")?,
            Some(b'T') => self.subformat(spec, "%H:%M:%S", tm)?,
            Some(b'u') => self.number(spec, 1, (tm.wday + 6) % 7 + 1)?,
            // Weeks that start on Sunday or on Monday, counted from the
            // first such day of the year.
            Some(b'U') if not_e => self.number(spec, 2, (tm.yday - tm.wday + 7) / 7)?,
            Some(b'W') if not_e => {
                self.number(spec, 2, (tm.yday - (tm.wday + 6) % 7 + 7) / 7)?;
            }
            Some(b'w') if not_e => self.number(spec, 1, tm.wday)?,
            Some(b'x') if modifier != b'O' => self.subformat(spec, "%m/%d/%y", tm)?,
            Some(b'X') if modifier != b'O' => self.subformat(spec, "%H:%M:%S", tm)?,
            Some(b'y') => self.number(spec, 2, tm.year.rem_euclid(100))?,
            Some(b'Y') if modifier != b'O' => self.number(spec, 1, tm.year)?,
            Some(b'z') => {
                let sign: &[u8] = if tm.gmtoff < 0 { b"-" } else { b"+" };
                self.add(spec, sign)?;
                let minutes = tm.gmtoff.abs() / 60;
                self.number(spec, 4, minutes / 60 * 100 + minutes % 60)?;
            }
            Some(b'Z') => {
                if change_case {
                    spec.to_upper = false;
                    spec.to_lower = true;
                }
                self.cpy(spec, tm.zone.as_bytes())?;
            }
            _ => return Some(Some(spec)),
        }
        Some(None)
    }
}

/// The year and the week of the ISO 8601 week date of `tm`. Weeks start
/// on Monday, and a week belongs to the year of its Thursday. Week 1 is
/// the week with the first Thursday of that year.
fn iso_week(tm: &Tm) -> (i64, i64) {
    let is_leap = |year: i64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in = |year: i64| 365 + i64::from(is_leap(year));
    // The day of the year of the Thursday in the week of `tm`, with Monday
    // as the first day of the week.
    let from_monday = (tm.wday + 6).rem_euclid(7);
    let mut thursday = tm.yday - from_monday + 3;
    let mut year = tm.year;
    if thursday < 0 {
        year -= 1;
        thursday += days_in(year);
    } else if thursday >= days_in(year) {
        thursday -= days_in(year);
        year += 1;
    }
    (year, thursday.div_euclid(7) + 1)
}

/// The name at `index` of `names`, which gmtime keeps in range.
fn name(names: &[&str], index: i64) -> String {
    usize::try_from(index)
        .ok()
        .and_then(|index| names.get(index))
        .map_or_else(|| "?".to_owned(), |name| (*name).to_owned())
}

/// The time as `ctime` gives it without the line end, after the
/// `%.24s` of the printers, in local time.
pub(crate) fn ctime(t: i64) -> String {
    nd_format_time("%a %b %e %H:%M:%S %Y", localtime(t).as_ref())
}

/// Prints the time as seconds and a fraction. util-print.c, ts_unix_print.
fn ts_unix_print(ndo: &mut Netdissect, tv: Timeval) -> PrintResult {
    if tv.sec < 0 {
        return nd_print!(ndo, "[timestamp overflow]");
    }
    nd_print!(ndo, "{}", tv.sec)?;
    ts_frac_print(ndo, tv)
}

/// `netdissect_timevalcmp` with `<`.
fn timeval_less(a: Timeval, b: Timeval) -> bool {
    if a.sec == b.sec {
        a.usec < b.usec
    } else {
        a.sec < b.sec
    }
}

/// `netdissect_timevalsub`. The fields are C `long`s, the port wraps.
fn timeval_sub(a: Timeval, b: Timeval, nano: bool) -> Timeval {
    let mut sec = a.sec.wrapping_sub(b.sec);
    let mut usec = a.usec.wrapping_sub(b.usec);
    if usec < 0 {
        sec = sec.wrapping_sub(1);
        usec = usec.wrapping_add(if nano {
            ND_NANO_PER_SEC
        } else {
            ND_MICRO_PER_SEC
        });
    }
    Timeval { sec, usec }
}

/// Prints the time stamp of a packet in the format that `-t` selects.
/// util-print.c, ts_print.
pub fn ts_print(ndo: &mut Netdissect, tv: Timeval) -> PrintResult {
    match ndo.tflag {
        0 => {
            ts_date_hmsfrac_print(ndo, tv, false, true)?;
            nd_print!(ndo, " ")
        }
        2 => {
            ts_unix_print(ndo, tv)?;
            nd_print!(ndo, " ")
        }
        3 | 5 => {
            let nano = ndo.tstamp_precision == TstampPrecision::Nano;
            // A reference of zero counts as unset, like in the original.
            if ndo.tv_ref == (Timeval { sec: 0, usec: 0 }) {
                ndo.tv_ref = tv;
            }
            let negative_offset = timeval_less(tv, ndo.tv_ref);
            let result = if negative_offset {
                timeval_sub(ndo.tv_ref, tv, nano)
            } else {
                timeval_sub(tv, ndo.tv_ref, nano)
            };
            nd_print!(ndo, "{}", if negative_offset { "-" } else { " " })?;
            ts_date_hmsfrac_print(ndo, result, false, false)?;
            nd_print!(ndo, " ")?;
            if ndo.tflag == 3 {
                ndo.tv_ref = tv;
            }
            Ok(())
        }
        4 => {
            ts_date_hmsfrac_print(ndo, tv, true, true)?;
            nd_print!(ndo, " ")
        }
        // 1 prints no time stamp, and so does a count above 5.
        _ => Ok(()),
    }
}

/// Prints a byte as ASCII, with `M-` before a byte above 0x7f and `^`
/// before a control character. util-print.c, fn_print_char.
pub fn fn_print_char(ndo: &mut Netdissect, c: u8) -> PrintResult {
    let mut c = c;
    if c & 0x80 != 0 {
        c &= 0x7f;
        nd_print!(ndo, "M-")?;
    }
    if !nd_ascii_isprint(c) {
        // DEL becomes `?`, the others letters.
        c ^= 0x40;
        nd_print!(ndo, "^")?;
    }
    nd_print!(ndo, "{}", char::from(c))
}

/// Prints the bytes of `s` like fn_print_char up to a NUL. util-print.c,
/// fn_print_str.
pub fn fn_print_str(ndo: &mut Netdissect, s: &[u8]) -> PrintResult {
    for &c in s.iter().take_while(|&&c| c != 0) {
        fn_print_char(ndo, c)?;
    }
    Ok(())
}

/// Prints up to `n` bytes from `offset` on like fn_print_char, and stops
/// at the end of the data. Returns whether all `n` bytes were there.
/// util-print.c, nd_printn.
pub fn nd_printn(ndo: &mut Netdissect, data: &[u8], offset: usize, n: u32) -> Result<bool, Stop> {
    let rest = data.get(offset..).unwrap_or_default();
    let n = usize::try_from(n).unwrap_or(usize::MAX);
    for &c in rest.iter().take(n) {
        fn_print_char(ndo, c)?;
    }
    Ok(rest.len() >= n)
}

/// nd_printn with no end pointer, which reads each byte with `GET_U_1` and
/// so stops the printer at the end of the data.
pub fn nd_printn_get(ndo: &mut Netdissect, data: &[u8], offset: usize, n: u32) -> PrintResult {
    if nd_printn(ndo, data, offset, n)? {
        Ok(())
    } else {
        Err(Stop::Truncated)
    }
}

/// Prints a NUL-terminated string of a field of `n` bytes from `offset` on
/// like fn_print_char. Returns the count of bytes with the NUL, or 0 when
/// the field or the data ends before a NUL. util-print.c, nd_printztn.
pub fn nd_printztn(ndo: &mut Netdissect, data: &[u8], offset: usize, n: u32) -> Result<u32, Stop> {
    let mut bytes = 0;
    loop {
        let at = offset.saturating_add(usize::try_from(bytes).unwrap_or(usize::MAX));
        if bytes == n || at >= data.len() {
            return Ok(0);
        }
        let c = get_u8(data, at)?;
        bytes += 1;
        if c == 0 {
            return Ok(bytes);
        }
        fn_print_char(ndo, c)?;
    }
}

/// Prints `n` bytes from `offset` on like fn_print_char. A byte past the
/// end of the data stops the packet. util-print.c, nd_printjn.
pub fn nd_printjn(ndo: &mut Netdissect, data: &[u8], offset: usize, n: u32) -> PrintResult {
    for i in 0..usize::try_from(n).unwrap_or(usize::MAX) {
        fn_print_char(ndo, get_u8(data, offset.saturating_add(i))?)?;
    }
    Ok(())
}

/// Prints a number of seconds in the form 1y2w3d4h5m6s. util-print.c,
/// unsigned_relts_print.
pub fn unsigned_relts_print(ndo: &mut Netdissect, secs: u32) -> PrintResult {
    const UNITS: [(u32, &str); 6] = [
        (31_536_000, "y"),
        (604_800, "w"),
        (86_400, "d"),
        (3600, "h"),
        (60, "m"),
        (1, "s"),
    ];
    if secs == 0 {
        return nd_print!(ndo, "0s");
    }
    let mut secs = secs;
    for (unit, name) in UNITS {
        if secs >= unit {
            nd_print!(ndo, "{}{name}", secs / unit)?;
            secs %= unit;
        }
    }
    Ok(())
}

/// Prints the marker of a truncated packet. util-print.c, nd_print_trunc.
pub fn nd_print_trunc(ndo: &mut Netdissect) -> PrintResult {
    let protocol = ndo.protocol;
    nd_print!(ndo, " [|{protocol}]")
}

/// A number as `printf` of glibc formats it with `%.<precision>g`. The
/// shorter of the fixed and the exponent form, without trailing zeros.
pub fn printf_g(value: f64, precision: usize) -> String {
    if !value.is_finite() {
        return printf_fixed(value, 0);
    }
    let digits = precision.max(1);
    // C takes the exponent after the rounding to `digits` places.
    let scientific = format!("{value:.prec$e}", prec = digits - 1);
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i64 = exponent.parse().unwrap_or(0);
    let digits = i64::try_from(digits).unwrap_or(i64::MAX);
    if exponent < -4 || exponent >= digits {
        let sign = if exponent < 0 { '-' } else { '+' };
        let mantissa = without_trailing_zeros(mantissa);
        return format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs());
    }
    let places = usize::try_from(digits - 1 - exponent).unwrap_or(0);
    without_trailing_zeros(&format!("{value:.places$}")).to_owned()
}

/// The zeros at the end of a fraction and a bare point dropped.
fn without_trailing_zeros(number: &str) -> &str {
    if number.contains('.') {
        number.trim_end_matches('0').trim_end_matches('.')
    } else {
        number
    }
}

/// A number as `printf` formats it with `%#x`, which leaves out the prefix
/// of zero.
pub fn printf_alt_hex(value: u32) -> String {
    if value == 0 {
        "0".to_owned()
    } else {
        format!("{value:#x}")
    }
}

/// A number as `printf` of glibc formats it with `%.<precision>f`, which
/// names a NaN `nan` or `-nan` by its sign and an infinity `inf`.
pub fn printf_fixed(value: f64, precision: usize) -> String {
    if value.is_nan() {
        let sign = if value.is_sign_negative() { "-" } else { "" };
        return format!("{sign}nan");
    }
    if value.is_infinite() {
        let sign = if value < 0.0 { "-" } else { "" };
        return format!("{sign}inf");
    }
    // Rust rounds the exact binary value like glibc does.
    format!("{value:.precision$}")
}

/// Prints the marker of a bad value. util-print.c, nd_print_invalid.
pub fn nd_print_invalid(ndo: &mut Netdissect) -> PrintResult {
    nd_print!(ndo, " (invalid)")
}

/// Prints the marker of a bad value and checks that `len` bytes from
/// `offset` on were captured, like the label `invalid` that ends many
/// printers of the original.
pub fn nd_print_invalid_tcheck(
    ndo: &mut Netdissect,
    data: &[u8],
    offset: usize,
    len: usize,
) -> PrintResult {
    nd_print_invalid(ndo)?;
    Ok(crate::extract::tcheck_len_longjmp(data, offset, len)?)
}

/// Dumps up to `len` bytes from `offset` on in hexadecimal, each line
/// after `indent`, for data that no printer knows. util-print.c,
/// print_unknown_data. Returns false when `offset` is past the end of the
/// data.
pub fn print_unknown_data(
    ndo: &mut Netdissect,
    data: &[u8],
    offset: usize,
    indent: &str,
    len: u32,
) -> Result<bool, Stop> {
    let Some(rest) = data.get(offset..) else {
        nd_print!(
            ndo,
            "{indent}Dissector error: print_unknown_data() called with pointer past end of packet"
        )?;
        return Ok(false);
    };
    let available = u32::try_from(rest.len()).unwrap_or(u32::MAX);
    hex_print(ndo, indent, rest, len.min(available))?;
    Ok(true)
}

/// Prints up to `n` bytes from `offset` on like fn_print_char, and stops
/// at a NUL byte. A byte past the end of the data stops the packet.
/// util-print.c, nd_printjnp.
pub fn nd_printjnp(ndo: &mut Netdissect, data: &[u8], offset: usize, n: u32) -> PrintResult {
    for i in 0..usize::try_from(n).unwrap_or(usize::MAX) {
        let c = get_u8(data, offset.saturating_add(i))?;
        if c == 0 {
            break;
        }
        fn_print_char(ndo, c)?;
    }
    Ok(())
}

/// The prefix length of an IPv4 netmask, or -1 when its ones are not
/// contiguous from the top. util-print.c, mask2plen.
pub fn mask2plen(mask: u32) -> i32 {
    match mask.leading_ones() {
        32 => 32,
        ones if mask == !(u32::MAX >> ones) => ones as i32,
        _ => -1,
    }
}

/// The prefix length of an IPv6 netmask. It counts the ones up to the first
/// byte that is not 0xff, and a byte with ones that are not contiguous from
/// the top adds nothing. util-print.c, mask62plen.
pub fn mask62plen(mask: &[u8]) -> u32 {
    let mut cidr_len = 0;
    for &byte in mask.iter().take(16) {
        if byte.leading_ones() + byte.trailing_zeros() == 8 {
            cidr_len += byte.leading_ones();
        }
        if byte != 0xff {
            break;
        }
    }
    cidr_len
}

/// The name of a value in a table of the original, or `None` where the
/// original formats the value with the fallback text of the caller.
/// util-print.c, tok2str.
pub fn tok2str<T: PartialEq>(table: &[(T, &'static str)], value: T) -> Option<&'static str> {
    table
        .iter()
        .find(|(v, _)| *v == value)
        .map(|&(_, name)| name)
}

/// The name of `value` in `table`, or the text that `fallback` makes of
/// the value. The format argument of tok2str in util-print.c.
pub fn tok2str_or_else<T: PartialEq + Copy>(
    table: &[(T, &'static str)],
    value: T,
    fallback: impl FnOnce(T) -> String,
) -> String {
    tok2str(table, value).map_or_else(|| fallback(value), str::to_owned)
}

/// The names of the bits of `value` that a table lists, joined with
/// `sep`, or `None` where the original formats the value with the fallback
/// text of the caller. A row with the value 0 never matches. The text ends
/// at 1024 bytes like the buffer of the original.
/// util-print.c, bittok2str_internal.
pub fn bittok2str_internal<T: Copy + Into<u32>>(
    table: &[(T, &str)],
    value: u32,
    sep: &str,
) -> Option<String> {
    let names: Vec<&str> = table
        .iter()
        .filter(|&&(bits, _)| {
            let bits = bits.into();
            bits != 0 && value & bits == bits
        })
        .map(|&(_, name)| name)
        .collect();
    if names.is_empty() {
        return None;
    }
    let mut text = names.join(sep);
    if text.len() > 1024 {
        let mut end = 1024;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    Some(text)
}

/// `bittok2str_internal` with names apart by a comma. util-print.c,
/// bittok2str.
pub fn bittok2str<T: Copy + Into<u32>>(table: &[(T, &str)], value: u32) -> Option<String> {
    bittok2str_internal(table, value, ", ")
}

/// `bittok2str` with the text `none` where no bit matches, the plain
/// string format that callers of the original pass.
pub fn bittok2str_or<T: Copy + Into<u32>>(table: &[(T, &str)], value: u32, none: &str) -> String {
    bittok2str(table, value).unwrap_or_else(|| none.to_owned())
}

/// `bittok2str_internal` with the names run together. util-print.c,
/// bittok2str_nosep.
pub fn bittok2str_nosep<T: Copy + Into<u32>>(table: &[(T, &str)], value: u32) -> Option<String> {
    bittok2str_internal(table, value, "")
}

/// Prints the name of the protocol. util-print.c, nd_print_protocol.
pub fn nd_print_protocol(ndo: &mut Netdissect) -> PrintResult {
    let protocol = ndo.protocol;
    nd_print!(ndo, "{protocol}")
}

/// Prints the name of the protocol in capitals.
/// util-print.c, nd_print_protocol_caps.
pub fn nd_print_protocol_caps(ndo: &mut Netdissect) -> PrintResult {
    nd_print!(ndo, "{}", ndo.protocol.to_ascii_uppercase())
}

/// The response code is the second token of a response line.
/// netdissect.h, RESP_CODE_SECOND_TOKEN.
pub const RESP_CODE_SECOND_TOKEN: u32 = 0x0000_0001;

/// The size of the buffer of a token with its terminating NUL is one more.
/// util-print.c, MAX_TOKEN.
const MAX_TOKEN: usize = 128;

/// util-print.c, ND_ASCII_ISPRINT.
pub fn nd_ascii_isprint(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

/// The character `c`, or a dot when it is not printable. The loops of the
/// printers that print text with ND_ASCII_ISPRINT.
pub fn ascii_or_dot(c: u8) -> char {
    if nd_ascii_isprint(c) {
        char::from(c)
    } else {
        '.'
    }
}

/// Reads the token at `idx` of `pptr` into `token` and gives the index
/// past it and past the spaces after it, or 0 when there is no token.
/// util-print.c, fetch_token.
fn fetch_token(pptr: &[u8], mut idx: u32, len: u32, token: &mut Vec<u8>) -> u32 {
    token.clear();
    while idx < len {
        // A token cut by the capture is no token.
        let Ok(c) = get_u8(pptr, idx as usize) else {
            return 0;
        };
        if !c.is_ascii() {
            return 0;
        }
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            break;
        }
        if !nd_ascii_isprint(c) {
            return 0;
        }
        // The original has no room for this character and the NUL.
        if token.len() + 2 > MAX_TOKEN + 1 {
            return 0;
        }
        token.push(c);
        idx += 1;
    }
    if token.is_empty() {
        return 0;
    }
    while idx < len {
        // A tab is not printable, so only spaces are skipped up to the end
        // of the line or the next token.
        match get_u8(pptr, idx as usize) {
            Ok(b' ') => idx += 1,
            _ => break,
        }
    }
    idx
}

/// Prints the line at `idx` of `pptr` after `prefix` and gives the index
/// after its line ending, or 0 when the line has no ending or the bytes
/// look binary. util-print.c, print_txt_line.
fn print_txt_line(
    ndo: &mut Netdissect,
    prefix: &str,
    pptr: &[u8],
    mut idx: u32,
    len: u32,
) -> Result<u32, Stop> {
    let start = idx;
    let (linelen, next) = loop {
        if idx >= len {
            // All printable, but the line ends with the packet.
            break (idx - start, 0);
        }
        let c = get_u8(pptr, idx as usize)?;
        if c == b'\n' {
            break (idx - start, idx + 1);
        } else if c == b'\r' {
            // The LF after a CR may be in the next packet.
            if idx + 1 >= len {
                return Ok(0);
            }
            if get_u8(pptr, idx as usize + 1)? == b'\n' {
                break (idx - start, idx + 2);
            }
            return Ok(0);
        } else if !nd_ascii_isprint(c) && c != b'\t' {
            return Ok(0);
        }
        idx += 1;
    };
    let line = get_bytes(pptr, start as usize, linelen as usize)?;
    // The line has only printable ASCII and tabs, so its bytes print as
    // they are.
    ndo.write_raw(prefix.as_bytes())?;
    ndo.write_raw(line)?;
    Ok(next)
}

/// Prints a text protocol named by `ndo.protocol`. With `cmds`, only a
/// request with one of these commands or a response with a code of three
/// digits prints its lines, and `flags` tells where the code is.
/// util-print.c, txtproto_print.
pub fn txtproto_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    len: u32,
    cmds: Option<&[&str]>,
    flags: u32,
) -> PrintResult {
    let print_this = match cmds {
        // The protocol has only request and response lines, or is just
        // text.
        None => true,
        // Continuations of request or response bodies are not printed.
        Some(cmds) => {
            let mut token = Vec::new();
            let mut idx = fetch_token(pptr, 0, len, &mut token);
            let mut found = false;
            if idx != 0 {
                found = cmds
                    .iter()
                    .any(|cmd| token.eq_ignore_ascii_case(cmd.as_bytes()));
                if flags & RESP_CODE_SECOND_TOKEN != 0 {
                    idx = fetch_token(pptr, idx, len, &mut token);
                }
                if idx != 0 && token.len() == 3 && token.iter().all(u8::is_ascii_digit) {
                    found = true;
                }
            }
            found
        }
    };
    nd_print_protocol_caps(ndo)?;
    if !print_this {
        return Ok(());
    }
    if ndo.vflag != 0 {
        // Every text line, with the length on the first line.
        nd_print!(ndo, ", length: {len}")?;
        let mut idx = 0;
        while idx < len {
            let eol = print_txt_line(ndo, "\n\t", pptr, idx, len)?;
            if eol == 0 {
                break;
            }
            idx = eol;
        }
    } else {
        print_txt_line(ndo, ": ", pptr, 0, len)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_stamps_reuse_the_second_and_pad_the_fraction() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let at = |sec, usec| Timeval { sec, usec };
        // 1 Jan 2000 is second 946684800, the printf results of C.
        let stamps = [
            (at(946_684_800 + 3723, 5), false),
            (at(946_684_800 + 3723, 999_999), false),
            (at(946_684_800 + 3724, 0), false),
            (at(946_684_800 + 3724, 1_000_000), false),
            (at(946_684_800 + 3724, 7), true),
        ];
        for (tv, with_date) in stamps {
            ts_date_hmsfrac_print(&mut ndo, tv, with_date, false).expect("written");
            ndo.write_raw(b"|").expect("written");
        }
        ndo.tstamp_precision = TstampPrecision::Nano;
        ts_date_hmsfrac_print(&mut ndo, at(946_684_800, 42), false, false).expect("written");
        drop(ndo);
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "01:02:03.000005|01:02:03.999999|01:02:04.000000|\
             01:02:04.1000000 (invalid us)|2000-01-01 01:02:04.000007|00:00:00.000000042"
        );
    }

    #[test]
    fn fixed_point_numbers_are_formatted_like_glibc() {
        assert_eq!(printf_fixed(8.0, 3), "8.000");
        assert_eq!(printf_fixed(1.0625, 3), "1.062");
        assert_eq!(printf_fixed(f64::NAN, 3), "nan");
        assert_eq!(printf_fixed(-f64::NAN, 3), "-nan");
        assert_eq!(printf_fixed(f64::INFINITY, 3), "inf");
        assert_eq!(printf_fixed(f64::NEG_INFINITY, 3), "-inf");
    }

    #[test]
    fn shortest_numbers_are_formatted_like_glibc() {
        // The results of `printf("%.10g")` and `printf("%#x")` of C.
        let cases = [
            (0.0, "0"),
            (-0.0, "-0"),
            (1.0, "1"),
            (-2.5, "-2.5"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (123_456.0, "123456"),
            (1e10, "1e+10"),
            (123_456_789_012.0, "1.23456789e+11"),
            (9_999_999_999.5, "1e+10"),
            (f64::from(0.1f32), "0.1000000015"),
            (1e-300, "1e-300"),
            (f64::NAN, "nan"),
            (f64::NEG_INFINITY, "-inf"),
        ];
        for (value, text) in cases {
            assert_eq!(printf_g(value, 10), text, "{value}");
        }
        assert_eq!(printf_g(0.5, 0), "0.5");
        assert_eq!(printf_alt_hex(0), "0");
        assert_eq!(printf_alt_hex(0x1f), "0x1f");
    }

    #[test]
    fn netmasks_give_their_prefix_length() {
        // The table of util-print.c, mask2plen, has the 33 contiguous masks.
        for len in 0..=32u32 {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            assert_eq!(mask2plen(mask), len as i32, "{mask:08x}");
        }
        assert_eq!(mask2plen(0xff00_ff00), -1);
        assert_eq!(mask2plen(0x0000_00ff), -1);
        assert_eq!(mask2plen(0x7fff_ffff), -1);
    }

    #[test]
    fn strings_stop_at_a_nul_byte_or_the_end_of_the_data() {
        fn printjnp(data: &[u8], offset: usize, n: u32) -> (String, bool) {
            let mut out = Vec::new();
            let cut = {
                let mut ndo = Netdissect::new(&mut out);
                matches!(nd_printjnp(&mut ndo, data, offset, n), Err(Stop::Truncated))
            };
            (String::from_utf8(out).expect("text"), cut)
        }
        assert_eq!(printjnp(b"ab\x01\0cd", 0, 9), ("ab^A".into(), false));
        assert_eq!(printjnp(b"abc", 1, 2), ("bc".into(), false));
        assert_eq!(printjnp(b"abc", 1, 3), ("bc".into(), true));
    }

    #[test]
    fn bits_are_named_in_the_order_of_the_table() {
        let table: &[(u16, &str)] = &[(0, "zero"), (1, "one"), (6, "two-four"), (2, "two")];
        assert_eq!(bittok2str(table, 7).as_deref(), Some("one, two-four, two"));
        assert_eq!(bittok2str(table, 2).as_deref(), Some("two"));
        assert_eq!(bittok2str(table, 0x10), None);
        assert_eq!(bittok2str(table, 0), None);
        assert_eq!(bittok2str_internal(table, 3, "").as_deref(), Some("onetwo"));
        assert_eq!(bittok2str_or(table, 3, "none"), "one, two");
        assert_eq!(bittok2str_or(table, 0x10, "none"), "none");
        assert_eq!(tok2str_or_else(table, 6, |v| format!("#{v}")), "two-four");
        assert_eq!(tok2str_or_else(table, 5, |v| format!("#{v}")), "#5");
        assert_eq!(
            [b'a', b' ', b'~', 0x1f, 0x7f, 0xff].map(ascii_or_dot),
            ['a', ' ', '~', '.', '.', '.']
        );
        let long = [
            (1u32, "x".repeat(600).leak() as &str),
            (2, "y".repeat(600).leak()),
        ];
        assert_eq!(bittok2str(&long, 3).map(|t| t.len()), Some(1024));
    }

    fn tv(sec: i64, usec: i64) -> Timeval {
        Timeval { sec, usec }
    }

    /// Prints the time stamps one after another with the given options.
    fn stamps(tflag: u32, precision: TstampPrecision, list: &[Timeval]) -> Vec<String> {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.tflag = tflag;
        ndo.tstamp_precision = precision;
        for &t in list {
            ts_print(&mut ndo, t).expect("output");
            nd_print!(ndo, "|").expect("output");
        }
        let text = String::from_utf8(out).expect("text");
        let mut printed: Vec<String> = text.split('|').map(str::to_owned).collect();
        printed.pop();
        printed
    }

    fn micro(tflag: u32, list: &[Timeval]) -> Vec<String> {
        stamps(tflag, TstampPrecision::Micro, list)
    }

    #[test]
    fn days_from_civil_inverts_gmtime() {
        for t in [
            -86_400 * 800_000,
            -1,
            0,
            951_868_799,
            951_868_800,
            32_503_680_000,
        ] {
            let tm = gmtime(t).unwrap();
            let secs = tm.hour * 3600 + tm.min * 60 + tm.sec;
            assert_eq!(days_from_civil(tm.year, tm.month, tm.day) * 86400 + secs, t);
        }
    }

    #[test]
    fn localtime_in_gmt_has_no_offset() {
        // The tests run with TZ set to GMT0.
        let tm = localtime(1_234_567_890).unwrap();
        assert_eq!((tm.hour, tm.min, tm.gmtoff), (23, 31, 0));
        assert_eq!(nd_format_time("%z %Z", Some(&tm)), "+0000 GMT");
    }

    #[test]
    fn gmtime_finds_the_civil_date() {
        let tm = |t, year, month, day, wday, yday, hour, min, sec| {
            Some(Tm {
                year,
                month,
                day,
                wday,
                yday,
                hour,
                min,
                sec,
                time: t,
                gmtoff: 0,
                zone: "GMT".to_owned(),
            })
        };
        assert_eq!(gmtime(0), tm(0, 1970, 1, 1, 4, 0, 0, 0, 0));
        // 951868799 is the last second of 2000-02-29.
        assert_eq!(
            gmtime(951_868_799),
            tm(951_868_799, 2000, 2, 29, 2, 59, 23, 59, 59)
        );
        // 4107542400 is 2100-03-01, as 2100 has no leap day.
        assert_eq!(
            gmtime(4_107_542_400),
            tm(4_107_542_400, 2100, 3, 1, 1, 59, 0, 0, 0)
        );
        // 2000 has a leap day, so the first of March is its day 60.
        assert_eq!(gmtime(951_868_800).map(|tm| tm.yday), Some(60));
        assert_eq!(
            gmtime(253_402_300_799),
            tm(253_402_300_799, 9999, 12, 31, 5, 364, 23, 59, 59)
        );
        // The largest year of a 32-bit tm_year, 2147485547,
        // ends one second before 67768036191676800.
        assert_eq!(
            gmtime(67_768_036_191_676_799),
            tm(
                67_768_036_191_676_799,
                2_147_485_547,
                12,
                31,
                3,
                364,
                23,
                59,
                59
            )
        );
        assert_eq!(gmtime(67_768_036_191_676_800), None);
        // The last second of 1969 was on a Wednesday.
        assert_eq!(gmtime(-1), tm(-1, 1969, 12, 31, 3, 364, 23, 59, 59));
        assert_eq!(gmtime(i64::MAX), None);
    }

    #[test]
    fn format_time_pads_like_strftime() {
        let tm = gmtime(946_684_800).expect("converts");
        assert_eq!(
            nd_format_time("%Y-%m-%dT%H:%M:%SZ", Some(&tm)),
            "2000-01-01T00:00:00Z"
        );
        assert_eq!(nd_format_time("%H %q%", Some(&tm)), "00 %q%");
        assert_eq!(ctime(946_684_800), "Sat Jan  1 00:00:00 2000");
        assert_eq!(ctime(1_234_567_890), "Fri Feb 13 23:31:30 2009");
        assert_eq!(
            nd_format_time("%Y", None),
            "[localtime() or gmtime() couldn't convert the date and time]"
        );
    }

    /// The escapes of tests/STRFTIME.txt undone.
    fn unescape(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        }
        out
    }

    #[test]
    fn strftime_follows_glibc_in_the_c_locale() {
        // Formats with each conversion, flag, width and modifier, and what
        // glibc makes of them for the times of the first line.
        let corpus = include_str!("../../../tests/STRFTIME.txt");
        let mut lines = corpus.lines();
        let times: Vec<Tm> = lines
            .next()
            .expect("times")
            .split('\t')
            .skip(1)
            .map(|t| gmtime(t.parse().expect("number")).expect("converts"))
            .collect();
        let mut checked = 0;
        let mut wrong = Vec::new();
        for line in lines {
            let mut fields = line.split('\t');
            let format = unescape(fields.next().expect("format"));
            for (tm, expected) in times.iter().zip(fields) {
                let text = strftime(format.as_bytes(), tm, 4096)
                    .map(|text| String::from_utf8(text).expect("text"));
                if text != Some(unescape(expected)) {
                    wrong.push(format!(
                        "{format:?} at {}: {text:?} for {expected:?}",
                        tm.time
                    ));
                }
                checked += 1;
            }
        }
        assert!(checked > 10_000, "{checked}");
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    #[test]
    fn strftime_stops_at_the_size_of_the_buffer() {
        let tm = gmtime(1_234_567_890).expect("converts");
        assert_eq!(strftime(b"%Y", &tm, 5), Some("2009".into()));
        assert_eq!(strftime(b"%Y", &tm, 4), None);
        assert_eq!(
            strftime(b"%10c", &tm, 25),
            Some("Fri Feb 13 23:31:30 2009".into())
        );
        assert_eq!(strftime(b"%30c", &tm, 30), None);
        assert_eq!(strftime(b"", &tm, 0), Some(Vec::new()));
        // Huge widths stop at the size before the padding is made.
        for format in [
            "%99999999999999999999d",
            "%_2147483647e",
            "%2147483647s",
            "%-9999z",
        ] {
            assert_eq!(strftime(format.as_bytes(), &tm, 4096), None, "{format}");
        }
        assert_eq!(strftime(b"%-99999d", &tm, 4096), None);
        assert_eq!(strftime(b"%4096d", &tm, 4096), None);
        assert_eq!(strftime(b"%4095d", &tm, 4096).map(|t| t.len()), Some(4095));
    }

    #[test]
    fn default_format_is_the_time_of_day() {
        assert_eq!(micro(0, &[tv(981_173_106, 938_066)]), ["04:05:06.938066 "]);
        assert_eq!(
            micro(4, &[tv(981_173_106, 7)]),
            ["2001-02-03 04:05:06.000007 "]
        );
        assert_eq!(
            stamps(4, TstampPrecision::Nano, &[tv(981_173_106, 7)]),
            ["2001-02-03 04:05:06.000000007 "]
        );
        assert_eq!(
            micro(4, &[tv(253_402_300_800, 0)]),
            ["10000-01-01 00:00:00.000000 "]
        );
        assert_eq!(micro(1, &[tv(1, 2)]), [""]);
        assert_eq!(micro(6, &[tv(1, 2)]), [""]);
    }

    #[test]
    fn unix_format_is_seconds_and_fraction() {
        assert_eq!(micro(2, &[tv(981_173_106, 938_066)]), ["981173106.938066 "]);
        assert_eq!(
            stamps(2, TstampPrecision::Nano, &[tv(0, 999_999_999)]),
            ["0.999999999 "]
        );
    }

    #[test]
    fn bad_time_stamps_are_marked() {
        let bad = [
            tv(-1, 0),
            tv(5, 1_000_000),
            tv(5, -1),
            tv(67_768_036_191_676_800, 0),
        ];
        assert_eq!(
            micro(4, &bad),
            [
                "[timestamp overflow] ",
                "1970-01-01 00:00:05.1000000 (invalid us) ",
                "1970-01-01 00:00:05.4294967295 (invalid us) ",
                "[localtime() or gmtime() couldn't convert the date and time].000000 ",
            ]
        );
        assert_eq!(
            micro(2, &bad[..2]),
            ["[timestamp overflow] ", "5.1000000 (invalid us) "]
        );
        assert_eq!(
            stamps(0, TstampPrecision::Nano, &[tv(5, 1_000_000_000)]),
            ["00:00:05.1000000000 (invalid ns) "]
        );
    }

    #[test]
    fn deltas_count_from_the_previous_packet() {
        let list = [tv(10, 900_000), tv(12, 100_000), tv(12, 100_000), tv(11, 0)];
        assert_eq!(
            micro(3, &list),
            [
                " 00:00:00.000000 ",
                " 00:00:01.200000 ",
                " 00:00:00.000000 ",
                "-00:00:01.100000 ",
            ]
        );
        let list = [tv(10, 900_000_000), tv(11, 100_000_000)];
        assert_eq!(
            stamps(3, TstampPrecision::Nano, &list),
            [" 00:00:00.000000000 ", " 00:00:00.200000000 "]
        );
    }

    #[test]
    fn deltas_count_from_the_first_packet() {
        let list = [tv(10, 0), tv(12, 5), tv(9, 999_999), tv(100_000, 0)];
        assert_eq!(
            micro(5, &list),
            [
                " 00:00:00.000000 ",
                " 00:00:02.000005 ",
                "-00:00:00.000001 ",
                " 03:46:30.000000 ",
            ]
        );
    }

    #[test]
    fn a_first_time_stamp_of_zero_leaves_the_reference_unset() {
        let list = [tv(0, 0), tv(5, 0), tv(7, 0)];
        assert_eq!(
            micro(5, &list),
            [
                " 00:00:00.000000 ",
                " 00:00:00.000000 ",
                " 00:00:02.000000 "
            ]
        );
    }

    #[test]
    fn protocol_names_are_printed() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.protocol = "unsupported";
        nd_print_protocol_caps(&mut ndo).expect("output");
        nd_print_trunc(&mut ndo).expect("output");
        assert_eq!(out, b"UNSUPPORTED [|unsupported]");
    }

    const CMDS: &[&str] = &["GET", "PUT"];

    /// The output of txtproto_print as "proto" for `data` of `len` bytes,
    /// with the marker of the original for a cut packet.
    fn txt_with(data: &[u8], len: u32, cmds: Option<&[&str]>, flags: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.protocol = "proto";
            if let Err(Stop::Truncated) = txtproto_print(&mut ndo, data, len, cmds, flags) {
                nd_print_trunc(&mut ndo).expect("output");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn txt(data: &[u8], vflag: u32) -> String {
        let len = u32::try_from(data.len()).expect("small");
        txt_with(data, len, Some(CMDS), RESP_CODE_SECOND_TOKEN, vflag)
    }

    #[test]
    fn text_requests_and_responses() {
        let request = b"GET / HTTP/1.1\r\nHost: a\tb\n\r\nbody";
        assert_eq!(txt(request, 0), "PROTO: GET / HTTP/1.1");
        assert_eq!(
            txt(request, 1),
            "PROTO, length: 32\n\tGET / HTTP/1.1\n\tHost: a\tb\n\t\n\tbody"
        );
        // Commands match in any case.
        assert_eq!(txt(b"put  x", 0), "PROTO: put  x");
        assert_eq!(txt(b"HTTP/1.1 200 OK\r\n", 0), "PROTO: HTTP/1.1 200 OK");
        assert_eq!(txt(b"HTTP/1.1 2000 OK\r\n", 0), "PROTO");
        assert_eq!(txt(b"HTTP/1.1 20 OK\r\n", 0), "PROTO");
        // A tab ends a token, and the white space after it ends the skip.
        assert_eq!(txt(b"HTTP/1.1\t200 OK", 0), "PROTO");
        assert_eq!(txt(b"HTTP/1.1  200\r\n", 0), "PROTO: HTTP/1.1  200");
        // A continuation of a body, a line that starts with a space and
        // tokens with bytes outside printable ASCII.
        assert_eq!(txt(b"some data\r\n", 1), "PROTO");
        assert_eq!(txt(b" GET /\r\n", 0), "PROTO");
        assert_eq!(txt(b"G\xc5T /\r\n", 0), "PROTO");
        assert_eq!(txt(b"GE\x01 /\r\n", 0), "PROTO");
        assert_eq!(txt(b"", 0), "PROTO");
        // The code is the first token without RESP_CODE_SECOND_TOKEN.
        assert_eq!(txt_with(b"200 OK", 6, Some(CMDS), 0, 0), "PROTO: 200 OK");
        assert_eq!(txt_with(b"x 200", 5, Some(CMDS), 0, 0), "PROTO");
        // Without commands every payload is text.
        assert_eq!(txt_with(b"220 hi\r\n", 8, None, 0, 0), "PROTO: 220 hi");
        assert_eq!(txt_with(b" \x01", 2, None, 0, 1), "PROTO, length: 2");
    }

    #[test]
    fn tokens_have_room_for_128_characters() {
        let long = |n| [&b"a".repeat(n)[..], b" 200\n"].concat();
        assert_eq!(
            txt(&long(128), 0),
            format!("PROTO: {} 200", "a".repeat(128))
        );
        assert_eq!(txt(&long(129), 0), "PROTO");
    }

    #[test]
    fn lines_end_with_lf_or_cr_lf() {
        // A CR without LF stops the lines and is not printed, and so is a
        // CR at the end of the packet.
        assert_eq!(txt(b"GET x\ry", 0), "PROTO");
        assert_eq!(txt(b"GET x\r", 1), "PROTO, length: 6");
        assert_eq!(txt(b"GET x\nab\x7fc\nd", 1), "PROTO, length: 12\n\tGET x");
        assert_eq!(txt(b"GET x\nlast", 1), "PROTO, length: 10\n\tGET x\n\tlast");
    }

    #[test]
    fn cut_text() {
        // A cut token is no token, a cut line stops the packet.
        assert_eq!(
            txt_with(b"GET / HTTP/1.1", 30, Some(CMDS), RESP_CODE_SECOND_TOKEN, 0),
            "PROTO [|proto]"
        );
        assert_eq!(
            txt_with(b"HTTP/1.1 20", 30, Some(CMDS), RESP_CODE_SECOND_TOKEN, 0),
            "PROTO"
        );
        assert_eq!(
            txt_with(b"GET x\r", 30, Some(CMDS), RESP_CODE_SECOND_TOKEN, 1),
            "PROTO, length: 30 [|proto]"
        );
    }

    #[test]
    fn damaged_text_does_not_panic() {
        let data = b"GET / x\r\nA: b\r\r\n\n \t\x80\xff200 \r";
        for cut in 0..=data.len() {
            let part = data.get(..cut).expect("in range");
            for len in [0, 1, 5, 20, u32::MAX] {
                for vflag in 0..2 {
                    for cmds in [None, Some(CMDS)] {
                        txt_with(part, len, cmds, RESP_CODE_SECOND_TOKEN, vflag);
                        txt_with(part, len, cmds, 0, vflag);
                    }
                }
            }
        }
    }
}
