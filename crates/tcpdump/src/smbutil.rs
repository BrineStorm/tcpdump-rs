// Copyright (C) Andrew Tridgell 1995-1999
//
// This software may be distributed either under the terms of the
// BSD-style license that accompanies tcpdump or the GNU GPL version 2
// or later

//! The format strings, names, dates and error codes of SMB. smbutil.c.
//!
//! The functions take the captured bytes `data` of the region that the
//! printer was given and positions in it, where the original takes
//! pointers. `maxbuf` is the end that the lengths of the packet give. It
//! may lie past the captured bytes, and a read there stops the printer
//! like the `GET_` macros of the original.

#![deny(clippy::indexing_slicing)]

use crate::extract::{
    get_be_u16, get_be_u32, get_be_u64, get_bytes, get_le_u16, get_le_u32, get_le_u64, get_u8,
    tcheck_len,
};
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, Truncated, name_text, nd_print};
use crate::util_print::{
    fn_print_char, localtime, nd_ascii_isprint, nd_format_time, nd_print_trunc,
};

/// The state that the SMB printers of the original keep in static
/// variables from one packet to the next.
#[derive(Debug, Default)]
pub struct SmbState {
    /// smbutil.c, stringlen and stringlen_is_set. The length that a format
    /// item `l` reads for the strings `c` and `C` after it.
    stringlen: Option<u32>,
    /// smbutil.c, smb_fdata, depth. A packet cut inside a list leaves it
    /// raised, because the longjmp of the original skips the decrement. It
    /// then hides the dump of the remaining data of later packets.
    depth: i32,
    /// print-smb.c, startbuf. The start of the SMB message, which the
    /// names and the padding of Unicode strings count from.
    pub(crate) startbuf: usize,
    /// print-smb.c, request. Whether the SMB message is a request.
    pub(crate) request: bool,
    /// print-smb.c, unicodestr. Whether the strings of the message are
    /// Unicode.
    pub(crate) unicodestr: bool,
    /// print-smb.c, print_trans2, fn. The index in the table of TRANS2
    /// subcommands of the last request, for the reply after it.
    pub(crate) trans2_fn: usize,
    /// print-smb.c, trans2_qfsinfo, level. The level of the last request,
    /// for the reply after it.
    pub(crate) qfsinfo_level: u32,
}

/// The size of the buffer of unistr, which keeps the start of longer
/// strings.
const MAX_UNISTR_SIZE: usize = 1000;

/// smbutil.c, smb_reset.
pub(crate) fn smb_reset(ndo: &mut Netdissect) {
    ndo.smb.stringlen = None;
}

/// The fields of a DOS date and time. Fields out of their range stay, and
/// mktime moves them into the next ones. smbutil.c, interpret_dos_date.
fn interpret_dos_date(date: u32) -> tcpdump_sys::Tm {
    let byte = |n: u32| ((date >> (8 * n)) & 0xff) as i32;
    let (p0, p1, p2, p3) = (byte(0), byte(1), byte(2), byte(3));
    tcpdump_sys::Tm {
        sec: 2 * (p0 & 0x1f),
        min: (p0 >> 5) + ((p1 & 0x7) << 3),
        hour: p1 >> 3,
        mday: p2 & 0x1f,
        mon: (p2 >> 5) + ((p3 & 0x1) << 3) - 1,
        year: (p3 >> 1) + 80,
        ..Default::default()
    }
}

/// smbutil.c, int_unix_date.
fn int_unix_date(dos_date: u32) -> i64 {
    if dos_date == 0 {
        return 0;
    }
    let mut tm = interpret_dos_date(dos_date);
    tm.wday = 1;
    tm.yday = 1;
    tm.isdst = 0;
    tcpdump_sys::mktime(&tm)
}

/// smbutil.c, make_unix_date.
fn make_unix_date(data: &[u8], pos: usize) -> Result<i64, Truncated> {
    Ok(int_unix_date(get_le_u32(data, pos)?))
}

/// A DOS date with its halves swapped. smbutil.c, make_unix_date2.
fn make_unix_date2(data: &[u8], pos: usize) -> Result<i64, Truncated> {
    let x = get_le_u32(data, pos)?;
    Ok(int_unix_date(x.rotate_left(16)))
}

/// The time of a FILETIME, in units of 100 ns since 1601, from its upper
/// five bytes. The original computes it in floating point with a fudge
/// factor. smbutil.c, interpret_long_date.
fn interpret_long_date(data: &[u8], pos: usize) -> Result<i64, Truncated> {
    let high = f64::from(get_le_u32(data, pos + 4)?);
    let low = f64::from(get_u8(data, pos + 3)?);
    let mut d = (high * 256.0 + low) * (1.0e-7 * f64::from(1 << 24));
    d -= 369.0 * 365.25 * 24.0 * 60.0 * 60.0;
    d += f64::from(3 * 24 * 60 * 60 + 6 * 60 * 60 + 2);
    if d < 0.0 {
        return Ok(0);
    }
    Ok(d as i64)
}

/// Decodes the NetBIOS name at `pos` into `out`. The type of the name,
/// the last byte as a signed char, 0 for a name of a wrong form, or -1 when
/// the name goes past the end. smbutil.c, name_interpret.
fn name_interpret(
    data: &[u8],
    mut pos: usize,
    maxbuf: usize,
    out: &mut Vec<u8>,
) -> Result<i32, Truncated> {
    if pos >= maxbuf {
        return Ok(-1);
    }
    let mut len = get_u8(data, pos)? / 2;
    pos += 1;
    out.clear();
    if len > 30 || len == 0 {
        return Ok(0);
    }
    while len > 0 {
        if tcheck_len(data, pos, 2).is_err() || pos + 1 >= maxbuf {
            return Ok(-1);
        }
        let (high, low) = (get_u8(data, pos)?, get_u8(data, pos + 1)?);
        if !(b'A'..=b'P').contains(&high) || !(b'A'..=b'P').contains(&low) {
            return Ok(0);
        }
        out.push(((high - b'A') << 4) + (low - b'A'));
        pos += 2;
        len -= 1;
    }
    Ok(out.last().map_or(0, |&last| i32::from(last as i8)))
}

/// The position of the NetBIOS name at `ofs` from `buf`, after a
/// compression pointer. `None` when the name goes past the end.
/// smbutil.c, name_ptr.
fn name_ptr(
    data: &[u8],
    buf: usize,
    ofs: usize,
    maxbuf: usize,
) -> Result<Option<usize>, Truncated> {
    let mut p = buf + ofs;
    if p >= maxbuf {
        return Ok(None);
    }
    let c = get_u8(data, p)?;
    if c & 0xc0 == 0xc0 {
        if tcheck_len(data, p, 2).is_err() || p + 1 >= maxbuf {
            return Ok(None);
        }
        let l = usize::from(get_be_u16(data, p)? & 0x3fff);
        if l == 0 {
            // The pointer points at itself.
            return Ok(None);
        }
        p = buf + l;
        if p >= maxbuf || tcheck_len(data, p, 1).is_err() {
            return Ok(None);
        }
    }
    Ok(Some(p))
}

/// smbutil.c, name_extract.
fn name_extract(
    data: &[u8],
    buf: usize,
    ofs: usize,
    maxbuf: usize,
    name: &mut Vec<u8>,
) -> Result<i32, Truncated> {
    name.clear();
    match name_ptr(data, buf, ofs, maxbuf)? {
        Some(p) => name_interpret(data, p, maxbuf, name),
        None => Ok(-1),
    }
}

/// The size of the NetBIOS name at `s`, or `None` when it goes past the
/// end. smbutil.c, name_len.
fn name_len(data: &[u8], mut s: usize, maxbuf: usize) -> Result<Option<usize>, Truncated> {
    let s0 = s;
    if s >= maxbuf {
        return Ok(None);
    }
    if get_u8(data, s)? & 0xc0 == 0xc0 {
        return Ok(Some(2));
    }
    while get_u8(data, s)? != 0 {
        if s >= maxbuf {
            return Ok(None);
        }
        s += usize::from(get_u8(data, s)?) + 1;
        if tcheck_len(data, s, 1).is_err() {
            return Ok(None);
        }
    }
    Ok(Some(s - s0 + 1))
}

/// smbutil.c, print_asc.
fn print_asc(ndo: &mut Netdissect, data: &[u8], pos: usize, len: u32) -> PrintResult {
    for i in 0..len as usize {
        fn_print_char(ndo, get_u8(data, pos + i)?)?;
    }
    Ok(())
}

/// smbutil.c, name_type_str.
fn name_type_str(name_type: i32) -> &'static str {
    match name_type {
        0 => "Workstation",
        0x03 => "Client?",
        0x20 => "Server",
        0x1d => "Master Browser",
        0x1b => "Domain Controller",
        0x1e => "Browser Server",
        _ => "Unknown",
    }
}

/// A dump of `len` bytes at `buf`, 16 to a line with their text.
/// smbutil.c, smb_data_print.
pub(crate) fn smb_data_print(
    ndo: &mut Netdissect,
    data: &[u8],
    buf: usize,
    len: u32,
) -> PrintResult {
    if len == 0 {
        return Ok(());
    }
    nd_print!(ndo, "[000] ")?;
    let mut i = 0u32;
    while i < len {
        let byte = get_u8(data, buf + i as usize)?;
        nd_print!(ndo, "{byte:02X} ")?;
        i += 1;
        if i.is_multiple_of(8) {
            nd_print!(ndo, " ")?;
        }
        if i.is_multiple_of(16) {
            print_asc(ndo, data, buf + i as usize - 16, 8)?;
            nd_print!(ndo, " ")?;
            print_asc(ndo, data, buf + i as usize - 8, 8)?;
            nd_print!(ndo, "\n")?;
            if i < len {
                nd_print!(ndo, "[{i:03X}] ")?;
            }
        }
    }
    let tail = i % 16;
    if tail != 0 {
        let n = 16 - tail;
        nd_print!(ndo, " ")?;
        if n > 8 {
            nd_print!(ndo, " ")?;
        }
        for _ in 0..n {
            nd_print!(ndo, "   ")?;
        }
        let n = tail.min(8);
        print_asc(ndo, data, buf + (i - tail) as usize, n)?;
        nd_print!(ndo, " ")?;
        let n = tail - n;
        if n > 0 {
            print_asc(ndo, data, buf + (i - n) as usize, n)?;
        }
        nd_print!(ndo, "\n")?;
    }
    Ok(())
}

/// The names of the bits set in `val`. `fmt` names the bits from the
/// lowest, each name followed by `|`. smbutil.c, write_bits.
fn write_bits(ndo: &mut Netdissect, val: u32, fmt: &[u8]) -> PrintResult {
    let mut names = fmt.split(|&c| c == b'|').peekable();
    let mut i = 0u32;
    while let Some(name) = names.next() {
        // The text after the last `|` names no bit.
        if names.peek().is_none() {
            break;
        }
        if !name.is_empty() && val & 1u32.checked_shl(i).unwrap_or(0) != 0 {
            nd_print!(ndo, "{} ", name_text(name))?;
        }
        i += 1;
    }
    Ok(())
}

/// Bytes as `printf` prints them with `%-*.*s`, up to a NUL or `width`
/// bytes and padded to `width`.
fn padded(bytes: &[u8], width: usize) -> String {
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    let text = name_text(bytes.get(..end.min(width)).unwrap_or_default());
    format!("{text:<width$}")
}

/// The text of the string at `s`, as ASCII or as UCS-2 that the start of
/// the message aligns, with dots for the characters that do not print.
/// The size is `strsize`, or up to the NUL when `is_null_terminated`. Also
/// the position after the string, or `None` when the string is cut, where
/// the original jumps to `trunc` with the text so far. smbutil.c, unistr.
fn unistr(
    data: &[u8],
    startbuf: usize,
    mut s: usize,
    mut strsize: u32,
    is_null_terminated: bool,
    use_unicode: bool,
) -> Result<(String, Option<usize>), Truncated> {
    let mut text = String::new();
    // The padding that puts the string on an even boundary.
    if use_unicode && !s.wrapping_sub(startbuf).is_multiple_of(2) {
        if tcheck_len(data, s, 1).is_err() {
            return Ok((text, None));
        }
        s += 1;
    }
    if is_null_terminated {
        // The length counts the NUL.
        strsize = 0;
        let mut sp = s;
        loop {
            let c = if use_unicode {
                get_le_u16(data, sp)?
            } else {
                u16::from(get_u8(data, sp)?)
            };
            let size = if use_unicode { 2 } else { 1 };
            sp += size;
            strsize = strsize.wrapping_add(size as u32);
            if c == 0 {
                break;
            }
        }
    }
    let size = if use_unicode { 2 } else { 1 };
    while strsize >= size {
        let c = if use_unicode {
            get_le_u16(data, s)?
        } else {
            u16::from(get_u8(data, s)?)
        };
        s += size as usize;
        strsize -= size;
        if c == 0 {
            // Counted strings may have a NUL inside. The rest of the data
            // is skipped once it is known to be there.
            if tcheck_len(data, s, strsize as usize).is_err() {
                return Ok((text, None));
            }
            s += strsize as usize;
            strsize = 0;
            break;
        }
        if text.len() < MAX_UNISTR_SIZE {
            let c = u8::try_from(c).ok().filter(|&c| nd_ascii_isprint(c));
            text.push(c.map_or('.', char::from));
        }
    }
    if use_unicode && strsize == 1 {
        // Half of a code point.
        if tcheck_len(data, s, 1).is_err() {
            return Ok((text, None));
        }
        s += 1;
    }
    Ok((text, Some(s)))
}

/// The number at `at` in a format, as `atoi` reads it, and the position
/// after its digits.
fn atoi(fmt: &[u8], at: usize) -> (usize, usize) {
    let mut n = 0usize;
    let mut i = at;
    while let Some(&c) = fmt.get(i).filter(|c| c.is_ascii_digit()) {
        n = n.saturating_mul(10).saturating_add(usize::from(c - b'0'));
        i += 1;
    }
    (n, i)
}

fn get_u16(data: &[u8], pos: usize, reverse: bool) -> Result<u16, Truncated> {
    if reverse {
        get_be_u16(data, pos)
    } else {
        get_le_u16(data, pos)
    }
}

fn get_u32(data: &[u8], pos: usize, reverse: bool) -> Result<u32, Truncated> {
    if reverse {
        get_be_u32(data, pos)
    } else {
        get_le_u32(data, pos)
    }
}

/// Prints the item `fmt` of a format at `buf`. The position after it, or
/// `None` after the mark of a cut. smbutil.c, smb_fdata1.
fn smb_fdata1(
    ndo: &mut Netdissect,
    data: &[u8],
    buf: usize,
    fmt: &[u8],
    maxbuf: usize,
    unicodestr: bool,
) -> Result<Option<usize>, Stop> {
    match fdata1(ndo, data, buf, fmt, maxbuf, unicodestr) {
        Ok(buf) => Ok(Some(buf)),
        Err(Goto::Trunc) => {
            nd_print_trunc(ndo)?;
            Ok(None)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The body of smb_fdata1, with its label `trunc` as `Goto::Trunc`.
fn fdata1(
    ndo: &mut Netdissect,
    data: &[u8],
    mut buf: usize,
    fmt: &[u8],
    maxbuf: usize,
    unicodestr: bool,
) -> Result<usize, Goto> {
    const ATTRIB_FMT: &[u8] = b"READONLY|HIDDEN|SYSTEM|VOLUME|DIR|ARCHIVE|";
    let tcheck = |pos: usize, len: usize| tcheck_len(data, pos, len).map_err(|_| Goto::Trunc);
    let startbuf = ndo.smb.startbuf;
    let mut reverse = false;
    let mut f = 0;
    while let Some(&c) = fmt.get(f) {
        if buf >= maxbuf {
            break;
        }
        f += 1;
        match c {
            b'a' => {
                write_bits(ndo, u32::from(get_u8(data, buf)?), ATTRIB_FMT)?;
                buf += 1;
            }
            b'A' => {
                write_bits(ndo, u32::from(get_le_u16(data, buf)?), ATTRIB_FMT)?;
                buf += 2;
            }
            b'{' => {
                let rest = fmt.get(f..).unwrap_or_default();
                let len = rest.iter().position(|&c| c == b'}').unwrap_or(rest.len());
                // The buffer of the original keeps 127 bytes.
                let bits = rest.get(..len.min(127)).unwrap_or_default();
                f += len + 1;
                write_bits(ndo, u32::from(get_u8(data, buf)?), bits)?;
                buf += 1;
            }
            b'P' => {
                let (l, end) = atoi(fmt, f);
                tcheck(buf, l)?;
                buf += l;
                f = end;
            }
            b'r' => reverse = !reverse,
            b'b' => {
                let x = get_u8(data, buf)?;
                nd_print!(ndo, "{x} (0x{x:x})")?;
                buf += 1;
            }
            b'd' => {
                let x = i32::from(get_u16(data, buf, reverse)? as i16);
                nd_print!(ndo, "{x} (0x{:x})", x as u32)?;
                buf += 2;
            }
            b'D' => {
                let x = get_u32(data, buf, reverse)? as i32;
                nd_print!(ndo, "{x} (0x{:x})", x as u32)?;
                buf += 4;
            }
            b'L' => {
                let x = if reverse {
                    get_be_u64(data, buf)?
                } else {
                    get_le_u64(data, buf)?
                };
                nd_print!(ndo, "{x} (0x{x:x})")?;
                buf += 8;
            }
            b'u' => {
                let x = get_u16(data, buf, reverse)?;
                nd_print!(ndo, "{x} (0x{x:x})")?;
                buf += 2;
            }
            b'U' => {
                let x = get_u32(data, buf, reverse)?;
                nd_print!(ndo, "{x} (0x{x:x})")?;
                buf += 4;
            }
            b'M' => {
                // The mixed byte order of the 64-bit lengths of locks.
                tcheck(buf, 8)?;
                let x1 = u64::from(get_u32(data, buf, reverse)?);
                let x2 = u64::from(get_u32(data, buf + 4, reverse)?);
                let x = (x1 << 32) | x2;
                nd_print!(ndo, "{x} (0x{x:x})")?;
                buf += 8;
            }
            b'B' => {
                let x = get_u8(data, buf)?;
                nd_print!(ndo, "0x{x:X}")?;
                buf += 1;
            }
            b'w' => {
                let x = get_u16(data, buf, reverse)?;
                nd_print!(ndo, "0x{x:X}")?;
                buf += 2;
            }
            b'W' => {
                let x = get_u32(data, buf, reverse)?;
                nd_print!(ndo, "0x{x:X}")?;
                buf += 4;
            }
            b'l' => {
                let (len, size) = match fmt.get(f) {
                    Some(b'b') => (u32::from(get_u8(data, buf)?), 1),
                    Some(b'd' | b'u') => (u32::from(get_u16(data, buf, reverse)?), 2),
                    Some(b'D' | b'U') => (get_u32(data, buf, reverse)?, 4),
                    _ => (0, 0),
                };
                if size != 0 {
                    ndo.smb.stringlen = Some(len);
                    nd_print!(ndo, "{len}")?;
                    buf += size;
                }
                f += 1;
            }
            b'S' | b'R' | b'Z' | b'Y' => {
                if matches!(c, b'Z' | b'Y') {
                    let kind = get_u8(data, buf)?;
                    if kind != 4 && kind != 2 {
                        nd_print!(ndo, "Error! ASCIIZ buffer of type {kind}")?;
                        return Ok(maxbuf);
                    }
                    buf += 1;
                }
                // `R` and `Y` are always ASCII.
                let unicode = unicodestr && matches!(c, b'S' | b'Z');
                let (text, end) = unistr(data, startbuf, buf, 0, true, unicode)?;
                nd_print!(ndo, "{text}")?;
                buf = end.ok_or(Goto::Trunc)?;
            }
            b's' => {
                let (l, end) = atoi(fmt, f);
                tcheck(buf, l)?;
                nd_print!(ndo, "{}", padded(get_bytes(data, buf, l)?, l))?;
                buf += l;
                f = end;
            }
            b'c' | b'C' => {
                let Some(stringlen) = ndo.smb.stringlen else {
                    nd_print!(ndo, "{{stringlen not set}}")?;
                    return Err(Goto::Trunc);
                };
                if c == b'c' {
                    let l = stringlen as usize;
                    tcheck(buf, l)?;
                    nd_print!(ndo, "{}", padded(get_bytes(data, buf, l)?, l))?;
                    buf += l;
                    f = atoi(fmt, f).1;
                } else {
                    let (text, end) = unistr(data, startbuf, buf, stringlen, false, unicodestr)?;
                    nd_print!(ndo, "{text}")?;
                    buf = end.ok_or(Goto::Trunc)?;
                }
            }
            b'h' => {
                let (l, end) = atoi(fmt, f);
                tcheck(buf, l)?;
                for _ in 0..l {
                    nd_print!(ndo, "{:02x}", get_u8(data, buf)?)?;
                    buf += 1;
                }
                f = end;
            }
            b'n' => {
                let (t, end) = atoi(fmt, f);
                let mut nbuf = Vec::new();
                match t {
                    1 => {
                        let ofs = buf.saturating_sub(startbuf);
                        let name_type = name_extract(data, startbuf, ofs, maxbuf, &mut nbuf)?;
                        if name_type < 0 {
                            return Err(Goto::Trunc);
                        }
                        let len = name_len(data, buf, maxbuf)?.ok_or(Goto::Trunc)?;
                        buf += len;
                        let name = padded(&nbuf, 15);
                        let kind = name_type_str(name_type);
                        nd_print!(ndo, "{name} NameType=0x{name_type:02X} ({kind})")?;
                    }
                    2 => {
                        let name_type = get_u8(data, buf + 15)?;
                        let name = padded(get_bytes(data, buf, 15)?, 15);
                        let kind = name_type_str(i32::from(name_type));
                        nd_print!(ndo, "{name} NameType=0x{name_type:02X} ({kind})")?;
                        buf += 16;
                    }
                    _ => {}
                }
                f = end;
            }
            b'T' => {
                let (kind, end) = atoi(fmt, f);
                let t = match kind {
                    1 | 2 => {
                        let x = get_le_u32(data, buf)?;
                        let t = if x == 0 || x == u32::MAX {
                            0
                        } else if kind == 1 {
                            make_unix_date(data, buf)?
                        } else {
                            make_unix_date2(data, buf)?
                        };
                        buf += 4;
                        t
                    }
                    3 => {
                        tcheck(buf, 8)?;
                        let t = interpret_long_date(data, buf)?;
                        buf += 8;
                        t
                    }
                    _ => 0,
                };
                let text = if t != 0 {
                    nd_format_time("%Y-%m-%d %T", localtime(t).as_ref())
                } else {
                    "NULL".to_owned()
                };
                nd_print!(ndo, "{text}\n")?;
                f = end;
            }
            _ => nd_print!(ndo, "{}", name_text(&[c]))?,
        }
    }
    if buf >= maxbuf && f < fmt.len() {
        nd_print!(ndo, "END OF BUFFER\n")?;
    }
    Ok(buf)
}

/// Prints the SMB data at `buf` that `fmt` describes, and dumps what the
/// format leaves before `maxbuf`. The position after the data, or `None`
/// after the mark of a cut. smbutil.c, smb_fdata.
pub(crate) fn smb_fdata(
    ndo: &mut Netdissect,
    data: &[u8],
    buf: usize,
    fmt: &str,
    maxbuf: usize,
    unicodestr: bool,
) -> Result<Option<usize>, Stop> {
    fdata(ndo, data, buf, fmt.as_bytes(), maxbuf, unicodestr)
}

fn fdata(
    ndo: &mut Netdissect,
    data: &[u8],
    mut buf: usize,
    fmt: &[u8],
    maxbuf: usize,
    unicodestr: bool,
) -> Result<Option<usize>, Stop> {
    let mut f = 0;
    while let Some(&c) = fmt.get(f) {
        f += 1;
        match c {
            b'*' => {
                // A list of the items that the rest of the format
                // describes, which may have lists itself.
                let rest = fmt.get(f..).unwrap_or_default();
                while buf < maxbuf {
                    ndo.smb.depth = ndo.smb.depth.wrapping_add(1);
                    // No SMB structure is nested that deep, and the limit
                    // keeps the stack small.
                    let buf2 = if ndo.smb.depth == 10 {
                        nd_print!(ndo, "(too many nested levels, not recursing)")?;
                        Some(buf)
                    } else {
                        fdata(ndo, data, buf, rest, maxbuf, unicodestr)?
                    };
                    ndo.smb.depth = ndo.smb.depth.wrapping_sub(1);
                    let Some(buf2) = buf2 else {
                        return Ok(None);
                    };
                    if buf2 == buf {
                        return Ok(Some(buf));
                    }
                    buf = buf2;
                }
                return Ok(Some(buf));
            }
            b'|' => {
                if buf >= maxbuf {
                    return Ok(Some(buf));
                }
            }
            b'%' => buf = maxbuf,
            b'#' => return Ok(Some(buf)),
            b'[' => {
                if buf >= maxbuf {
                    return Ok(Some(buf));
                }
                let rest = fmt.get(f..).unwrap_or_default();
                // The buffer of the original keeps items of up to 127
                // bytes.
                let Some(len) = rest
                    .iter()
                    .position(|&c| c == b']')
                    .filter(|&len| len < 128)
                else {
                    return Ok(Some(buf));
                };
                let item = rest.get(..len).unwrap_or_default();
                f += len + 1;
                match smb_fdata1(ndo, data, buf, item, maxbuf, unicodestr)? {
                    Some(next) => buf = next,
                    None => {
                        // The newline after the item ends the line.
                        if fmt.get(f) == Some(&b'\n') {
                            nd_print!(ndo, "\n")?;
                        }
                        return Ok(None);
                    }
                }
            }
            _ => nd_print!(ndo, "{}", name_text(&[c]))?,
        }
    }
    if ndo.smb.depth == 0 && buf < maxbuf {
        let len = (maxbuf - buf) as u32;
        nd_print!(ndo, "Data: ({len} bytes)\n")?;
        smb_data_print(ndo, data, buf, len)?;
        return Ok(Some(buf + len as usize));
    }
    Ok(Some(buf))
}

/// A row of the DOS error tables, with its name, code and message.
type ErrCode = (&'static str, i32, &'static str);
/// A class of errors, with its code, name and the table of its codes.
type ErrClass = (i32, &'static str, Option<&'static [ErrCode]>);

/// The text in the buffer of 128 bytes of the original.
fn snprintf_128(mut text: String) -> String {
    let mut len = text.len().min(127);
    while !text.is_char_boundary(len) {
        len -= 1;
    }
    text.truncate(len);
    text
}

/// The text of a DOS error. smbutil.c, smb_errstr.
pub(crate) fn smb_errstr(class: i32, num: i32) -> String {
    let Some(&(_, name, msgs)) = ERR_CLASSES.iter().find(|row| row.0 == class) else {
        return snprintf_128(format!("ERROR: Unknown error ({class},{num})"));
    };
    let text = match msgs.and_then(|msgs| msgs.iter().find(|row| row.1 == num)) {
        Some((err, _, message)) => format!("{name} - {err} ({message})"),
        None => format!("{name} - {num}"),
    };
    snprintf_128(text)
}

/// The name of an NT status. smbutil.c, nt_errstr.
pub(crate) fn nt_errstr(err: u32) -> String {
    match NT_ERRORS.iter().find(|row| row.0 == err) {
        Some((_, name)) => (*name).to_owned(),
        None => format!("0x{err:08x}"),
    }
}

// The tables below come from `python -I maint/smb_tables.py smbutil`.
const DOS_MSGS: &[ErrCode] = &[
    ("ERRbadfunc", 1, "Invalid function."),
    ("ERRbadfile", 2, "File not found."),
    ("ERRbadpath", 3, "Directory invalid."),
    ("ERRnofids", 4, "No file descriptors available"),
    ("ERRnoaccess", 5, "Access denied."),
    ("ERRbadfid", 6, "Invalid file handle."),
    ("ERRbadmcb", 7, "Memory control blocks destroyed."),
    (
        "ERRnomem",
        8,
        "Insufficient server memory to perform the requested function.",
    ),
    ("ERRbadmem", 9, "Invalid memory block address."),
    ("ERRbadenv", 10, "Invalid environment."),
    ("ERRbadformat", 11, "Invalid format."),
    ("ERRbadaccess", 12, "Invalid open mode."),
    ("ERRbaddata", 13, "Invalid data."),
    ("ERR", 14, "reserved."),
    ("ERRbaddrive", 15, "Invalid drive specified."),
    (
        "ERRremcd",
        16,
        "A Delete Directory request attempted to remove the server's current directory.",
    ),
    ("ERRdiffdevice", 17, "Not same device."),
    (
        "ERRnofiles",
        18,
        "A File Search command can find no more files matching the specified criteria.",
    ),
    (
        "ERRbadshare",
        32,
        "The sharing mode specified for an Open conflicts with existing FIDs on the file.",
    ),
    (
        "ERRlock",
        33,
        "A Lock request conflicted with an existing lock or specified an invalid mode, or an Unlock requested attempted to remove a lock held by another process.",
    ),
    (
        "ERRfilexists",
        80,
        "The file named in a Create Directory, Make New File or Link request already exists.",
    ),
    ("ERRbadpipe", 230, "Pipe invalid."),
    (
        "ERRpipebusy",
        231,
        "All instances of the requested pipe are busy.",
    ),
    ("ERRpipeclosing", 232, "Pipe close in progress."),
    ("ERRnotconnected", 233, "No process on other end of pipe."),
    ("ERRmoredata", 234, "There is more data to be returned."),
];
const SERVER_MSGS: &[ErrCode] = &[
    ("ERRerror", 1, "Non-specific error code."),
    (
        "ERRbadpw",
        2,
        "Bad password - name/password pair in a Tree Connect or Session Setup are invalid.",
    ),
    ("ERRbadtype", 3, "reserved."),
    (
        "ERRaccess",
        4,
        "The requester does not have the necessary access rights within the specified context for the requested function. The context is defined by the TID or the UID.",
    ),
    (
        "ERRinvnid",
        5,
        "The tree ID (TID) specified in a command was invalid.",
    ),
    ("ERRinvnetname", 6, "Invalid network name in tree connect."),
    (
        "ERRinvdevice",
        7,
        "Invalid device - printer request made to non-printer connection or non-printer request made to printer connection.",
    ),
    (
        "ERRqfull",
        49,
        "Print queue full (files) -- returned by open print file.",
    ),
    ("ERRqtoobig", 50, "Print queue full -- no space."),
    ("ERRqeof", 51, "EOF on print queue dump."),
    ("ERRinvpfid", 52, "Invalid print file FID."),
    (
        "ERRsmbcmd",
        64,
        "The server did not recognize the command received.",
    ),
    (
        "ERRsrverror",
        65,
        "The server encountered an internal error, e.g., system file unavailable.",
    ),
    (
        "ERRfilespecs",
        67,
        "The file handle (FID) and pathname parameters contained an invalid combination of values.",
    ),
    ("ERRreserved", 68, "reserved."),
    (
        "ERRbadpermits",
        69,
        "The access permissions specified for a file or directory are not a valid combination.  The server cannot set the requested attribute.",
    ),
    ("ERRreserved", 70, "reserved."),
    (
        "ERRsetattrmode",
        71,
        "The attribute mode in the Set File Attribute request is invalid.",
    ),
    ("ERRpaused", 81, "Server is paused."),
    ("ERRmsgoff", 82, "Not receiving messages."),
    ("ERRnoroom", 83, "No room to buffer message."),
    ("ERRrmuns", 87, "Too many remote user names."),
    ("ERRtimeout", 88, "Operation timed out."),
    (
        "ERRnoresource",
        89,
        "No resources currently available for request.",
    ),
    (
        "ERRtoomanyuids",
        90,
        "Too many UIDs active on this session.",
    ),
    (
        "ERRbaduid",
        91,
        "The UID is not known as a valid ID on this session.",
    ),
    (
        "ERRusempx",
        250,
        "Temp unable to support Raw, use MPX mode.",
    ),
    (
        "ERRusestd",
        251,
        "Temp unable to support Raw, use standard read/write.",
    ),
    ("ERRcontmpx", 252, "Continue in MPX mode."),
    ("ERRreserved", 253, "reserved."),
    ("ERRreserved", 254, "reserved."),
    ("ERRnosupport", 0xFFFF, "Function not supported."),
];
const HARD_MSGS: &[ErrCode] = &[
    (
        "ERRnowrite",
        19,
        "Attempt to write on write-protected diskette.",
    ),
    ("ERRbadunit", 20, "Unknown unit."),
    ("ERRnotready", 21, "Drive not ready."),
    ("ERRbadcmd", 22, "Unknown command."),
    ("ERRdata", 23, "Data error (CRC)."),
    ("ERRbadreq", 24, "Bad request structure length."),
    ("ERRseek", 25, "Seek error."),
    ("ERRbadmedia", 26, "Unknown media type."),
    ("ERRbadsector", 27, "Sector not found."),
    ("ERRnopaper", 28, "Printer out of paper."),
    ("ERRwrite", 29, "Write fault."),
    ("ERRread", 30, "Read fault."),
    ("ERRgeneral", 31, "General failure."),
    ("ERRbadshare", 32, "A open conflicts with an existing open."),
    (
        "ERRlock",
        33,
        "A Lock request conflicted with an existing lock or specified an invalid mode, or an Unlock requested attempted to remove a lock held by another process.",
    ),
    ("ERRwrongdisk", 34, "The wrong disk was found in a drive."),
    (
        "ERRFCBUnavail",
        35,
        "No FCBs are available to process request.",
    ),
    ("ERRsharebufexc", 36, "A sharing buffer has been exceeded."),
];
const ERR_CLASSES: &[ErrClass] = &[
    (0, "SUCCESS", None),
    (0x01, "ERRDOS", Some(DOS_MSGS)),
    (0x02, "ERRSRV", Some(SERVER_MSGS)),
    (0x03, "ERRHRD", Some(HARD_MSGS)),
    (0x04, "ERRXOS", None),
    (0xE1, "ERRRMX1", None),
    (0xE2, "ERRRMX2", None),
    (0xE3, "ERRRMX3", None),
    (0xFF, "ERRCMD", None),
];
const NT_ERRORS: &[(u32, &str)] = &[
    (0x00000000, "STATUS_SUCCESS"),
    (0x00000000, "STATUS_WAIT_0"),
    (0x00000001, "STATUS_WAIT_1"),
    (0x00000002, "STATUS_WAIT_2"),
    (0x00000003, "STATUS_WAIT_3"),
    (0x0000003f, "STATUS_WAIT_63"),
    (0x00000080, "STATUS_ABANDONED"),
    (0x00000080, "STATUS_ABANDONED_WAIT_0"),
    (0x000000bf, "STATUS_ABANDONED_WAIT_63"),
    (0x000000c0, "STATUS_USER_APC"),
    (0x00000100, "STATUS_KERNEL_APC"),
    (0x00000101, "STATUS_ALERTED"),
    (0x00000102, "STATUS_TIMEOUT"),
    (0x00000103, "STATUS_PENDING"),
    (0x00000104, "STATUS_REPARSE"),
    (0x00000105, "STATUS_MORE_ENTRIES"),
    (0x00000106, "STATUS_NOT_ALL_ASSIGNED"),
    (0x00000107, "STATUS_SOME_NOT_MAPPED"),
    (0x00000108, "STATUS_OPLOCK_BREAK_IN_PROGRESS"),
    (0x00000109, "STATUS_VOLUME_MOUNTED"),
    (0x0000010a, "STATUS_RXACT_COMMITTED"),
    (0x0000010b, "STATUS_NOTIFY_CLEANUP"),
    (0x0000010c, "STATUS_NOTIFY_ENUM_DIR"),
    (0x0000010d, "STATUS_NO_QUOTAS_FOR_ACCOUNT"),
    (0x0000010e, "STATUS_PRIMARY_TRANSPORT_CONNECT_FAILED"),
    (0x00000110, "STATUS_PAGE_FAULT_TRANSITION"),
    (0x00000111, "STATUS_PAGE_FAULT_DEMAND_ZERO"),
    (0x00000112, "STATUS_PAGE_FAULT_COPY_ON_WRITE"),
    (0x00000113, "STATUS_PAGE_FAULT_GUARD_PAGE"),
    (0x00000114, "STATUS_PAGE_FAULT_PAGING_FILE"),
    (0x00000115, "STATUS_CACHE_PAGE_LOCKED"),
    (0x00000116, "STATUS_CRASH_DUMP"),
    (0x00000117, "STATUS_BUFFER_ALL_ZEROS"),
    (0x00000118, "STATUS_REPARSE_OBJECT"),
    (0x0000045c, "STATUS_NO_SHUTDOWN_IN_PROGRESS"),
    (0x40000000, "STATUS_OBJECT_NAME_EXISTS"),
    (0x40000001, "STATUS_THREAD_WAS_SUSPENDED"),
    (0x40000002, "STATUS_WORKING_SET_LIMIT_RANGE"),
    (0x40000003, "STATUS_IMAGE_NOT_AT_BASE"),
    (0x40000004, "STATUS_RXACT_STATE_CREATED"),
    (0x40000005, "STATUS_SEGMENT_NOTIFICATION"),
    (0x40000006, "STATUS_LOCAL_USER_SESSION_KEY"),
    (0x40000007, "STATUS_BAD_CURRENT_DIRECTORY"),
    (0x40000008, "STATUS_SERIAL_MORE_WRITES"),
    (0x40000009, "STATUS_REGISTRY_RECOVERED"),
    (0x4000000a, "STATUS_FT_READ_RECOVERY_FROM_BACKUP"),
    (0x4000000b, "STATUS_FT_WRITE_RECOVERY"),
    (0x4000000c, "STATUS_SERIAL_COUNTER_TIMEOUT"),
    (0x4000000d, "STATUS_NULL_LM_PASSWORD"),
    (0x4000000e, "STATUS_IMAGE_MACHINE_TYPE_MISMATCH"),
    (0x4000000f, "STATUS_RECEIVE_PARTIAL"),
    (0x40000010, "STATUS_RECEIVE_EXPEDITED"),
    (0x40000011, "STATUS_RECEIVE_PARTIAL_EXPEDITED"),
    (0x40000012, "STATUS_EVENT_DONE"),
    (0x40000013, "STATUS_EVENT_PENDING"),
    (0x40000014, "STATUS_CHECKING_FILE_SYSTEM"),
    (0x40000015, "STATUS_FATAL_APP_EXIT"),
    (0x40000016, "STATUS_PREDEFINED_HANDLE"),
    (0x40000017, "STATUS_WAS_UNLOCKED"),
    (0x40000018, "STATUS_SERVICE_NOTIFICATION"),
    (0x40000019, "STATUS_WAS_LOCKED"),
    (0x4000001a, "STATUS_LOG_HARD_ERROR"),
    (0x4000001b, "STATUS_ALREADY_WIN32"),
    (0x4000001c, "STATUS_WX86_UNSIMULATE"),
    (0x4000001d, "STATUS_WX86_CONTINUE"),
    (0x4000001e, "STATUS_WX86_SINGLE_STEP"),
    (0x4000001f, "STATUS_WX86_BREAKPOINT"),
    (0x40000020, "STATUS_WX86_EXCEPTION_CONTINUE"),
    (0x40000021, "STATUS_WX86_EXCEPTION_LASTCHANCE"),
    (0x40000022, "STATUS_WX86_EXCEPTION_CHAIN"),
    (0x40000023, "STATUS_IMAGE_MACHINE_TYPE_MISMATCH_EXE"),
    (0x40000024, "STATUS_NO_YIELD_PERFORMED"),
    (0x40000025, "STATUS_TIMER_RESUME_IGNORED"),
    (0x80000001, "STATUS_GUARD_PAGE_VIOLATION"),
    (0x80000002, "STATUS_DATATYPE_MISALIGNMENT"),
    (0x80000003, "STATUS_BREAKPOINT"),
    (0x80000004, "STATUS_SINGLE_STEP"),
    (0x80000005, "STATUS_BUFFER_OVERFLOW"),
    (0x80000006, "STATUS_NO_MORE_FILES"),
    (0x80000007, "STATUS_WAKE_SYSTEM_DEBUGGER"),
    (0x8000000a, "STATUS_HANDLES_CLOSED"),
    (0x8000000b, "STATUS_NO_INHERITANCE"),
    (0x8000000c, "STATUS_GUID_SUBSTITUTION_MADE"),
    (0x8000000d, "STATUS_PARTIAL_COPY"),
    (0x8000000e, "STATUS_DEVICE_PAPER_EMPTY"),
    (0x8000000f, "STATUS_DEVICE_POWERED_OFF"),
    (0x80000010, "STATUS_DEVICE_OFF_LINE"),
    (0x80000011, "STATUS_DEVICE_BUSY"),
    (0x80000012, "STATUS_NO_MORE_EAS"),
    (0x80000013, "STATUS_INVALID_EA_NAME"),
    (0x80000014, "STATUS_EA_LIST_INCONSISTENT"),
    (0x80000015, "STATUS_INVALID_EA_FLAG"),
    (0x80000016, "STATUS_VERIFY_REQUIRED"),
    (0x80000017, "STATUS_EXTRANEOUS_INFORMATION"),
    (0x80000018, "STATUS_RXACT_COMMIT_NECESSARY"),
    (0x8000001a, "STATUS_NO_MORE_ENTRIES"),
    (0x8000001b, "STATUS_FILEMARK_DETECTED"),
    (0x8000001c, "STATUS_MEDIA_CHANGED"),
    (0x8000001d, "STATUS_BUS_RESET"),
    (0x8000001e, "STATUS_END_OF_MEDIA"),
    (0x8000001f, "STATUS_BEGINNING_OF_MEDIA"),
    (0x80000020, "STATUS_MEDIA_CHECK"),
    (0x80000021, "STATUS_SETMARK_DETECTED"),
    (0x80000022, "STATUS_NO_DATA_DETECTED"),
    (0x80000023, "STATUS_REDIRECTOR_HAS_OPEN_HANDLES"),
    (0x80000024, "STATUS_SERVER_HAS_OPEN_HANDLES"),
    (0x80000025, "STATUS_ALREADY_DISCONNECTED"),
    (0x80000026, "STATUS_LONGJUMP"),
    (0x80040111, "MAPI_E_LOGON_FAILED"),
    (0x80090300, "SEC_E_INSUFFICIENT_MEMORY"),
    (0x80090301, "SEC_E_INVALID_HANDLE"),
    (0x80090302, "SEC_E_UNSUPPORTED_FUNCTION"),
    (0x8009030b, "SEC_E_NO_IMPERSONATION"),
    (0x8009030d, "SEC_E_UNKNOWN_CREDENTIALS"),
    (0x8009030e, "SEC_E_NO_CREDENTIALS"),
    (0x8009030f, "SEC_E_MESSAGE_ALTERED"),
    (0x80090310, "SEC_E_OUT_OF_SEQUENCE"),
    (0x80090311, "SEC_E_NO_AUTHENTICATING_AUTHORITY"),
    (0xc0000001, "STATUS_UNSUCCESSFUL"),
    (0xc0000002, "STATUS_NOT_IMPLEMENTED"),
    (0xc0000003, "STATUS_INVALID_INFO_CLASS"),
    (0xc0000004, "STATUS_INFO_LENGTH_MISMATCH"),
    (0xc0000005, "STATUS_ACCESS_VIOLATION"),
    (0xc0000006, "STATUS_IN_PAGE_ERROR"),
    (0xc0000007, "STATUS_PAGEFILE_QUOTA"),
    (0xc0000008, "STATUS_INVALID_HANDLE"),
    (0xc0000009, "STATUS_BAD_INITIAL_STACK"),
    (0xc000000a, "STATUS_BAD_INITIAL_PC"),
    (0xc000000b, "STATUS_INVALID_CID"),
    (0xc000000c, "STATUS_TIMER_NOT_CANCELED"),
    (0xc000000d, "STATUS_INVALID_PARAMETER"),
    (0xc000000e, "STATUS_NO_SUCH_DEVICE"),
    (0xc000000f, "STATUS_NO_SUCH_FILE"),
    (0xc0000010, "STATUS_INVALID_DEVICE_REQUEST"),
    (0xc0000011, "STATUS_END_OF_FILE"),
    (0xc0000012, "STATUS_WRONG_VOLUME"),
    (0xc0000013, "STATUS_NO_MEDIA_IN_DEVICE"),
    (0xc0000014, "STATUS_UNRECOGNIZED_MEDIA"),
    (0xc0000015, "STATUS_NONEXISTENT_SECTOR"),
    (0xc0000016, "STATUS_MORE_PROCESSING_REQUIRED"),
    (0xc0000017, "STATUS_NO_MEMORY"),
    (0xc0000018, "STATUS_CONFLICTING_ADDRESSES"),
    (0xc0000019, "STATUS_NOT_MAPPED_VIEW"),
    (0xc000001a, "STATUS_UNABLE_TO_FREE_VM"),
    (0xc000001b, "STATUS_UNABLE_TO_DELETE_SECTION"),
    (0xc000001c, "STATUS_INVALID_SYSTEM_SERVICE"),
    (0xc000001d, "STATUS_ILLEGAL_INSTRUCTION"),
    (0xc000001e, "STATUS_INVALID_LOCK_SEQUENCE"),
    (0xc000001f, "STATUS_INVALID_VIEW_SIZE"),
    (0xc0000020, "STATUS_INVALID_FILE_FOR_SECTION"),
    (0xc0000021, "STATUS_ALREADY_COMMITTED"),
    (0xc0000022, "STATUS_ACCESS_DENIED"),
    (0xc0000023, "STATUS_BUFFER_TOO_SMALL"),
    (0xc0000024, "STATUS_OBJECT_TYPE_MISMATCH"),
    (0xc0000025, "STATUS_NONCONTINUABLE_EXCEPTION"),
    (0xc0000026, "STATUS_INVALID_DISPOSITION"),
    (0xc0000027, "STATUS_UNWIND"),
    (0xc0000028, "STATUS_BAD_STACK"),
    (0xc0000029, "STATUS_INVALID_UNWIND_TARGET"),
    (0xc000002a, "STATUS_NOT_LOCKED"),
    (0xc000002b, "STATUS_PARITY_ERROR"),
    (0xc000002c, "STATUS_UNABLE_TO_DECOMMIT_VM"),
    (0xc000002d, "STATUS_NOT_COMMITTED"),
    (0xc000002e, "STATUS_INVALID_PORT_ATTRIBUTES"),
    (0xc000002f, "STATUS_PORT_MESSAGE_TOO_LONG"),
    (0xc0000030, "STATUS_INVALID_PARAMETER_MIX"),
    (0xc0000031, "STATUS_INVALID_QUOTA_LOWER"),
    (0xc0000032, "STATUS_DISK_CORRUPT_ERROR"),
    (0xc0000033, "STATUS_OBJECT_NAME_INVALID"),
    (0xc0000034, "STATUS_OBJECT_NAME_NOT_FOUND"),
    (0xc0000035, "STATUS_OBJECT_NAME_COLLISION"),
    (0xc0000037, "STATUS_PORT_DISCONNECTED"),
    (0xc0000038, "STATUS_DEVICE_ALREADY_ATTACHED"),
    (0xc0000039, "STATUS_OBJECT_PATH_INVALID"),
    (0xc000003a, "STATUS_OBJECT_PATH_NOT_FOUND"),
    (0xc000003b, "STATUS_OBJECT_PATH_SYNTAX_BAD"),
    (0xc000003c, "STATUS_DATA_OVERRUN"),
    (0xc000003d, "STATUS_DATA_LATE_ERROR"),
    (0xc000003e, "STATUS_DATA_ERROR"),
    (0xc000003f, "STATUS_CRC_ERROR"),
    (0xc0000040, "STATUS_SECTION_TOO_BIG"),
    (0xc0000041, "STATUS_PORT_CONNECTION_REFUSED"),
    (0xc0000042, "STATUS_INVALID_PORT_HANDLE"),
    (0xc0000043, "STATUS_SHARING_VIOLATION"),
    (0xc0000044, "STATUS_QUOTA_EXCEEDED"),
    (0xc0000045, "STATUS_INVALID_PAGE_PROTECTION"),
    (0xc0000046, "STATUS_MUTANT_NOT_OWNED"),
    (0xc0000047, "STATUS_SEMAPHORE_LIMIT_EXCEEDED"),
    (0xc0000048, "STATUS_PORT_ALREADY_SET"),
    (0xc0000049, "STATUS_SECTION_NOT_IMAGE"),
    (0xc000004a, "STATUS_SUSPEND_COUNT_EXCEEDED"),
    (0xc000004b, "STATUS_THREAD_IS_TERMINATING"),
    (0xc000004c, "STATUS_BAD_WORKING_SET_LIMIT"),
    (0xc000004d, "STATUS_INCOMPATIBLE_FILE_MAP"),
    (0xc000004e, "STATUS_SECTION_PROTECTION"),
    (0xc000004f, "STATUS_EAS_NOT_SUPPORTED"),
    (0xc0000050, "STATUS_EA_TOO_LARGE"),
    (0xc0000051, "STATUS_NONEXISTENT_EA_ENTRY"),
    (0xc0000052, "STATUS_NO_EAS_ON_FILE"),
    (0xc0000053, "STATUS_EA_CORRUPT_ERROR"),
    (0xc0000054, "STATUS_FILE_LOCK_CONFLICT"),
    (0xc0000055, "STATUS_LOCK_NOT_GRANTED"),
    (0xc0000056, "STATUS_DELETE_PENDING"),
    (0xc0000057, "STATUS_CTL_FILE_NOT_SUPPORTED"),
    (0xc0000058, "STATUS_UNKNOWN_REVISION"),
    (0xc0000059, "STATUS_REVISION_MISMATCH"),
    (0xc000005a, "STATUS_INVALID_OWNER"),
    (0xc000005b, "STATUS_INVALID_PRIMARY_GROUP"),
    (0xc000005c, "STATUS_NO_IMPERSONATION_TOKEN"),
    (0xc000005d, "STATUS_CANT_DISABLE_MANDATORY"),
    (0xc000005e, "STATUS_NO_LOGON_SERVERS"),
    (0xc000005f, "STATUS_NO_SUCH_LOGON_SESSION"),
    (0xc0000060, "STATUS_NO_SUCH_PRIVILEGE"),
    (0xc0000061, "STATUS_PRIVILEGE_NOT_HELD"),
    (0xc0000062, "STATUS_INVALID_ACCOUNT_NAME"),
    (0xc0000063, "STATUS_USER_EXISTS"),
    (0xc0000064, "STATUS_NO_SUCH_USER"),
    (0xc0000065, "STATUS_GROUP_EXISTS"),
    (0xc0000066, "STATUS_NO_SUCH_GROUP"),
    (0xc0000067, "STATUS_MEMBER_IN_GROUP"),
    (0xc0000068, "STATUS_MEMBER_NOT_IN_GROUP"),
    (0xc0000069, "STATUS_LAST_ADMIN"),
    (0xc000006a, "STATUS_WRONG_PASSWORD"),
    (0xc000006b, "STATUS_ILL_FORMED_PASSWORD"),
    (0xc000006c, "STATUS_PASSWORD_RESTRICTION"),
    (0xc000006d, "STATUS_LOGON_FAILURE"),
    (0xc000006e, "STATUS_ACCOUNT_RESTRICTION"),
    (0xc000006f, "STATUS_INVALID_LOGON_HOURS"),
    (0xc0000070, "STATUS_INVALID_WORKSTATION"),
    (0xc0000071, "STATUS_PASSWORD_EXPIRED"),
    (0xc0000072, "STATUS_ACCOUNT_DISABLED"),
    (0xc0000073, "STATUS_NONE_MAPPED"),
    (0xc0000074, "STATUS_TOO_MANY_LUIDS_REQUESTED"),
    (0xc0000075, "STATUS_LUIDS_EXHAUSTED"),
    (0xc0000076, "STATUS_INVALID_SUB_AUTHORITY"),
    (0xc0000077, "STATUS_INVALID_ACL"),
    (0xc0000078, "STATUS_INVALID_SID"),
    (0xc0000079, "STATUS_INVALID_SECURITY_DESCR"),
    (0xc000007a, "STATUS_PROCEDURE_NOT_FOUND"),
    (0xc000007b, "STATUS_INVALID_IMAGE_FORMAT"),
    (0xc000007c, "STATUS_NO_TOKEN"),
    (0xc000007d, "STATUS_BAD_INHERITANCE_ACL"),
    (0xc000007e, "STATUS_RANGE_NOT_LOCKED"),
    (0xc000007f, "STATUS_DISK_FULL"),
    (0xc0000080, "STATUS_SERVER_DISABLED"),
    (0xc0000081, "STATUS_SERVER_NOT_DISABLED"),
    (0xc0000082, "STATUS_TOO_MANY_GUIDS_REQUESTED"),
    (0xc0000083, "STATUS_GUIDS_EXHAUSTED"),
    (0xc0000084, "STATUS_INVALID_ID_AUTHORITY"),
    (0xc0000085, "STATUS_AGENTS_EXHAUSTED"),
    (0xc0000086, "STATUS_INVALID_VOLUME_LABEL"),
    (0xc0000087, "STATUS_SECTION_NOT_EXTENDED"),
    (0xc0000088, "STATUS_NOT_MAPPED_DATA"),
    (0xc0000089, "STATUS_RESOURCE_DATA_NOT_FOUND"),
    (0xc000008a, "STATUS_RESOURCE_TYPE_NOT_FOUND"),
    (0xc000008b, "STATUS_RESOURCE_NAME_NOT_FOUND"),
    (0xc000008c, "STATUS_ARRAY_BOUNDS_EXCEEDED"),
    (0xc000008d, "STATUS_FLOAT_DENORMAL_OPERAND"),
    (0xc000008e, "STATUS_FLOAT_DIVIDE_BY_ZERO"),
    (0xc000008f, "STATUS_FLOAT_INEXACT_RESULT"),
    (0xc0000090, "STATUS_FLOAT_INVALID_OPERATION"),
    (0xc0000091, "STATUS_FLOAT_OVERFLOW"),
    (0xc0000092, "STATUS_FLOAT_STACK_CHECK"),
    (0xc0000093, "STATUS_FLOAT_UNDERFLOW"),
    (0xc0000094, "STATUS_INTEGER_DIVIDE_BY_ZERO"),
    (0xc0000095, "STATUS_INTEGER_OVERFLOW"),
    (0xc0000096, "STATUS_PRIVILEGED_INSTRUCTION"),
    (0xc0000097, "STATUS_TOO_MANY_PAGING_FILES"),
    (0xc0000098, "STATUS_FILE_INVALID"),
    (0xc0000099, "STATUS_ALLOTTED_SPACE_EXCEEDED"),
    (0xc000009a, "STATUS_INSUFFICIENT_RESOURCES"),
    (0xc000009b, "STATUS_DFS_EXIT_PATH_FOUND"),
    (0xc000009c, "STATUS_DEVICE_DATA_ERROR"),
    (0xc000009d, "STATUS_DEVICE_NOT_CONNECTED"),
    (0xc000009e, "STATUS_DEVICE_POWER_FAILURE"),
    (0xc000009f, "STATUS_FREE_VM_NOT_AT_BASE"),
    (0xc00000a0, "STATUS_MEMORY_NOT_ALLOCATED"),
    (0xc00000a1, "STATUS_WORKING_SET_QUOTA"),
    (0xc00000a2, "STATUS_MEDIA_WRITE_PROTECTED"),
    (0xc00000a3, "STATUS_DEVICE_NOT_READY"),
    (0xc00000a4, "STATUS_INVALID_GROUP_ATTRIBUTES"),
    (0xc00000a5, "STATUS_BAD_IMPERSONATION_LEVEL"),
    (0xc00000a6, "STATUS_CANT_OPEN_ANONYMOUS"),
    (0xc00000a7, "STATUS_BAD_VALIDATION_CLASS"),
    (0xc00000a8, "STATUS_BAD_TOKEN_TYPE"),
    (0xc00000a9, "STATUS_BAD_MASTER_BOOT_RECORD"),
    (0xc00000aa, "STATUS_INSTRUCTION_MISALIGNMENT"),
    (0xc00000ab, "STATUS_INSTANCE_NOT_AVAILABLE"),
    (0xc00000ac, "STATUS_PIPE_NOT_AVAILABLE"),
    (0xc00000ad, "STATUS_INVALID_PIPE_STATE"),
    (0xc00000ae, "STATUS_PIPE_BUSY"),
    (0xc00000af, "STATUS_ILLEGAL_FUNCTION"),
    (0xc00000b0, "STATUS_PIPE_DISCONNECTED"),
    (0xc00000b1, "STATUS_PIPE_CLOSING"),
    (0xc00000b2, "STATUS_PIPE_CONNECTED"),
    (0xc00000b3, "STATUS_PIPE_LISTENING"),
    (0xc00000b4, "STATUS_INVALID_READ_MODE"),
    (0xc00000b5, "STATUS_IO_TIMEOUT"),
    (0xc00000b6, "STATUS_FILE_FORCED_CLOSED"),
    (0xc00000b7, "STATUS_PROFILING_NOT_STARTED"),
    (0xc00000b8, "STATUS_PROFILING_NOT_STOPPED"),
    (0xc00000b9, "STATUS_COULD_NOT_INTERPRET"),
    (0xc00000ba, "STATUS_FILE_IS_A_DIRECTORY"),
    (0xc00000bb, "STATUS_NOT_SUPPORTED"),
    (0xc00000bc, "STATUS_REMOTE_NOT_LISTENING"),
    (0xc00000bd, "STATUS_DUPLICATE_NAME"),
    (0xc00000be, "STATUS_BAD_NETWORK_PATH"),
    (0xc00000bf, "STATUS_NETWORK_BUSY"),
    (0xc00000c0, "STATUS_DEVICE_DOES_NOT_EXIST"),
    (0xc00000c1, "STATUS_TOO_MANY_COMMANDS"),
    (0xc00000c2, "STATUS_ADAPTER_HARDWARE_ERROR"),
    (0xc00000c3, "STATUS_INVALID_NETWORK_RESPONSE"),
    (0xc00000c4, "STATUS_UNEXPECTED_NETWORK_ERROR"),
    (0xc00000c5, "STATUS_BAD_REMOTE_ADAPTER"),
    (0xc00000c6, "STATUS_PRINT_QUEUE_FULL"),
    (0xc00000c7, "STATUS_NO_SPOOL_SPACE"),
    (0xc00000c8, "STATUS_PRINT_CANCELLED"),
    (0xc00000c9, "STATUS_NETWORK_NAME_DELETED"),
    (0xc00000ca, "STATUS_NETWORK_ACCESS_DENIED"),
    (0xc00000cb, "STATUS_BAD_DEVICE_TYPE"),
    (0xc00000cc, "STATUS_BAD_NETWORK_NAME"),
    (0xc00000cd, "STATUS_TOO_MANY_NAMES"),
    (0xc00000ce, "STATUS_TOO_MANY_SESSIONS"),
    (0xc00000cf, "STATUS_SHARING_PAUSED"),
    (0xc00000d0, "STATUS_REQUEST_NOT_ACCEPTED"),
    (0xc00000d1, "STATUS_REDIRECTOR_PAUSED"),
    (0xc00000d2, "STATUS_NET_WRITE_FAULT"),
    (0xc00000d3, "STATUS_PROFILING_AT_LIMIT"),
    (0xc00000d4, "STATUS_NOT_SAME_DEVICE"),
    (0xc00000d5, "STATUS_FILE_RENAMED"),
    (0xc00000d6, "STATUS_VIRTUAL_CIRCUIT_CLOSED"),
    (0xc00000d7, "STATUS_NO_SECURITY_ON_OBJECT"),
    (0xc00000d8, "STATUS_CANT_WAIT"),
    (0xc00000d9, "STATUS_PIPE_EMPTY"),
    (0xc00000da, "STATUS_CANT_ACCESS_DOMAIN_INFO"),
    (0xc00000db, "STATUS_CANT_TERMINATE_SELF"),
    (0xc00000dc, "STATUS_INVALID_SERVER_STATE"),
    (0xc00000dd, "STATUS_INVALID_DOMAIN_STATE"),
    (0xc00000de, "STATUS_INVALID_DOMAIN_ROLE"),
    (0xc00000df, "STATUS_NO_SUCH_DOMAIN"),
    (0xc00000e0, "STATUS_DOMAIN_EXISTS"),
    (0xc00000e1, "STATUS_DOMAIN_LIMIT_EXCEEDED"),
    (0xc00000e2, "STATUS_OPLOCK_NOT_GRANTED"),
    (0xc00000e3, "STATUS_INVALID_OPLOCK_PROTOCOL"),
    (0xc00000e4, "STATUS_INTERNAL_DB_CORRUPTION"),
    (0xc00000e5, "STATUS_INTERNAL_ERROR"),
    (0xc00000e6, "STATUS_GENERIC_NOT_MAPPED"),
    (0xc00000e7, "STATUS_BAD_DESCRIPTOR_FORMAT"),
    (0xc00000e8, "STATUS_INVALID_USER_BUFFER"),
    (0xc00000e9, "STATUS_UNEXPECTED_IO_ERROR"),
    (0xc00000ea, "STATUS_UNEXPECTED_MM_CREATE_ERR"),
    (0xc00000eb, "STATUS_UNEXPECTED_MM_MAP_ERROR"),
    (0xc00000ec, "STATUS_UNEXPECTED_MM_EXTEND_ERR"),
    (0xc00000ed, "STATUS_NOT_LOGON_PROCESS"),
    (0xc00000ee, "STATUS_LOGON_SESSION_EXISTS"),
    (0xc00000ef, "STATUS_INVALID_PARAMETER_1"),
    (0xc00000f0, "STATUS_INVALID_PARAMETER_2"),
    (0xc00000f1, "STATUS_INVALID_PARAMETER_3"),
    (0xc00000f2, "STATUS_INVALID_PARAMETER_4"),
    (0xc00000f3, "STATUS_INVALID_PARAMETER_5"),
    (0xc00000f4, "STATUS_INVALID_PARAMETER_6"),
    (0xc00000f5, "STATUS_INVALID_PARAMETER_7"),
    (0xc00000f6, "STATUS_INVALID_PARAMETER_8"),
    (0xc00000f7, "STATUS_INVALID_PARAMETER_9"),
    (0xc00000f8, "STATUS_INVALID_PARAMETER_10"),
    (0xc00000f9, "STATUS_INVALID_PARAMETER_11"),
    (0xc00000fa, "STATUS_INVALID_PARAMETER_12"),
    (0xc00000fb, "STATUS_REDIRECTOR_NOT_STARTED"),
    (0xc00000fc, "STATUS_REDIRECTOR_STARTED"),
    (0xc00000fd, "STATUS_STACK_OVERFLOW"),
    (0xc00000fe, "STATUS_NO_SUCH_PACKAGE"),
    (0xc00000ff, "STATUS_BAD_FUNCTION_TABLE"),
    (0xc0000100, "STATUS_VARIABLE_NOT_FOUND"),
    (0xc0000101, "STATUS_DIRECTORY_NOT_EMPTY"),
    (0xc0000102, "STATUS_FILE_CORRUPT_ERROR"),
    (0xc0000103, "STATUS_NOT_A_DIRECTORY"),
    (0xc0000104, "STATUS_BAD_LOGON_SESSION_STATE"),
    (0xc0000105, "STATUS_LOGON_SESSION_COLLISION"),
    (0xc0000106, "STATUS_NAME_TOO_LONG"),
    (0xc0000107, "STATUS_FILES_OPEN"),
    (0xc0000108, "STATUS_CONNECTION_IN_USE"),
    (0xc0000109, "STATUS_MESSAGE_NOT_FOUND"),
    (0xc000010a, "STATUS_PROCESS_IS_TERMINATING"),
    (0xc000010b, "STATUS_INVALID_LOGON_TYPE"),
    (0xc000010c, "STATUS_NO_GUID_TRANSLATION"),
    (0xc000010d, "STATUS_CANNOT_IMPERSONATE"),
    (0xc000010e, "STATUS_IMAGE_ALREADY_LOADED"),
    (0xc000010f, "STATUS_ABIOS_NOT_PRESENT"),
    (0xc0000110, "STATUS_ABIOS_LID_NOT_EXIST"),
    (0xc0000111, "STATUS_ABIOS_LID_ALREADY_OWNED"),
    (0xc0000112, "STATUS_ABIOS_NOT_LID_OWNER"),
    (0xc0000113, "STATUS_ABIOS_INVALID_COMMAND"),
    (0xc0000114, "STATUS_ABIOS_INVALID_LID"),
    (0xc0000115, "STATUS_ABIOS_SELECTOR_NOT_AVAILABLE"),
    (0xc0000116, "STATUS_ABIOS_INVALID_SELECTOR"),
    (0xc0000117, "STATUS_NO_LDT"),
    (0xc0000118, "STATUS_INVALID_LDT_SIZE"),
    (0xc0000119, "STATUS_INVALID_LDT_OFFSET"),
    (0xc000011a, "STATUS_INVALID_LDT_DESCRIPTOR"),
    (0xc000011b, "STATUS_INVALID_IMAGE_NE_FORMAT"),
    (0xc000011c, "STATUS_RXACT_INVALID_STATE"),
    (0xc000011d, "STATUS_RXACT_COMMIT_FAILURE"),
    (0xc000011e, "STATUS_MAPPED_FILE_SIZE_ZERO"),
    (0xc000011f, "STATUS_TOO_MANY_OPENED_FILES"),
    (0xc0000120, "STATUS_CANCELLED"),
    (0xc0000121, "STATUS_CANNOT_DELETE"),
    (0xc0000122, "STATUS_INVALID_COMPUTER_NAME"),
    (0xc0000123, "STATUS_FILE_DELETED"),
    (0xc0000124, "STATUS_SPECIAL_ACCOUNT"),
    (0xc0000125, "STATUS_SPECIAL_GROUP"),
    (0xc0000126, "STATUS_SPECIAL_USER"),
    (0xc0000127, "STATUS_MEMBERS_PRIMARY_GROUP"),
    (0xc0000128, "STATUS_FILE_CLOSED"),
    (0xc0000129, "STATUS_TOO_MANY_THREADS"),
    (0xc000012a, "STATUS_THREAD_NOT_IN_PROCESS"),
    (0xc000012b, "STATUS_TOKEN_ALREADY_IN_USE"),
    (0xc000012c, "STATUS_PAGEFILE_QUOTA_EXCEEDED"),
    (0xc000012d, "STATUS_COMMITMENT_LIMIT"),
    (0xc000012e, "STATUS_INVALID_IMAGE_LE_FORMAT"),
    (0xc000012f, "STATUS_INVALID_IMAGE_NOT_MZ"),
    (0xc0000130, "STATUS_INVALID_IMAGE_PROTECT"),
    (0xc0000131, "STATUS_INVALID_IMAGE_WIN_16"),
    (0xc0000132, "STATUS_LOGON_SERVER_CONFLICT"),
    (0xc0000133, "STATUS_TIME_DIFFERENCE_AT_DC"),
    (0xc0000134, "STATUS_SYNCHRONIZATION_REQUIRED"),
    (0xc0000135, "STATUS_DLL_NOT_FOUND"),
    (0xc0000136, "STATUS_OPEN_FAILED"),
    (0xc0000137, "STATUS_IO_PRIVILEGE_FAILED"),
    (0xc0000138, "STATUS_ORDINAL_NOT_FOUND"),
    (0xc0000139, "STATUS_ENTRYPOINT_NOT_FOUND"),
    (0xc000013a, "STATUS_CONTROL_C_EXIT"),
    (0xc000013b, "STATUS_LOCAL_DISCONNECT"),
    (0xc000013c, "STATUS_REMOTE_DISCONNECT"),
    (0xc000013d, "STATUS_REMOTE_RESOURCES"),
    (0xc000013e, "STATUS_LINK_FAILED"),
    (0xc000013f, "STATUS_LINK_TIMEOUT"),
    (0xc0000140, "STATUS_INVALID_CONNECTION"),
    (0xc0000141, "STATUS_INVALID_ADDRESS"),
    (0xc0000142, "STATUS_DLL_INIT_FAILED"),
    (0xc0000143, "STATUS_MISSING_SYSTEMFILE"),
    (0xc0000144, "STATUS_UNHANDLED_EXCEPTION"),
    (0xc0000145, "STATUS_APP_INIT_FAILURE"),
    (0xc0000146, "STATUS_PAGEFILE_CREATE_FAILED"),
    (0xc0000147, "STATUS_NO_PAGEFILE"),
    (0xc0000148, "STATUS_INVALID_LEVEL"),
    (0xc0000149, "STATUS_WRONG_PASSWORD_CORE"),
    (0xc000014a, "STATUS_ILLEGAL_FLOAT_CONTEXT"),
    (0xc000014b, "STATUS_PIPE_BROKEN"),
    (0xc000014c, "STATUS_REGISTRY_CORRUPT"),
    (0xc000014d, "STATUS_REGISTRY_IO_FAILED"),
    (0xc000014e, "STATUS_NO_EVENT_PAIR"),
    (0xc000014f, "STATUS_UNRECOGNIZED_VOLUME"),
    (0xc0000150, "STATUS_SERIAL_NO_DEVICE_INITED"),
    (0xc0000151, "STATUS_NO_SUCH_ALIAS"),
    (0xc0000152, "STATUS_MEMBER_NOT_IN_ALIAS"),
    (0xc0000153, "STATUS_MEMBER_IN_ALIAS"),
    (0xc0000154, "STATUS_ALIAS_EXISTS"),
    (0xc0000155, "STATUS_LOGON_NOT_GRANTED"),
    (0xc0000156, "STATUS_TOO_MANY_SECRETS"),
    (0xc0000157, "STATUS_SECRET_TOO_LONG"),
    (0xc0000158, "STATUS_INTERNAL_DB_ERROR"),
    (0xc0000159, "STATUS_FULLSCREEN_MODE"),
    (0xc000015a, "STATUS_TOO_MANY_CONTEXT_IDS"),
    (0xc000015b, "STATUS_LOGON_TYPE_NOT_GRANTED"),
    (0xc000015c, "STATUS_NOT_REGISTRY_FILE"),
    (0xc000015d, "STATUS_NT_CROSS_ENCRYPTION_REQUIRED"),
    (0xc000015e, "STATUS_DOMAIN_CTRLR_CONFIG_ERROR"),
    (0xc000015f, "STATUS_FT_MISSING_MEMBER"),
    (0xc0000160, "STATUS_ILL_FORMED_SERVICE_ENTRY"),
    (0xc0000161, "STATUS_ILLEGAL_CHARACTER"),
    (0xc0000162, "STATUS_UNMAPPABLE_CHARACTER"),
    (0xc0000163, "STATUS_UNDEFINED_CHARACTER"),
    (0xc0000164, "STATUS_FLOPPY_VOLUME"),
    (0xc0000165, "STATUS_FLOPPY_ID_MARK_NOT_FOUND"),
    (0xc0000166, "STATUS_FLOPPY_WRONG_CYLINDER"),
    (0xc0000167, "STATUS_FLOPPY_UNKNOWN_ERROR"),
    (0xc0000168, "STATUS_FLOPPY_BAD_REGISTERS"),
    (0xc0000169, "STATUS_DISK_RECALIBRATE_FAILED"),
    (0xc000016a, "STATUS_DISK_OPERATION_FAILED"),
    (0xc000016b, "STATUS_DISK_RESET_FAILED"),
    (0xc000016c, "STATUS_SHARED_IRQ_BUSY"),
    (0xc000016d, "STATUS_FT_ORPHANING"),
    (0xc000016e, "STATUS_BIOS_FAILED_TO_CONNECT_INTERRUPT"),
    (0xc0000172, "STATUS_PARTITION_FAILURE"),
    (0xc0000173, "STATUS_INVALID_BLOCK_LENGTH"),
    (0xc0000174, "STATUS_DEVICE_NOT_PARTITIONED"),
    (0xc0000175, "STATUS_UNABLE_TO_LOCK_MEDIA"),
    (0xc0000176, "STATUS_UNABLE_TO_UNLOAD_MEDIA"),
    (0xc0000177, "STATUS_EOM_OVERFLOW"),
    (0xc0000178, "STATUS_NO_MEDIA"),
    (0xc000017a, "STATUS_NO_SUCH_MEMBER"),
    (0xc000017b, "STATUS_INVALID_MEMBER"),
    (0xc000017c, "STATUS_KEY_DELETED"),
    (0xc000017d, "STATUS_NO_LOG_SPACE"),
    (0xc000017e, "STATUS_TOO_MANY_SIDS"),
    (0xc000017f, "STATUS_LM_CROSS_ENCRYPTION_REQUIRED"),
    (0xc0000180, "STATUS_KEY_HAS_CHILDREN"),
    (0xc0000181, "STATUS_CHILD_MUST_BE_VOLATILE"),
    (0xc0000182, "STATUS_DEVICE_CONFIGURATION_ERROR"),
    (0xc0000183, "STATUS_DRIVER_INTERNAL_ERROR"),
    (0xc0000184, "STATUS_INVALID_DEVICE_STATE"),
    (0xc0000185, "STATUS_IO_DEVICE_ERROR"),
    (0xc0000186, "STATUS_DEVICE_PROTOCOL_ERROR"),
    (0xc0000187, "STATUS_BACKUP_CONTROLLER"),
    (0xc0000188, "STATUS_LOG_FILE_FULL"),
    (0xc0000189, "STATUS_TOO_LATE"),
    (0xc000018a, "STATUS_NO_TRUST_LSA_SECRET"),
    (0xc000018b, "STATUS_NO_TRUST_SAM_ACCOUNT"),
    (0xc000018c, "STATUS_TRUSTED_DOMAIN_FAILURE"),
    (0xc000018d, "STATUS_TRUSTED_RELATIONSHIP_FAILURE"),
    (0xc000018e, "STATUS_EVENTLOG_FILE_CORRUPT"),
    (0xc000018f, "STATUS_EVENTLOG_CANT_START"),
    (0xc0000190, "STATUS_TRUST_FAILURE"),
    (0xc0000191, "STATUS_MUTANT_LIMIT_EXCEEDED"),
    (0xc0000192, "STATUS_NETLOGON_NOT_STARTED"),
    (0xc0000193, "STATUS_ACCOUNT_EXPIRED"),
    (0xc0000194, "STATUS_POSSIBLE_DEADLOCK"),
    (0xc0000195, "STATUS_NETWORK_CREDENTIAL_CONFLICT"),
    (0xc0000196, "STATUS_REMOTE_SESSION_LIMIT"),
    (0xc0000197, "STATUS_EVENTLOG_FILE_CHANGED"),
    (0xc0000198, "STATUS_NOLOGON_INTERDOMAIN_TRUST_ACCOUNT"),
    (0xc0000199, "STATUS_NOLOGON_WORKSTATION_TRUST_ACCOUNT"),
    (0xc000019a, "STATUS_NOLOGON_SERVER_TRUST_ACCOUNT"),
    (0xc000019b, "STATUS_DOMAIN_TRUST_INCONSISTENT"),
    (0xc000019c, "STATUS_FS_DRIVER_REQUIRED"),
    (0xc0000202, "STATUS_NO_USER_SESSION_KEY"),
    (0xc0000203, "STATUS_USER_SESSION_DELETED"),
    (0xc0000204, "STATUS_RESOURCE_LANG_NOT_FOUND"),
    (0xc0000205, "STATUS_INSUFF_SERVER_RESOURCES"),
    (0xc0000206, "STATUS_INVALID_BUFFER_SIZE"),
    (0xc0000207, "STATUS_INVALID_ADDRESS_COMPONENT"),
    (0xc0000208, "STATUS_INVALID_ADDRESS_WILDCARD"),
    (0xc0000209, "STATUS_TOO_MANY_ADDRESSES"),
    (0xc000020a, "STATUS_ADDRESS_ALREADY_EXISTS"),
    (0xc000020b, "STATUS_ADDRESS_CLOSED"),
    (0xc000020c, "STATUS_CONNECTION_DISCONNECTED"),
    (0xc000020d, "STATUS_CONNECTION_RESET"),
    (0xc000020e, "STATUS_TOO_MANY_NODES"),
    (0xc000020f, "STATUS_TRANSACTION_ABORTED"),
    (0xc0000210, "STATUS_TRANSACTION_TIMED_OUT"),
    (0xc0000211, "STATUS_TRANSACTION_NO_RELEASE"),
    (0xc0000212, "STATUS_TRANSACTION_NO_MATCH"),
    (0xc0000213, "STATUS_TRANSACTION_RESPONDED"),
    (0xc0000214, "STATUS_TRANSACTION_INVALID_ID"),
    (0xc0000215, "STATUS_TRANSACTION_INVALID_TYPE"),
    (0xc0000216, "STATUS_NOT_SERVER_SESSION"),
    (0xc0000217, "STATUS_NOT_CLIENT_SESSION"),
    (0xc0000218, "STATUS_CANNOT_LOAD_REGISTRY_FILE"),
    (0xc0000219, "STATUS_DEBUG_ATTACH_FAILED"),
    (0xc000021a, "STATUS_SYSTEM_PROCESS_TERMINATED"),
    (0xc000021b, "STATUS_DATA_NOT_ACCEPTED"),
    (0xc000021c, "STATUS_NO_BROWSER_SERVERS_FOUND"),
    (0xc000021d, "STATUS_VDM_HARD_ERROR"),
    (0xc000021e, "STATUS_DRIVER_CANCEL_TIMEOUT"),
    (0xc000021f, "STATUS_REPLY_MESSAGE_MISMATCH"),
    (0xc0000220, "STATUS_MAPPED_ALIGNMENT"),
    (0xc0000221, "STATUS_IMAGE_CHECKSUM_MISMATCH"),
    (0xc0000222, "STATUS_LOST_WRITEBEHIND_DATA"),
    (0xc0000223, "STATUS_CLIENT_SERVER_PARAMETERS_INVALID"),
    (0xc0000224, "STATUS_PASSWORD_MUST_CHANGE"),
    (0xc0000225, "STATUS_NOT_FOUND"),
    (0xc0000226, "STATUS_NOT_TINY_STREAM"),
    (0xc0000227, "STATUS_RECOVERY_FAILURE"),
    (0xc0000228, "STATUS_STACK_OVERFLOW_READ"),
    (0xc0000229, "STATUS_FAIL_CHECK"),
    (0xc000022a, "STATUS_DUPLICATE_OBJECTID"),
    (0xc000022b, "STATUS_OBJECTID_EXISTS"),
    (0xc000022c, "STATUS_CONVERT_TO_LARGE"),
    (0xc000022d, "STATUS_RETRY"),
    (0xc000022e, "STATUS_FOUND_OUT_OF_SCOPE"),
    (0xc000022f, "STATUS_ALLOCATE_BUCKET"),
    (0xc0000230, "STATUS_PROPSET_NOT_FOUND"),
    (0xc0000231, "STATUS_MARSHALL_OVERFLOW"),
    (0xc0000232, "STATUS_INVALID_VARIANT"),
    (0xc0000233, "STATUS_DOMAIN_CONTROLLER_NOT_FOUND"),
    (0xc0000234, "STATUS_ACCOUNT_LOCKED_OUT"),
    (0xc0000235, "STATUS_HANDLE_NOT_CLOSABLE"),
    (0xc0000236, "STATUS_CONNECTION_REFUSED"),
    (0xc0000237, "STATUS_GRACEFUL_DISCONNECT"),
    (0xc0000238, "STATUS_ADDRESS_ALREADY_ASSOCIATED"),
    (0xc0000239, "STATUS_ADDRESS_NOT_ASSOCIATED"),
    (0xc000023a, "STATUS_CONNECTION_INVALID"),
    (0xc000023b, "STATUS_CONNECTION_ACTIVE"),
    (0xc000023c, "STATUS_NETWORK_UNREACHABLE"),
    (0xc000023d, "STATUS_HOST_UNREACHABLE"),
    (0xc000023e, "STATUS_PROTOCOL_UNREACHABLE"),
    (0xc000023f, "STATUS_PORT_UNREACHABLE"),
    (0xc0000240, "STATUS_REQUEST_ABORTED"),
    (0xc0000241, "STATUS_CONNECTION_ABORTED"),
    (0xc0000242, "STATUS_BAD_COMPRESSION_BUFFER"),
    (0xc0000243, "STATUS_USER_MAPPED_FILE"),
    (0xc0000244, "STATUS_AUDIT_FAILED"),
    (0xc0000245, "STATUS_TIMER_RESOLUTION_NOT_SET"),
    (0xc0000246, "STATUS_CONNECTION_COUNT_LIMIT"),
    (0xc0000247, "STATUS_LOGIN_TIME_RESTRICTION"),
    (0xc0000248, "STATUS_LOGIN_WKSTA_RESTRICTION"),
    (0xc0000249, "STATUS_IMAGE_MP_UP_MISMATCH"),
    (0xc0000250, "STATUS_INSUFFICIENT_LOGON_INFO"),
    (0xc0000251, "STATUS_BAD_DLL_ENTRYPOINT"),
    (0xc0000252, "STATUS_BAD_SERVICE_ENTRYPOINT"),
    (0xc0000253, "STATUS_LPC_REPLY_LOST"),
    (0xc0000254, "STATUS_IP_ADDRESS_CONFLICT1"),
    (0xc0000255, "STATUS_IP_ADDRESS_CONFLICT2"),
    (0xc0000256, "STATUS_REGISTRY_QUOTA_LIMIT"),
    (0xc0000257, "STATUS_PATH_NOT_COVERED"),
    (0xc0000258, "STATUS_NO_CALLBACK_ACTIVE"),
    (0xc0000259, "STATUS_LICENSE_QUOTA_EXCEEDED"),
    (0xc000025a, "STATUS_PWD_TOO_SHORT"),
    (0xc000025b, "STATUS_PWD_TOO_RECENT"),
    (0xc000025c, "STATUS_PWD_HISTORY_CONFLICT"),
    (0xc000025e, "STATUS_PLUGPLAY_NO_DEVICE"),
    (0xc000025f, "STATUS_UNSUPPORTED_COMPRESSION"),
    (0xc0000260, "STATUS_INVALID_HW_PROFILE"),
    (0xc0000261, "STATUS_INVALID_PLUGPLAY_DEVICE_PATH"),
    (0xc0000262, "STATUS_DRIVER_ORDINAL_NOT_FOUND"),
    (0xc0000263, "STATUS_DRIVER_ENTRYPOINT_NOT_FOUND"),
    (0xc0000264, "STATUS_RESOURCE_NOT_OWNED"),
    (0xc0000265, "STATUS_TOO_MANY_LINKS"),
    (0xc0000266, "STATUS_QUOTA_LIST_INCONSISTENT"),
    (0xc0000267, "STATUS_FILE_IS_OFFLINE"),
    (0xc0000268, "STATUS_EVALUATION_EXPIRATION"),
    (0xc0000269, "STATUS_ILLEGAL_DLL_RELOCATION"),
    (0xc000026a, "STATUS_LICENSE_VIOLATION"),
    (0xc000026b, "STATUS_DLL_INIT_FAILED_LOGOFF"),
    (0xc000026c, "STATUS_DRIVER_UNABLE_TO_LOAD"),
    (0xc000026d, "STATUS_DFS_UNAVAILABLE"),
    (0xc000026e, "STATUS_VOLUME_DISMOUNTED"),
    (0xc000026f, "STATUS_WX86_INTERNAL_ERROR"),
    (0xc0000270, "STATUS_WX86_FLOAT_STACK_CHECK"),
    (0xc0000271, "STATUS_VALIDATE_CONTINUE"),
    (0xc0000272, "STATUS_NO_MATCH"),
    (0xc0000273, "STATUS_NO_MORE_MATCHES"),
    (0xc0000275, "STATUS_NOT_A_REPARSE_POINT"),
    (0xc0000276, "STATUS_IO_REPARSE_TAG_INVALID"),
    (0xc0000277, "STATUS_IO_REPARSE_TAG_MISMATCH"),
    (0xc0000278, "STATUS_IO_REPARSE_DATA_INVALID"),
    (0xc0000279, "STATUS_IO_REPARSE_TAG_NOT_HANDLED"),
    (0xc0000280, "STATUS_REPARSE_POINT_NOT_RESOLVED"),
    (0xc0000281, "STATUS_DIRECTORY_IS_A_REPARSE_POINT"),
    (0xc0000282, "STATUS_RANGE_LIST_CONFLICT"),
    (0xc0000283, "STATUS_SOURCE_ELEMENT_EMPTY"),
    (0xc0000284, "STATUS_DESTINATION_ELEMENT_FULL"),
    (0xc0000285, "STATUS_ILLEGAL_ELEMENT_ADDRESS"),
    (0xc0000286, "STATUS_MAGAZINE_NOT_PRESENT"),
    (0xc0000287, "STATUS_REINITIALIZATION_NEEDED"),
    (0x80000288, "STATUS_DEVICE_REQUIRES_CLEANING"),
    (0x80000289, "STATUS_DEVICE_DOOR_OPEN"),
    (0xc000028a, "STATUS_ENCRYPTION_FAILED"),
    (0xc000028b, "STATUS_DECRYPTION_FAILED"),
    (0xc000028c, "STATUS_RANGE_NOT_FOUND"),
    (0xc000028d, "STATUS_NO_RECOVERY_POLICY"),
    (0xc000028e, "STATUS_NO_EFS"),
    (0xc000028f, "STATUS_WRONG_EFS"),
    (0xc0000290, "STATUS_NO_USER_KEYS"),
    (0xc0000291, "STATUS_FILE_NOT_ENCRYPTED"),
    (0xc0000292, "STATUS_NOT_EXPORT_FORMAT"),
    (0xc0000293, "STATUS_FILE_ENCRYPTED"),
    (0x40000294, "STATUS_WAKE_SYSTEM"),
    (0xc0000295, "STATUS_WMI_GUID_NOT_FOUND"),
    (0xc0000296, "STATUS_WMI_INSTANCE_NOT_FOUND"),
    (0xc0000297, "STATUS_WMI_ITEMID_NOT_FOUND"),
    (0xc0000298, "STATUS_WMI_TRY_AGAIN"),
    (0xc0000299, "STATUS_SHARED_POLICY"),
    (0xc000029a, "STATUS_POLICY_OBJECT_NOT_FOUND"),
    (0xc000029b, "STATUS_POLICY_ONLY_IN_DS"),
    (0xc000029c, "STATUS_VOLUME_NOT_UPGRADED"),
    (0xc000029d, "STATUS_REMOTE_STORAGE_NOT_ACTIVE"),
    (0xc000029e, "STATUS_REMOTE_STORAGE_MEDIA_ERROR"),
    (0xc000029f, "STATUS_NO_TRACKING_SERVICE"),
    (0xc00002a0, "STATUS_SERVER_SID_MISMATCH"),
    (0xc00002a1, "STATUS_DS_NO_ATTRIBUTE_OR_VALUE"),
    (0xc00002a2, "STATUS_DS_INVALID_ATTRIBUTE_SYNTAX"),
    (0xc00002a3, "STATUS_DS_ATTRIBUTE_TYPE_UNDEFINED"),
    (0xc00002a4, "STATUS_DS_ATTRIBUTE_OR_VALUE_EXISTS"),
    (0xc00002a5, "STATUS_DS_BUSY"),
    (0xc00002a6, "STATUS_DS_UNAVAILABLE"),
    (0xc00002a7, "STATUS_DS_NO_RIDS_ALLOCATED"),
    (0xc00002a8, "STATUS_DS_NO_MORE_RIDS"),
    (0xc00002a9, "STATUS_DS_INCORRECT_ROLE_OWNER"),
    (0xc00002aa, "STATUS_DS_RIDMGR_INIT_ERROR"),
    (0xc00002ab, "STATUS_DS_OBJ_CLASS_VIOLATION"),
    (0xc00002ac, "STATUS_DS_CANT_ON_NON_LEAF"),
    (0xc00002ad, "STATUS_DS_CANT_ON_RDN"),
    (0xc00002ae, "STATUS_DS_CANT_MOD_OBJ_CLASS"),
    (0xc00002af, "STATUS_DS_CROSS_DOM_MOVE_FAILED"),
    (0xc00002b0, "STATUS_DS_GC_NOT_AVAILABLE"),
    (0xc00002b1, "STATUS_DIRECTORY_SERVICE_REQUIRED"),
    (0xc00002b2, "STATUS_REPARSE_ATTRIBUTE_CONFLICT"),
    (0xc00002b3, "STATUS_CANT_ENABLE_DENY_ONLY"),
    (0xc00002b4, "STATUS_FLOAT_MULTIPLE_FAULTS"),
    (0xc00002b5, "STATUS_FLOAT_MULTIPLE_TRAPS"),
    (0xc00002b6, "STATUS_DEVICE_REMOVED"),
    (0xc00002b7, "STATUS_JOURNAL_DELETE_IN_PROGRESS"),
    (0xc00002b8, "STATUS_JOURNAL_NOT_ACTIVE"),
    (0xc00002b9, "STATUS_NOINTERFACE"),
    (0xc00002c1, "STATUS_DS_ADMIN_LIMIT_EXCEEDED"),
    (0xc00002c2, "STATUS_DRIVER_FAILED_SLEEP"),
    (0xc00002c3, "STATUS_MUTUAL_AUTHENTICATION_FAILED"),
    (0xc00002c4, "STATUS_CORRUPT_SYSTEM_FILE"),
    (0xc00002c5, "STATUS_DATATYPE_MISALIGNMENT_ERROR"),
    (0xc00002c6, "STATUS_WMI_READ_ONLY"),
    (0xc00002c7, "STATUS_WMI_SET_FAILURE"),
    (0xc00002c8, "STATUS_COMMITMENT_MINIMUM"),
    (0xc00002c9, "STATUS_REG_NAT_CONSUMPTION"),
    (0xc00002ca, "STATUS_TRANSPORT_FULL"),
    (0xc00002cb, "STATUS_DS_SAM_INIT_FAILURE"),
    (0xc00002cc, "STATUS_ONLY_IF_CONNECTED"),
    (0xc00002cd, "STATUS_DS_SENSITIVE_GROUP_VIOLATION"),
    (0xc00002ce, "STATUS_PNP_RESTART_ENUMERATION"),
    (0xc00002cf, "STATUS_JOURNAL_ENTRY_DELETED"),
    (0xc00002d0, "STATUS_DS_CANT_MOD_PRIMARYGROUPID"),
    (0xc00002d1, "STATUS_SYSTEM_IMAGE_BAD_SIGNATURE"),
    (0xc00002d2, "STATUS_PNP_REBOOT_REQUIRED"),
    (0xc00002d3, "STATUS_POWER_STATE_INVALID"),
    (0xc00002d4, "STATUS_DS_INVALID_GROUP_TYPE"),
    (0xc00002d5, "STATUS_DS_NO_NEST_GLOBALGROUP_IN_MIXEDDOMAIN"),
    (0xc00002d6, "STATUS_DS_NO_NEST_LOCALGROUP_IN_MIXEDDOMAIN"),
    (0xc00002d7, "STATUS_DS_GLOBAL_CANT_HAVE_LOCAL_MEMBER"),
    (0xc00002d8, "STATUS_DS_GLOBAL_CANT_HAVE_UNIVERSAL_MEMBER"),
    (0xc00002d9, "STATUS_DS_UNIVERSAL_CANT_HAVE_LOCAL_MEMBER"),
    (0xc00002da, "STATUS_DS_GLOBAL_CANT_HAVE_CROSSDOMAIN_MEMBER"),
    (
        0xc00002db,
        "STATUS_DS_LOCAL_CANT_HAVE_CROSSDOMAIN_LOCAL_MEMBER",
    ),
    (0xc00002dc, "STATUS_DS_HAVE_PRIMARY_MEMBERS"),
    (0xc00002dd, "STATUS_WMI_NOT_SUPPORTED"),
    (0xc00002de, "STATUS_INSUFFICIENT_POWER"),
    (0xc00002df, "STATUS_SAM_NEED_BOOTKEY_PASSWORD"),
    (0xc00002e0, "STATUS_SAM_NEED_BOOTKEY_FLOPPY"),
    (0xc00002e1, "STATUS_DS_CANT_START"),
    (0xc00002e2, "STATUS_DS_INIT_FAILURE"),
    (0xc00002e3, "STATUS_SAM_INIT_FAILURE"),
    (0xc00002e4, "STATUS_DS_GC_REQUIRED"),
    (0xc00002e5, "STATUS_DS_LOCAL_MEMBER_OF_LOCAL_ONLY"),
    (0xc00002e6, "STATUS_DS_NO_FPO_IN_UNIVERSAL_GROUPS"),
    (0xc00002e7, "STATUS_DS_MACHINE_ACCOUNT_QUOTA_EXCEEDED"),
    (0xc00002e8, "STATUS_MULTIPLE_FAULT_VIOLATION"),
    (0xc0000300, "STATUS_NOT_SUPPORTED_ON_SBS"),
    (0xc0009898, "STATUS_WOW_ASSERTION"),
    (0xc0020001, "RPC_NT_INVALID_STRING_BINDING"),
    (0xc0020002, "RPC_NT_WRONG_KIND_OF_BINDING"),
    (0xc0020003, "RPC_NT_INVALID_BINDING"),
    (0xc0020004, "RPC_NT_PROTSEQ_NOT_SUPPORTED"),
    (0xc0020005, "RPC_NT_INVALID_RPC_PROTSEQ"),
    (0xc0020006, "RPC_NT_INVALID_STRING_UUID"),
    (0xc0020007, "RPC_NT_INVALID_ENDPOINT_FORMAT"),
    (0xc0020008, "RPC_NT_INVALID_NET_ADDR"),
    (0xc0020009, "RPC_NT_NO_ENDPOINT_FOUND"),
    (0xc002000a, "RPC_NT_INVALID_TIMEOUT"),
    (0xc002000b, "RPC_NT_OBJECT_NOT_FOUND"),
    (0xc002000c, "RPC_NT_ALREADY_REGISTERED"),
    (0xc002000d, "RPC_NT_TYPE_ALREADY_REGISTERED"),
    (0xc002000e, "RPC_NT_ALREADY_LISTENING"),
    (0xc002000f, "RPC_NT_NO_PROTSEQS_REGISTERED"),
    (0xc0020010, "RPC_NT_NOT_LISTENING"),
    (0xc0020011, "RPC_NT_UNKNOWN_MGR_TYPE"),
    (0xc0020012, "RPC_NT_UNKNOWN_IF"),
    (0xc0020013, "RPC_NT_NO_BINDINGS"),
    (0xc0020014, "RPC_NT_NO_PROTSEQS"),
    (0xc0020015, "RPC_NT_CANT_CREATE_ENDPOINT"),
    (0xc0020016, "RPC_NT_OUT_OF_RESOURCES"),
    (0xc0020017, "RPC_NT_SERVER_UNAVAILABLE"),
    (0xc0020018, "RPC_NT_SERVER_TOO_BUSY"),
    (0xc0020019, "RPC_NT_INVALID_NETWORK_OPTIONS"),
    (0xc002001a, "RPC_NT_NO_CALL_ACTIVE"),
    (0xc002001b, "RPC_NT_CALL_FAILED"),
    (0xc002001c, "RPC_NT_CALL_FAILED_DNE"),
    (0xc002001d, "RPC_NT_PROTOCOL_ERROR"),
    (0xc002001f, "RPC_NT_UNSUPPORTED_TRANS_SYN"),
    (0xc0020021, "RPC_NT_UNSUPPORTED_TYPE"),
    (0xc0020022, "RPC_NT_INVALID_TAG"),
    (0xc0020023, "RPC_NT_INVALID_BOUND"),
    (0xc0020024, "RPC_NT_NO_ENTRY_NAME"),
    (0xc0020025, "RPC_NT_INVALID_NAME_SYNTAX"),
    (0xc0020026, "RPC_NT_UNSUPPORTED_NAME_SYNTAX"),
    (0xc0020028, "RPC_NT_UUID_NO_ADDRESS"),
    (0xc0020029, "RPC_NT_DUPLICATE_ENDPOINT"),
    (0xc002002a, "RPC_NT_UNKNOWN_AUTHN_TYPE"),
    (0xc002002b, "RPC_NT_MAX_CALLS_TOO_SMALL"),
    (0xc002002c, "RPC_NT_STRING_TOO_LONG"),
    (0xc002002d, "RPC_NT_PROTSEQ_NOT_FOUND"),
    (0xc002002e, "RPC_NT_PROCNUM_OUT_OF_RANGE"),
    (0xc002002f, "RPC_NT_BINDING_HAS_NO_AUTH"),
    (0xc0020030, "RPC_NT_UNKNOWN_AUTHN_SERVICE"),
    (0xc0020031, "RPC_NT_UNKNOWN_AUTHN_LEVEL"),
    (0xc0020032, "RPC_NT_INVALID_AUTH_IDENTITY"),
    (0xc0020033, "RPC_NT_UNKNOWN_AUTHZ_SERVICE"),
    (0xc0020034, "EPT_NT_INVALID_ENTRY"),
    (0xc0020035, "EPT_NT_CANT_PERFORM_OP"),
    (0xc0020036, "EPT_NT_NOT_REGISTERED"),
    (0xc0020037, "RPC_NT_NOTHING_TO_EXPORT"),
    (0xc0020038, "RPC_NT_INCOMPLETE_NAME"),
    (0xc0020039, "RPC_NT_INVALID_VERS_OPTION"),
    (0xc002003a, "RPC_NT_NO_MORE_MEMBERS"),
    (0xc002003b, "RPC_NT_NOT_ALL_OBJS_UNEXPORTED"),
    (0xc002003c, "RPC_NT_INTERFACE_NOT_FOUND"),
    (0xc002003d, "RPC_NT_ENTRY_ALREADY_EXISTS"),
    (0xc002003e, "RPC_NT_ENTRY_NOT_FOUND"),
    (0xc002003f, "RPC_NT_NAME_SERVICE_UNAVAILABLE"),
    (0xc0020040, "RPC_NT_INVALID_NAF_ID"),
    (0xc0020041, "RPC_NT_CANNOT_SUPPORT"),
    (0xc0020042, "RPC_NT_NO_CONTEXT_AVAILABLE"),
    (0xc0020043, "RPC_NT_INTERNAL_ERROR"),
    (0xc0020044, "RPC_NT_ZERO_DIVIDE"),
    (0xc0020045, "RPC_NT_ADDRESS_ERROR"),
    (0xc0020046, "RPC_NT_FP_DIV_ZERO"),
    (0xc0020047, "RPC_NT_FP_UNDERFLOW"),
    (0xc0020048, "RPC_NT_FP_OVERFLOW"),
    (0xc0021007, "RPC_P_RECEIVE_ALERTED"),
    (0xc0021008, "RPC_P_CONNECTION_CLOSED"),
    (0xc0021009, "RPC_P_RECEIVE_FAILED"),
    (0xc002100a, "RPC_P_SEND_FAILED"),
    (0xc002100b, "RPC_P_TIMEOUT"),
    (0xc002100c, "RPC_P_SERVER_TRANSPORT_ERROR"),
    (0xc002100e, "RPC_P_EXCEPTION_OCCURRED"),
    (0xc0021012, "RPC_P_CONNECTION_SHUTDOWN"),
    (0xc0021015, "RPC_P_THREAD_LISTENING"),
    (0xc0030001, "RPC_NT_NO_MORE_ENTRIES"),
    (0xc0030002, "RPC_NT_SS_CHAR_TRANS_OPEN_FAIL"),
    (0xc0030003, "RPC_NT_SS_CHAR_TRANS_SHORT_FILE"),
    (0xc0030004, "RPC_NT_SS_IN_NULL_CONTEXT"),
    (0xc0030005, "RPC_NT_SS_CONTEXT_MISMATCH"),
    (0xc0030006, "RPC_NT_SS_CONTEXT_DAMAGED"),
    (0xc0030007, "RPC_NT_SS_HANDLES_MISMATCH"),
    (0xc0030008, "RPC_NT_SS_CANNOT_GET_CALL_HANDLE"),
    (0xc0030009, "RPC_NT_NULL_REF_POINTER"),
    (0xc003000a, "RPC_NT_ENUM_VALUE_OUT_OF_RANGE"),
    (0xc003000b, "RPC_NT_BYTE_COUNT_TOO_SMALL"),
    (0xc003000c, "RPC_NT_BAD_STUB_DATA"),
    (0xc0020049, "RPC_NT_CALL_IN_PROGRESS"),
    (0xc002004a, "RPC_NT_NO_MORE_BINDINGS"),
    (0xc002004b, "RPC_NT_GROUP_MEMBER_NOT_FOUND"),
    (0xc002004c, "EPT_NT_CANT_CREATE"),
    (0xc002004d, "RPC_NT_INVALID_OBJECT"),
    (0xc002004f, "RPC_NT_NO_INTERFACES"),
    (0xc0020050, "RPC_NT_CALL_CANCELLED"),
    (0xc0020051, "RPC_NT_BINDING_INCOMPLETE"),
    (0xc0020052, "RPC_NT_COMM_FAILURE"),
    (0xc0020053, "RPC_NT_UNSUPPORTED_AUTHN_LEVEL"),
    (0xc0020054, "RPC_NT_NO_PRINC_NAME"),
    (0xc0020055, "RPC_NT_NOT_RPC_ERROR"),
    (0x40020056, "RPC_NT_UUID_LOCAL_ONLY"),
    (0xc0020057, "RPC_NT_SEC_PKG_ERROR"),
    (0xc0020058, "RPC_NT_NOT_CANCELLED"),
    (0xc0030059, "RPC_NT_INVALID_ES_ACTION"),
    (0xc003005a, "RPC_NT_WRONG_ES_VERSION"),
    (0xc003005b, "RPC_NT_WRONG_STUB_VERSION"),
    (0xc003005c, "RPC_NT_INVALID_PIPE_OBJECT"),
    (0xc003005d, "RPC_NT_INVALID_PIPE_OPERATION"),
    (0xc003005e, "RPC_NT_WRONG_PIPE_VERSION"),
    (0x400200af, "RPC_NT_SEND_INCOMPLETE"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{CLeaf, c_initializer, number, read};

    /// The rows of a table of smbutil.c without the closing one.
    fn c_rows(table: &str) -> Vec<Vec<CLeaf>> {
        let mut rows = c_initializer(&read("smbutil.c"), table);
        let last = rows.pop().expect(table);
        assert!(last.contains(&CLeaf::tok("NULL")), "{table}: {last:?}");
        rows
    }

    fn code(value: i64) -> CLeaf {
        CLeaf::Tok(value.to_string())
    }

    /// Numbers of the original as decimals, so that `0x01` matches 1.
    fn numbers(rows: Vec<Vec<CLeaf>>) -> Vec<Vec<CLeaf>> {
        rows.into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|leaf| match leaf {
                        CLeaf::Tok(t) => match number(&t) {
                            Some(n) => code(i64::try_from(n).expect("number")),
                            None => CLeaf::Tok(t),
                        },
                        other => other,
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn error_tables_match_the_original() {
        let messages = |table: &[ErrCode]| -> Vec<Vec<CLeaf>> {
            table
                .iter()
                .map(|&(name, value, text)| {
                    vec![
                        CLeaf::opt_str(Some(name)),
                        code(value.into()),
                        CLeaf::opt_str(Some(text)),
                    ]
                })
                .collect()
        };
        assert_eq!(messages(DOS_MSGS), numbers(c_rows("dos_msgs")));
        assert_eq!(messages(SERVER_MSGS), numbers(c_rows("server_msgs")));
        assert_eq!(messages(HARD_MSGS), numbers(c_rows("hard_msgs")));

        let table_name = |msgs: Option<&[ErrCode]>| match msgs {
            None => "NULL",
            Some(m) if m == DOS_MSGS => "dos_msgs",
            Some(m) if m == SERVER_MSGS => "server_msgs",
            Some(m) if m == HARD_MSGS => "hard_msgs",
            Some(_) => "unknown",
        };
        let classes: Vec<Vec<CLeaf>> = ERR_CLASSES
            .iter()
            .map(|&(value, name, msgs)| {
                vec![
                    code(value.into()),
                    CLeaf::opt_str(Some(name)),
                    CLeaf::tok(table_name(msgs)),
                ]
            })
            .collect();
        assert_eq!(classes, numbers(c_rows("err_classes")));

        let nt: Vec<Vec<CLeaf>> = NT_ERRORS
            .iter()
            .map(|&(value, name)| vec![code(value.into()), CLeaf::opt_str(Some(name))])
            .collect();
        let c_nt = numbers(c_rows("nt_errors"));
        assert!(c_nt.len() > 400);
        assert_eq!(nt, c_nt);
    }
}
