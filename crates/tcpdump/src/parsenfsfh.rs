// Copyright (c) 1993, 1994 Jeffrey C. Mogul, Digital Equipment Corporation,
// Western Research Laboratory. All rights reserved.
// Copyright (c) 2001 Compaq Computer Corporation. All rights reserved.
//
//  Permission to use, copy, and modify this software and its
//  documentation is hereby granted only under the following terms and
//  conditions.  Both the above copyright notice and this permission
//  notice must appear in all copies of the software, derivative works
//  or modified versions, and any portions thereof, and both notices
//  must appear in supporting documentation.
//
//  Redistribution and use in source and binary forms, with or without
//  modification, are permitted provided that the following conditions
//  are met:
//    1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//    2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in
//    the documentation and/or other materials provided with the
//    distribution.
//
//  THE SOFTWARE IS PROVIDED "AS IS" AND COMPAQ COMPUTER CORPORATION
//  DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE, INCLUDING
//  ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS.   IN NO
//  EVENT SHALL COMPAQ COMPUTER CORPORATION BE LIABLE FOR ANY
//  SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
//  WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
//  AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
//  OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS
//  SOFTWARE.

//! A parser for NFS file handles that guesses the server OS by
//! heuristics, after parsenfsfh.c and nfsfh.h.

use std::fmt::Write;

use crate::extract::{
    get_be_u16, get_be_u24, get_be_u32, get_he_u32, get_le_u16, get_le_u32, get_u8,
};
use crate::netdissect::Truncated;
use crate::util_print::nd_ascii_isprint;

/// The layouts of file handles that the heuristics tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fht {
    Unknown,
    Auspex,
    Decosf,
    // The original guesses IRIX 5 only when it is built on IRIX, which
    // the build of the expected outputs is not.
    Irix4,
    Sunos4,
    Ultrix,
    Vmsucx,
    Sunos5,
    Hpux9,
    Bsd44,
}

/// The file system of a handle, `my_fsid` of nfsfh.h without the
/// `fsid_code` that no printer shows.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fsid {
    pub major: u32,
    pub minor: u32,
    /// The handle in hexadecimal when the layout is unknown, at most 32
    /// bytes of it.
    pub opaque_handle: String,
}

/// What Parse_fh finds in a handle.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedFh<'a> {
    pub fsid: Fsid,
    pub ino: u32,
    /// The name of the file system in place of the numbers, for VMS and
    /// unknown handles. It ends at a NUL or at the end of the slice.
    pub fsname: Option<&'a [u8]>,
}

/// Parses the handle of `len` words at the start of `fh`, which goes on to
/// the end of the captured data. Parse_fh in parsenfsfh.c, with no name of
/// the OS and no handles of this host, which the printers never ask for.
pub fn parse_fh(fh: &[u8], len: u32) -> Result<ParsedFh<'_>, Truncated> {
    let byte = |i: usize| get_u8(fh, i);
    // The handle of version 3 has a variable length, the guesses need 16
    // bytes.
    let fhtype = if len < 16 / 4 {
        Fht::Unknown
    } else if byte(0)? == 0 && byte(1)? == 0 {
        // Rules out Ultrix, IRIX5 and SUNOS5.
        if byte(2)? == 0 && byte(3)? == 0 {
            Fht::Auspex
        } else if byte(4)? != 0 && byte(5)? == 0 && byte(8)? == 12 && byte(9)? == 0 {
            // DECOSF with minor 0.
            Fht::Decosf
        } else if byte(4)? == 0 && byte(5)? == 8 && byte(6)? == 0 && byte(7)? == 0 {
            // A length in place of a file system type code.
            Fht::Irix4
        } else {
            Fht::Sunos4
        }
    } else if byte(2)? == 0 && byte(3)? == 0 {
        // Ultrix, IRIX5, AIX or SUNOS5, maybe HP-UX.
        if byte(6)? == 0 && byte(7)? == 0 {
            Fht::Bsd44
        } else if len >= 24 / 4 && byte(21)? == 0 && byte(23)? == 0 {
            Fht::Ultrix
        } else if byte(9)? == 10 {
            Fht::Sunos5
        } else {
            // The original leaves the guess at unknown here.
            Fht::Unknown
        }
    } else if byte(8)? == 12 && byte(9)? == 0 {
        Fht::Decosf
    } else if byte(8)? == 0 && byte(9)? == 10 {
        if byte(7)? == 0 && byte(6)? == 0 && byte(5)? == 0 && byte(4)? == 0 {
            Fht::Hpux9
        } else {
            // SUNOS5 or IRIX5, or AIX with the impossible MNT_NFS when the
            // byte 7 is 2. The original goes with SUNOS5 either way.
            Fht::Sunos5
        }
    } else if is_ucx(fh, len)? {
        Fht::Vmsucx
    } else {
        Fht::Unknown
    };

    let mut fsid = Fsid::default();
    let mut fsname = None;
    let ino = match fhtype {
        Fht::Auspex => {
            fsid.minor = byte(7)?.into();
            fsid.major = byte(6)?.into();
            get_be_u32(fh, 12)?
        }
        Fht::Bsd44 => {
            fsid.minor = byte(0)?.into();
            fsid.major = byte(1)?.into();
            get_le_u32(fh, 12)?
        }
        Fht::Decosf => {
            let temp = get_le_u32(fh, 0)?;
            fsid.minor = temp & 0xFFFFF;
            fsid.major = (temp >> 20) & 0xFFF;
            get_le_u32(fh, 12)?
        }
        Fht::Irix4 => {
            fsid.minor = byte(3)?.into();
            fsid.major = byte(2)?.into();
            get_be_u32(fh, 8)?
        }
        Fht::Sunos4 => {
            fsid.minor = byte(3)?.into();
            fsid.major = byte(2)?.into();
            get_be_u32(fh, 12)?
        }
        Fht::Sunos5 => {
            fsid.major = (u32::from(get_be_u16(fh, 0)?) >> 2) & 0x3FFF;
            fsid.minor = get_be_u24(fh, 1)? & 0x3FFFF;
            get_be_u32(fh, 12)?
        }
        Fht::Ultrix => {
            fsid.minor = byte(0)?.into();
            fsid.major = byte(1)?.into();
            get_le_u32(fh, 4)?
        }
        Fht::Vmsucx => {
            // The original copies the first 14 bytes over `my_fsid`, so
            // the numbers are the first two words in the order of the host.
            fsid.minor = get_he_u32(fh, 0)?;
            fsid.major = get_he_u32(fh, 4)?;
            fsname = Some(fh.get(1..).unwrap_or_default());
            // The VMS file ID is RVN, FidHi and FidLo.
            u32::from(byte(26)?) << 24 | u32::from(byte(27)?) << 16 | u32::from(get_le_u16(fh, 22)?)
        }
        Fht::Hpux9 => {
            fsid.major = byte(0)?.into();
            fsid.minor = get_be_u24(fh, 1)?;
            get_be_u32(fh, 12)?
        }
        Fht::Unknown => {
            // The hexadecimal fills the 65 bytes of `Opaque_Handle` with
            // its NUL.
            let shown = usize::try_from(len)
                .unwrap_or(usize::MAX)
                .saturating_mul(4)
                .min(32);
            for i in 0..shown {
                let _ = write!(fsid.opaque_handle, "{:02X}", byte(i)?);
            }
            // Numbers that make the printer show the handle.
            fsid.minor = u32::MAX;
            fsid.major = u32::MAX;
            fsname = Some(&b"Unknown"[..]);
            1
        }
    };
    Ok(ParsedFh { fsid, ino, fsname })
}

/// Whether the handle is one of VMS UCX, a code byte, then printable
/// characters and spaces, then NULs. parsenfsfh.c, is_UCX.
fn is_ucx(fhp: &[u8], len: u32) -> Result<bool, Truncated> {
    // The handle needs 28 bytes.
    if len < 28 / 4 {
        return Ok(false);
    }
    let mut seen_null = false;
    for i in 1..14 {
        let c = get_u8(fhp, i)?;
        if nd_ascii_isprint(c) {
            if seen_null {
                return Ok(false);
            }
        } else if c == 0 {
            seen_null = true;
        } else {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::read;

    /// A handle of 32 bytes that starts with `head` and has the bytes
    /// `0x40..` after it.
    fn handle(head: &[u8]) -> Vec<u8> {
        let mut fh = head.to_vec();
        fh.extend((fh.len() as u8..32).map(|i| 0x40 + i));
        fh
    }

    fn parse(fh: &[u8]) -> (u32, u32, u32, Option<&[u8]>) {
        let parsed = parse_fh(fh, (fh.len() / 4) as u32).expect("handle");
        (
            parsed.fsid.major,
            parsed.fsid.minor,
            parsed.ino,
            parsed.fsname,
        )
    }

    #[test]
    fn the_layouts_follow_the_decision_tree_of_the_original() {
        // The checks of Parse_fh in the order of parsenfsfh.c.
        let source = read("parsenfsfh.c");
        assert!(source.contains("if ((GET_U_1(fhp + 2) == 0) && (GET_U_1(fhp + 3) == 0)) {"));
        // Auspex, minor and major in the bytes 7 and 6, inode at 12.
        let auspex = handle(&[0, 0, 0, 0, 0, 0, 3, 4]);
        assert_eq!(parse(&auspex), (3, 4, 0x4c4d4e4f, None));
        // DECOSF with minor 0, inode at 12 in little-endian.
        let osf = handle(&[0, 0, 1, 0x10, 5, 0, 0, 0, 12, 0]);
        assert_eq!(parse(&osf), (0x100, 0x10000, 0x4f4e4d4c, None));
        // IRIX4, a length of 8 after the device.
        let irix4 = handle(&[0, 0, 2, 3, 0, 8, 0, 0]);
        assert_eq!(parse(&irix4), (2, 3, 0x48494a4b, None));
        // SUNOS4 by elimination.
        let sunos4 = handle(&[0, 0, 2, 3, 0, 9]);
        assert_eq!(parse(&sunos4), (2, 3, 0x4c4d4e4f, None));
        // BSD 4.4, minor and major in the bytes 0 and 1.
        let bsd = handle(&[7, 8, 0, 0, 1, 1, 0, 0]);
        assert_eq!(parse(&bsd), (8, 7, 0x4f4e4d4c, None));
        // Ultrix, NULs in the bytes 21 and 23, inode at 4 in little-endian.
        let mut ultrix = handle(&[7, 8, 0, 0, 1, 2, 3, 4]);
        ultrix[21] = 0;
        ultrix[23] = 0;
        assert_eq!(parse(&ultrix), (8, 7, 0x04030201, None));
        // SUNOS5 with zeros in the bytes 2 and 3.
        let sunos5 = handle(&[0x12, 0x35, 0, 0, 1, 2, 3, 4, 9, 10]);
        assert_eq!(parse(&sunos5), (0x48d, 0x10000, 0x4c4d4e4f, None));
        // HP-UX, major in the byte 0, minor in the next three.
        let hpux = handle(&[5, 1, 2, 3, 0, 0, 0, 0, 0, 10]);
        assert_eq!(parse(&hpux), (5, 0x010203, 0x4c4d4e4f, None));
        // DECOSF with all of the device.
        let osf = handle(&[0x01, 0x00, 0x30, 0x00, 1, 2, 3, 4, 12, 0]);
        assert_eq!(parse(&osf), (3, 1, 0x4f4e4d4c, None));
    }

    #[test]
    fn vms_handles_have_a_name() {
        let mut fh = vec![0x99];
        fh.extend(b"DISK$USER");
        fh.resize(32, 0);
        fh[22] = 0x34;
        fh[23] = 0x12;
        fh[26] = 0xab;
        fh[27] = 0xcd;
        let parsed = parse_fh(&fh, 8).expect("handle");
        assert_eq!(parsed.ino, 0xabcd1234);
        assert_eq!(
            parsed.fsname.map(|name| &name[..9]),
            Some(&b"DISK$USER"[..])
        );
        // Not printable after the code byte, or printable after a NUL.
        fh[3] = 0x80;
        assert_eq!(
            parse_fh(&fh, 8).expect("handle").fsname,
            Some(&b"Unknown"[..])
        );
        fh[3] = b'S';
        fh[12] = b'X';
        assert_eq!(
            parse_fh(&fh, 8).expect("handle").fsname,
            Some(&b"Unknown"[..])
        );
        // Too short for VMS.
        fh[12] = 0;
        assert_eq!(
            parse_fh(&fh, 6).expect("handle").fsname,
            Some(&b"Unknown"[..])
        );
    }

    #[test]
    fn unknown_handles_show_32_bytes_in_hexadecimal() {
        let fh: Vec<u8> = (0..64).collect();
        let parsed = parse_fh(&fh, 3).expect("handle");
        assert_eq!(parsed.fsid.opaque_handle, "000102030405060708090A0B");
        assert_eq!(
            (parsed.fsid.major, parsed.fsid.minor, parsed.ino),
            (u32::MAX, u32::MAX, 1)
        );
        let parsed = parse_fh(&[0xff; 64], 16).expect("handle");
        assert_eq!(parsed.fsid.opaque_handle, "FF".repeat(32));
        assert_eq!(parse_fh(&[1, 2, 3], 4), Err(Truncated));
    }
}
