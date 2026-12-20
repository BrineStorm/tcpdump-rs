// Copyright (c) 1992, 1993, 1994, 1995, 1996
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

//! Checked reads of packet bytes, after the `GET_` macros of extract.h and
//! `ND_TCHECK_LEN` of netdissect.h.
//!
//! A printer gets the bytes from its position to the end of the captured
//! data as a slice and reads them at offsets. A read past the end gives
//! `Truncated`, where the original jumps out of the printer with longjmp.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::Truncated;

/// The bytes from `offset` on, empty when the offset is past the end. A
/// pointer of the original may point there without reading.
pub fn after(data: &[u8], offset: usize) -> &[u8] {
    data.get(offset..).unwrap_or_default()
}

/// `len` bytes from `offset` on. `GET_CPY_BYTES` and the check of
/// `ND_TCHECK_LEN` in a module that defines `ND_LONGJMP_FROM_TCHECK`. Elsewhere
/// the macro jumps to the label `trunc`, which is `netdissect::tcheck`.
pub fn get_bytes(data: &[u8], offset: usize, len: usize) -> Result<&[u8], Truncated> {
    let end = offset.checked_add(len).ok_or(Truncated)?;
    data.get(offset..end).ok_or(Truncated)
}

/// `ND_TCHECK_LEN` in a module that defines `ND_LONGJMP_FROM_TCHECK`. Elsewhere
/// the macro jumps to the label `trunc`, which is `netdissect::tcheck`.
pub fn tcheck_len_longjmp(data: &[u8], offset: usize, len: usize) -> Result<(), Truncated> {
    get_bytes(data, offset, len).map(|_| ())
}

/// `ND_TTEST_LEN`.
pub fn ttest_len(data: &[u8], offset: usize, len: usize) -> bool {
    get_bytes(data, offset, len).is_ok()
}

/// `N` bytes from `offset` on as an array. `GET_CPY_BYTES`.
pub fn get_array<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], Truncated> {
    get_bytes(data, offset, N)?
        .try_into()
        .map_err(|_| Truncated)
}

/// `GET_U_1`.
pub fn get_u8(data: &[u8], offset: usize) -> Result<u8, Truncated> {
    data.get(offset).copied().ok_or(Truncated)
}

/// `GET_BE_U_2`.
pub fn get_be_u16(data: &[u8], offset: usize) -> Result<u16, Truncated> {
    let bytes = get_bytes(data, offset, 2)?;
    let (pair, _) = bytes.as_chunks::<2>();
    pair.first()
        .map(|&pair| u16::from_be_bytes(pair))
        .ok_or(Truncated)
}

/// `GET_BE_U_3`.
pub fn get_be_u24(data: &[u8], offset: usize) -> Result<u32, Truncated> {
    let bytes = get_bytes(data, offset, 3)?;
    Ok(bytes.iter().fold(0, |all, &b| all << 8 | u32::from(b)))
}

/// `GET_LE_U_2`.
pub fn get_le_u16(data: &[u8], offset: usize) -> Result<u16, Truncated> {
    get_be_u16(data, offset).map(u16::swap_bytes)
}

/// `GET_LE_U_3`, `GET_LE_U_5` and `GET_LE_U_6`, a little-endian number of
/// `len` bytes, at most 8.
pub fn get_le_uint(data: &[u8], offset: usize, len: usize) -> Result<u64, Truncated> {
    let bytes = get_bytes(data, offset, len)?;
    Ok(bytes
        .iter()
        .rev()
        .fold(0, |all, &b| all << 8 | u64::from(b)))
}

/// `GET_LE_U_4`.
pub fn get_le_u32(data: &[u8], offset: usize) -> Result<u32, Truncated> {
    get_be_u32(data, offset).map(u32::swap_bytes)
}

/// `GET_LE_U_8`.
pub fn get_le_u64(data: &[u8], offset: usize) -> Result<u64, Truncated> {
    get_be_u64(data, offset).map(u64::swap_bytes)
}

/// `GET_HE_U_4`, in the host order of the machine that made the expected
/// outputs of the test suite, which is little-endian.
pub fn get_he_u32(data: &[u8], offset: usize) -> Result<u32, Truncated> {
    get_be_u32(data, offset).map(u32::swap_bytes)
}

/// `GET_BE_U_4`.
pub fn get_be_u32(data: &[u8], offset: usize) -> Result<u32, Truncated> {
    let bytes = get_bytes(data, offset, 4)?;
    let (quad, _) = bytes.as_chunks::<4>();
    quad.first()
        .map(|&quad| u32::from_be_bytes(quad))
        .ok_or(Truncated)
}

/// `GET_BE_U_6`.
pub fn get_be_u48(data: &[u8], offset: usize) -> Result<u64, Truncated> {
    let bytes = get_bytes(data, offset, 6)?;
    Ok(bytes.iter().fold(0, |all, &b| all << 8 | u64::from(b)))
}

/// `GET_BE_U_8`.
pub fn get_be_u64(data: &[u8], offset: usize) -> Result<u64, Truncated> {
    let bytes = get_bytes(data, offset, 8)?;
    Ok(bytes.iter().fold(0, |all, &b| all << 8 | u64::from(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &[u8] = &[1, 2, 3, 4];

    #[test]
    fn reads_inside_the_data_succeed() {
        assert_eq!(get_u8(DATA, 3), Ok(4));
        assert_eq!(get_be_u16(DATA, 0), Ok(0x0102));
        assert_eq!(get_le_u16(DATA, 2), Ok(0x0403));
        assert_eq!(get_be_u24(DATA, 1), Ok(0x020304));
        assert_eq!(get_be_u24(DATA, 2), Err(Truncated));
        let eight = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(get_be_u64(&eight, 0), Ok(0x0102_0304_0506_0708));
        assert_eq!(get_be_u64(&eight, 1), Err(Truncated));
        assert_eq!(get_be_u16(DATA, 2), Ok(0x0304));
        assert_eq!(get_be_u32(DATA, 0), Ok(0x01020304));
        assert_eq!(get_bytes(DATA, 1, 3), Ok(&[2, 3, 4][..]));
        assert_eq!(get_bytes(DATA, 4, 0), Ok(&[][..]));
        assert_eq!(tcheck_len_longjmp(DATA, 0, 4), Ok(()));
        assert_eq!(after(DATA, 2), &[3, 4]);
    }

    #[test]
    fn reads_past_the_end_are_truncated() {
        assert_eq!(get_u8(DATA, 4), Err(Truncated));
        assert_eq!(get_be_u16(DATA, 3), Err(Truncated));
        assert_eq!(get_be_u16(DATA, usize::MAX), Err(Truncated));
        assert_eq!(get_be_u32(DATA, 1), Err(Truncated));
        assert_eq!(get_bytes(DATA, 2, 3), Err(Truncated));
        assert_eq!(get_bytes(DATA, 5, 0), Err(Truncated));
        assert_eq!(get_bytes(DATA, 1, usize::MAX), Err(Truncated));
        assert_eq!(tcheck_len_longjmp(DATA, 0, 5), Err(Truncated));
        assert_eq!(after(DATA, 5), &[] as &[u8]);
    }

    /// The modules whose C file defines `ND_LONGJMP_FROM_TCHECK` or has a
    /// label `trunc` that leaves with `nd_trunc_longjmp`, keyed by the name
    /// of the Rust module.
    fn longjmp_modules(src: &std::path::Path) -> Vec<String> {
        let upstream = src.join("../../../upstream");
        let entries = std::fs::read_dir(&upstream)
            .expect("the original is missing, clone its release tag into upstream/");
        let mut names = Vec::new();
        for entry in entries {
            let path = entry.expect("an entry of upstream/").path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".c") else {
                continue;
            };
            let text = std::fs::read_to_string(&path).expect("a C file of the original");
            let label_jumps = text
                .split("trunc:")
                .skip(1)
                .any(|rest| rest.trim_start().starts_with("nd_trunc_longjmp("));
            if text.contains("#define ND_LONGJMP_FROM_TCHECK") || label_jumps {
                names.push(stem.replace(['-', '.'], "_"));
            }
        }
        names
    }

    /// `tcheck_len_longjmp` belongs to the modules whose C file leaves with
    /// longjmp on a failed `ND_TCHECK_LEN`. Elsewhere the macro jumps to a
    /// label `trunc`, which may print more and return to the caller.
    #[test]
    fn the_longjmp_check_is_used_only_where_the_original_jumps() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let longjmp = longjmp_modules(&src);
        assert!(longjmp.len() > 50, "{} modules", longjmp.len());
        let mut wrong = Vec::new();
        for entry in std::fs::read_dir(&src).expect("the sources") {
            let path = entry.expect("a source file").path();
            let Some(module) = path.file_stem().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            // nd_print_invalid_tcheck is the label `invalid` of the printers,
            // and only modules with longjmp call it.
            let calls = text.matches("tcheck_len_longjmp(").count()
                + text.matches("nd_print_invalid_tcheck(").count();
            let own = match module {
                "extract" => calls,
                "util_print" => 2,
                _ => 0,
            };
            if calls > own && !longjmp.iter().any(|m| m == module) {
                wrong.push(module.to_owned());
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }
}

/// Proofs for the Kani model checker. Every read succeeds exactly when its
/// bytes are inside the data, for any offset, and never panics.
#[cfg(kani)]
mod proofs {
    use super::*;

    const MAX: usize = 16;

    /// The first bytes of `buf`, as many as Kani picks.
    fn any_prefix(buf: &[u8; MAX]) -> &[u8] {
        let len: usize = kani::any_where(|&len| len <= MAX);
        buf.get(..len).unwrap_or_default()
    }

    fn inside(data: &[u8], offset: usize, len: usize) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= data.len())
    }

    #[kani::proof]
    fn get_bytes_reads_only_inside() {
        let buf = kani::any();
        let data = any_prefix(&buf);
        let (offset, len) = (kani::any(), kani::any());
        let result = get_bytes(data, offset, len);
        assert_eq!(result.is_ok(), inside(data, offset, len));
        if let Ok(bytes) = result {
            assert_eq!(bytes.len(), len);
        }
        assert_eq!(ttest_len(data, offset, len), inside(data, offset, len));
        assert_eq!(after(data, offset).len(), data.len().saturating_sub(offset));
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn fixed_reads_succeed_inside() {
        let buf = kani::any();
        let data = any_prefix(&buf);
        let offset = kani::any();
        assert_eq!(get_u8(data, offset).is_ok(), inside(data, offset, 1));
        assert_eq!(get_be_u16(data, offset).is_ok(), inside(data, offset, 2));
        assert_eq!(get_le_u16(data, offset).is_ok(), inside(data, offset, 2));
        assert_eq!(get_be_u24(data, offset).is_ok(), inside(data, offset, 3));
        assert_eq!(get_be_u32(data, offset).is_ok(), inside(data, offset, 4));
        assert_eq!(get_le_u32(data, offset).is_ok(), inside(data, offset, 4));
        assert_eq!(get_he_u32(data, offset).is_ok(), inside(data, offset, 4));
        assert_eq!(get_be_u48(data, offset).is_ok(), inside(data, offset, 6));
        assert_eq!(get_be_u64(data, offset).is_ok(), inside(data, offset, 8));
        assert_eq!(get_le_u64(data, offset).is_ok(), inside(data, offset, 8));
        assert_eq!(
            get_array::<4>(data, offset).is_ok(),
            inside(data, offset, 4)
        );
    }

    #[kani::proof]
    #[kani::unwind(17)]
    fn get_le_uint_reads_only_inside() {
        let buf = kani::any();
        let data = any_prefix(&buf);
        let (offset, len) = (kani::any(), kani::any_where(|&len| len <= MAX));
        assert_eq!(
            get_le_uint(data, offset, len).is_ok(),
            inside(data, offset, len)
        );
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn values_follow_the_byte_order() {
        let b: [u8; 8] = kani::any();
        assert_eq!(get_be_u16(&b, 0), Ok(u16::from_be_bytes([b[0], b[1]])));
        assert_eq!(get_le_u16(&b, 0), Ok(u16::from_le_bytes([b[0], b[1]])));
        assert_eq!(
            get_be_u24(&b, 0),
            Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
        );
        assert_eq!(
            get_be_u32(&b, 0),
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        );
        assert_eq!(
            get_le_u32(&b, 0),
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        );
        assert_eq!(get_be_u64(&b, 0), Ok(u64::from_be_bytes(b)));
        assert_eq!(get_le_u64(&b, 0), Ok(u64::from_le_bytes(b)));
        assert_eq!(get_le_uint(&b, 0, 8), Ok(u64::from_le_bytes(b)));
    }
}
