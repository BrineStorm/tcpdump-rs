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
// Functions for signature and digest verification.
//
// Original code by Hannes Gredler (hannes@gredler.at)

//! The check of packet signatures, after signature.c and signature.h.

#![deny(clippy::indexing_slicing)]

use crate::md5::hmac_md5;
use crate::netdissect::{Netdissect, Stop, nd_print};

pub const SIGNATURE_VALID: u8 = 0;
pub const SIGNATURE_INVALID: u8 = 1;
pub const CANT_ALLOCATE_COPY: u8 = 2;
pub const CANT_CHECK_SIGNATURE: u8 = 3;

/// signature.c, signature_check_values.
pub const SIGNATURE_CHECK_VALUES: &[(u8, &str)] = &[
    (SIGNATURE_VALID, "valid"),
    (SIGNATURE_INVALID, "invalid"),
    (CANT_ALLOCATE_COPY, "can't allocate memory"),
    (CANT_CHECK_SIGNATURE, "unchecked"),
];

/// The length of an HMAC-MD5 signature.
const SIG_LEN: usize = 16;

/// The result of the check of the HMAC-MD5 signature at `sig` in the
/// `len` bytes of `data` from `start`, with the secret of `-M`. `clear`
/// clears the other fields that the signature leaves out in a copy of these
/// bytes. A signature that does not match is followed by the computed one.
/// signature.c, signature_verify.
pub fn signature_verify(
    ndo: &mut Netdissect,
    data: &[u8],
    start: usize,
    len: usize,
    sig: usize,
    clear: impl FnOnce(&mut [u8]),
) -> Result<u8, Stop> {
    let Some(secret) = ndo.sigsecret.as_deref() else {
        return Ok(CANT_CHECK_SIGNATURE);
    };
    let Some(packet) = start.checked_add(len).and_then(|end| data.get(start..end)) else {
        return Ok(CANT_CHECK_SIGNATURE);
    };
    let Some(received) = sig.checked_add(SIG_LEN).and_then(|end| data.get(sig..end)) else {
        return Ok(CANT_CHECK_SIGNATURE);
    };
    // The signature lies inside the bytes that it signs.
    let Some(at) = sig.checked_sub(start).filter(|at| at + SIG_LEN <= len) else {
        return Ok(CANT_CHECK_SIGNATURE);
    };
    let mut copy = packet.to_vec();
    if let Some(field) = copy.get_mut(at..at + SIG_LEN) {
        field.fill(0);
    }
    clear(&mut copy);
    let computed = hmac_md5(&copy, secret);
    if received == computed {
        return Ok(SIGNATURE_VALID);
    }
    for b in computed {
        nd_print!(ndo, "{b:02x}")?;
    }
    Ok(SIGNATURE_INVALID)
}

/// Clears the bytes at `at` in a copy of a packet, where they are inside it.
/// The callers of signature_verify clear a checksum or a lifetime.
pub fn clear_field(copy: &mut [u8], at: usize, len: usize) {
    if let Some(field) = at.checked_add(len).and_then(|end| copy.get_mut(at..end)) {
        field.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_table_match_the_original() {
        let header = read("signature.h");
        let defines = c_defines(&header);
        let constants = rust_constants(include_str!("signature.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(SIGNATURE_CHECK_VALUES),
            c_table_values(&read("signature.c"), "signature_check_values", &defines)
        );
    }
}
