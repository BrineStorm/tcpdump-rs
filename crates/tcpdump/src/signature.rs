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

/// The result of the check of an HMAC-MD5 signature. signature.c,
/// signature_verify. The original checks only with a secret from `-M`,
/// which the port does not take yet, and reports the signature as
/// unchecked without one.
pub fn signature_verify() -> u8 {
    CANT_CHECK_SIGNATURE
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
