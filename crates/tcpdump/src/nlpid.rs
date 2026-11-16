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

//! The network layer protocol identifiers of ISO 9577, after nlpid.h and
//! nlpid.c.

pub const NLPID_NULLNS: u8 = 0x00;
pub const NLPID_Q933: u8 = 0x08;
pub const NLPID_LMI: u8 = 0x09;
pub const NLPID_SNAP: u8 = 0x80;
pub const NLPID_CLNP: u8 = 0x81;
pub const NLPID_ESIS: u8 = 0x82;
pub const NLPID_ISIS: u8 = 0x83;
pub const NLPID_CONS: u8 = 0x84;
pub const NLPID_IDRP: u8 = 0x85;
pub const NLPID_MFR: u8 = 0xb1;
pub const NLPID_SPB: u8 = 0xc1;
pub const NLPID_IP: u8 = 0xcc;
pub const NLPID_PPP: u8 = 0xcf;
pub const NLPID_X25_ESIS: u8 = 0x8a;
pub const NLPID_IP6: u8 = 0x8e;

/// The names of the identifiers. nlpid.c, nlpid_values.
pub const NLPID_VALUES: &[(u8, &str)] = &[
    (NLPID_NULLNS, "NULL"),
    (NLPID_Q933, "Q.933"),
    (NLPID_LMI, "LMI"),
    (NLPID_SNAP, "SNAP"),
    (NLPID_CLNP, "CLNP"),
    (NLPID_ESIS, "ES-IS"),
    (NLPID_ISIS, "IS-IS"),
    (NLPID_CONS, "CONS"),
    (NLPID_IDRP, "IDRP"),
    (NLPID_SPB, "ISIS_SPB"),
    (NLPID_MFR, "FRF.15"),
    (NLPID_IP, "IPv4"),
    (NLPID_PPP, "PPP"),
    (NLPID_X25_ESIS, "X25 ES-IS"),
    (NLPID_IP6, "IPv6"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_table_match_the_original() {
        let header = read("nlpid.h");
        let defines = c_defines(&header);
        let constants = rust_constants(include_str!("nlpid.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(NLPID_VALUES),
            c_table_values(&read("nlpid.c"), "nlpid_values", &defines)
        );
    }
}
