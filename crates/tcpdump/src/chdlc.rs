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

//! The Cisco HDLC header, after chdlc.h.

pub const CHDLC_HDRLEN: u32 = 4;
/// The address byte of a unicast frame.
pub const CHDLC_UNICAST: u8 = 0x0f;
/// The address byte of a broadcast frame.
pub const CHDLC_BCAST: u8 = 0x8f;
pub const CHDLC_TYPE_SLARP: u16 = 0x8035;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const CHDLC_TYPE_CDP: u16 = 0x2000;

#[cfg(test)]
mod tests {
    use crate::upstream_test::{c_defines, read, rust_constants};

    #[test]
    fn constants_match_the_original() {
        let header = read("chdlc.h");
        let defines = c_defines(&header);
        let constants = rust_constants(include_str!("chdlc.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }
}
