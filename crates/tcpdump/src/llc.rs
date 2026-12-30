// Copyright (c) 1993, 1994, 1997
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
// Definitions for information in the LLC header.

//! The fields of the LLC header, after llc.h.
//! maint/defines.py writes the constants.

pub const LLC_U_FMT: u16 = 3;
pub const LLC_GSAP: u8 = 1;
pub const LLC_IG: u8 = 1;
pub const LLC_S_FMT: u16 = 1;
pub const LLC_U_POLL: u16 = 0x10;
pub const LLC_IS_POLL: u16 = 0x0100;
pub const LLC_XID_FI: u16 = 0x81;
pub const LLC_UI: u16 = 0x03;
pub const LLC_UA: u16 = 0x63;
pub const LLC_DISC: u16 = 0x43;
pub const LLC_DM: u16 = 0x0f;
pub const LLC_SABME: u16 = 0x6f;
pub const LLC_TEST: u16 = 0xe3;
pub const LLC_XID: u16 = 0xaf;
pub const LLC_FRMR: u16 = 0x87;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const LLC_RR: u16 = 0x0001;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const LLC_RNR: u16 = 0x0005;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const LLC_REJ: u16 = 0x0009;
pub const LLCSAP_NULL: u8 = 0x00;
pub const LLCSAP_GLOBAL: u8 = 0xff;
pub const LLCSAP_8021B_I: u8 = 0x02;
pub const LLCSAP_8021B_G: u8 = 0x03;
pub const LLCSAP_SNA: u8 = 0x04;
pub const LLCSAP_IP: u8 = 0x06;
pub const LLCSAP_PROWAYNM: u8 = 0x0e;
pub const LLCSAP_8021D: u8 = 0x42;
pub const LLCSAP_RS511: u8 = 0x4e;
pub const LLCSAP_ISO8208: u8 = 0x7e;
pub const LLCSAP_PROWAY: u8 = 0x8e;
pub const LLCSAP_SNAP: u8 = 0xaa;
pub const LLCSAP_IPX: u8 = 0xe0;
pub const LLCSAP_NETBEUI: u8 = 0xf0;
pub const LLCSAP_ISONS: u8 = 0xfe;
pub const PID_CISCO_CDP: u16 = 0x2000;
pub const PID_CISCO_VTP: u16 = 0x2003;
pub const PID_CISCO_DTP: u16 = 0x2004;
pub const PID_CISCO_UDLD: u16 = 0x0111;
pub const PID_CISCO_PVST: u16 = 0x010b;
pub const PID_CISCO_VLANBRIDGE: u16 = 0x010c;
pub const PID_RFC2684_ETH_FCS: u16 = 0x0001;
pub const PID_RFC2684_ETH_NOFCS: u16 = 0x0007;
pub const PID_RFC2684_802_4_FCS: u16 = 0x0002;
pub const PID_RFC2684_802_4_NOFCS: u16 = 0x0008;
pub const PID_RFC2684_802_5_FCS: u16 = 0x0003;
pub const PID_RFC2684_802_5_NOFCS: u16 = 0x0009;
pub const PID_RFC2684_FDDI_FCS: u16 = 0x0004;
pub const PID_RFC2684_FDDI_NOFCS: u16 = 0x000a;
pub const PID_RFC2684_802_6_FCS: u16 = 0x0005;
pub const PID_RFC2684_802_6_NOFCS: u16 = 0x000b;
pub const PID_RFC2684_BPDU: u16 = 0x000e;

#[cfg(test)]
mod tests {
    use crate::upstream_test::{c_defines, read, rust_constants};

    #[test]
    fn constants_match_the_header_of_the_original() {
        let header = read("llc.h");
        let expected = c_defines(&header);
        assert_eq!(expected.len(), 50);
        assert_eq!(rust_constants(include_str!("llc.rs")), expected);
    }
}
