// Copyright (c) 1998-2006 The TCPDUMP project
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
//
// Original code by Hannes Gredler (hannes@gredler.at)

//! Address family numbers of IANA and of the BSD socket API, after af.h and
//! af.c.

/// The address family numbers of IANA.
pub const AFNUM_INET: u16 = 1;
pub const AFNUM_INET6: u16 = 2;
pub const AFNUM_NSAP: u16 = 3;
pub const AFNUM_HDLC: u16 = 4;
pub const AFNUM_BBN1822: u16 = 5;
pub const AFNUM_802: u16 = 6;
pub const AFNUM_E163: u16 = 7;
pub const AFNUM_E164: u16 = 8;
pub const AFNUM_F69: u16 = 9;
pub const AFNUM_X121: u16 = 10;
pub const AFNUM_IPX: u16 = 11;
pub const AFNUM_ATALK: u16 = 12;
pub const AFNUM_DECNET: u16 = 13;
pub const AFNUM_BANYAN: u16 = 14;
pub const AFNUM_E164NSAP: u16 = 15;
pub const AFNUM_VPLS: u16 = 25;
pub const AFNUM_L2VPN: u16 = 196;

/// The `AF_` values of the BSD systems as they appear in `DLT_NULL` and
/// `DLT_LOOP` headers. IPv6 has a different number on each system.
pub const BSD_AFNUM_INET: u32 = 2;
pub const BSD_AFNUM_NS: u32 = 6;
pub const BSD_AFNUM_ISO: u32 = 7;
pub const BSD_AFNUM_APPLETALK: u32 = 16;
pub const BSD_AFNUM_IPX: u32 = 23;
pub const BSD_AFNUM_INET6_BSD: u32 = 24;
pub const BSD_AFNUM_INET6_FREEBSD: u32 = 28;
pub const BSD_AFNUM_INET6_DARWIN: u32 = 30;

/// af.c, af_values.
pub const AF_VALUES: &[(u16, &str)] = &[
    (0, "Reserved"),
    (AFNUM_INET, "IPv4"),
    (AFNUM_INET6, "IPv6"),
    (AFNUM_NSAP, "NSAP"),
    (AFNUM_HDLC, "HDLC"),
    (AFNUM_BBN1822, "BBN 1822"),
    (AFNUM_802, "802"),
    (AFNUM_E163, "E.163"),
    (AFNUM_E164, "E.164"),
    (AFNUM_F69, "F.69"),
    (AFNUM_X121, "X.121"),
    (AFNUM_IPX, "Novell IPX"),
    (AFNUM_ATALK, "Appletalk"),
    (AFNUM_DECNET, "Decnet IV"),
    (AFNUM_BANYAN, "Banyan Vines"),
    (AFNUM_E164NSAP, "E.164 with NSAP subaddress"),
    (AFNUM_L2VPN, "Layer-2 VPN"),
    (AFNUM_VPLS, "VPLS"),
];

/// af.c, bsd_af_values.
pub const BSD_AF_VALUES: &[(u32, &str)] = &[
    (BSD_AFNUM_INET, "IPv4"),
    (BSD_AFNUM_NS, "NS"),
    (BSD_AFNUM_ISO, "ISO"),
    (BSD_AFNUM_APPLETALK, "Appletalk"),
    (BSD_AFNUM_IPX, "IPX"),
    (BSD_AFNUM_INET6_BSD, "IPv6"),
    (BSD_AFNUM_INET6_FREEBSD, "IPv6"),
    (BSD_AFNUM_INET6_DARWIN, "IPv6"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let (header, source) = (read("af.h"), read("af.c"));
        let defines = c_defines(&header);
        assert_eq!(defines.len(), 25);
        assert_eq!(rust_constants(include_str!("af.rs")), defines);
        let table = |name| c_table_values(&source, name, &defines);
        assert_eq!(values(AF_VALUES), table("af_values"));
        assert_eq!(values(BSD_AF_VALUES), table("bsd_af_values"));
    }
}
