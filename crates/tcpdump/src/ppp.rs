// Point to Point Protocol (PPP) RFC1331
//
// Copyright 1989 by Carnegie Mellon.
//
// Permission to use, copy, modify, and distribute this program for any
// purpose and without fee is hereby granted, provided that this copyright
// and permission notice appear on all copies and supporting documentation,
// the name of Carnegie Mellon not be used in advertising or publicity
// pertaining to distribution of the program without specific prior
// permission, and notice be given in supporting documentation that copying
// and distribution is by permission of Carnegie Mellon and Stanford
// University.  Carnegie Mellon makes no representations about the
// suitability of this software for any purpose.  It is provided "as is"
// without express or implied warranty.

//! The PPP header and protocol numbers, after ppp.h.

/// The length of the PPP header.
pub const PPP_HDRLEN: u32 = 4;

/// The address byte.
pub const PPP_ADDRESS: u8 = 0xff;
/// The control byte.
pub const PPP_CONTROL: u8 = 0x03;

/// The first byte of an inbound frame of `DLT_PPP_PPPD`.
pub const PPP_PPPD_IN: u8 = 0x00;
/// The first byte of an outbound frame of `DLT_PPP_PPPD`.
pub const PPP_PPPD_OUT: u8 = 0x01;

pub const PPP_IP: u16 = 0x0021;
pub const PPP_OSI: u16 = 0x0023;
pub const PPP_NS: u16 = 0x0025;
pub const PPP_DECNET: u16 = 0x0027;
pub const PPP_APPLE: u16 = 0x0029;
pub const PPP_IPX: u16 = 0x002b;
pub const PPP_VJC: u16 = 0x002d;
pub const PPP_VJNC: u16 = 0x002f;
pub const PPP_BRPDU: u16 = 0x0031;
pub const PPP_STII: u16 = 0x0033;
pub const PPP_VINES: u16 = 0x0035;
pub const PPP_ML: u16 = 0x003d;
pub const PPP_IPV6: u16 = 0x0057;
pub const PPP_COMP: u16 = 0x00fd;

pub const PPP_HELLO: u16 = 0x0201;
pub const PPP_LUXCOM: u16 = 0x0231;
pub const PPP_SNS: u16 = 0x0233;
pub const PPP_MPLS_UCAST: u16 = 0x0281;
pub const PPP_MPLS_MCAST: u16 = 0x0283;

pub const PPP_IPCP: u16 = 0x8021;
pub const PPP_OSICP: u16 = 0x8023;
pub const PPP_NSCP: u16 = 0x8025;
pub const PPP_DECNETCP: u16 = 0x8027;
pub const PPP_APPLECP: u16 = 0x8029;
pub const PPP_IPXCP: u16 = 0x802b;
pub const PPP_STIICP: u16 = 0x8033;
pub const PPP_VINESCP: u16 = 0x8035;
pub const PPP_IPV6CP: u16 = 0x8057;
pub const PPP_CCP: u16 = 0x80fd;
pub const PPP_MPLSCP: u16 = 0x8281;

pub const PPP_LCP: u16 = 0xc021;
pub const PPP_PAP: u16 = 0xc023;
pub const PPP_LQM: u16 = 0xc025;
pub const PPP_SPAP: u16 = 0xc027;
pub const PPP_CHAP: u16 = 0xc223;
pub const PPP_BACP: u16 = 0xc02b;
pub const PPP_BAP: u16 = 0xc02d;
pub const PPP_MPCP: u16 = 0xc03d;
pub const PPP_SPAP_OLD: u16 = 0xc123;
pub const PPP_EAP: u16 = 0xc227;

#[cfg(test)]
mod tests {
    use crate::upstream_test::{c_defines, read, rust_constants};

    #[test]
    fn constants_match_the_original() {
        let header = read("ppp.h");
        let defines = c_defines(&header);
        let constants = rust_constants(include_str!("ppp.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }
}
