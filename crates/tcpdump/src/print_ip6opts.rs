// Copyright (C) 1998 WIDE Project.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the project nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.

//! The options of the IPv6 Hop-by-Hop and Destination Options headers,
//! after print-ip6opts.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ip6addr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Cmp, Invalid, Netdissect, Stop, nd_icheckmsg_u, nd_print};
use crate::util_print::{nd_print_invalid, nd_print_protocol_caps};

// The values below are defines of ip6.h, a test compares them.
pub const IP6OPT_PAD1: u8 = 0x00;
pub const IP6OPT_PADN: u8 = 0x01;
pub const IP6OPT_JUMBO: u8 = 0xC2;
pub const IP6OPT_JUMBO_LEN: u32 = 6;
pub const IP6OPT_ROUTER_ALERT: u8 = 0x05;
pub const IP6OPT_RTALERT_LEN: u32 = 4;
pub const IP6OPT_MINLEN: u32 = 2;
pub const IP6OPT_HOME_ADDRESS: u8 = 0xc9;
pub const IP6OPT_HOMEADDR_MINLEN: u32 = 18;

/// The length of the next header and length fields before the options,
/// `sizeof(struct ip6_hbh)` and `sizeof(struct ip6_dest)`.
const IP6_EXT_HDRLEN: u32 = 2;

/// The type and the length of the option at `i`, which ends within `len`.
/// The first part of the loops of the original. The options of the
/// mobility header in print-mobility.c, mobility_opt_print, start the same
/// way with the same values.
pub(crate) fn opt_header(
    ndo: &mut Netdissect,
    bp: &[u8],
    i: u32,
    len: u32,
) -> Result<(u8, u32), Invalid> {
    let opttype = get_u8(bp, i as usize)?;
    let optlen = if opttype == IP6OPT_PAD1 {
        1
    } else {
        nd_icheckmsg_u(ndo, "remaining length", len - i, Cmp::Lt, IP6OPT_MINLEN)?;
        u32::from(get_u8(bp, i as usize + 1)?) + 2
    };
    nd_icheckmsg_u(ndo, "remaining length", len - i, Cmp::Lt, optlen)?;
    tcheck_len_longjmp(bp, i as usize, optlen as usize)?;
    Ok((opttype, optlen))
}

/// The suboptions of a Home Address option. print-ip6opts.c,
/// ip6_sopt_print.
fn ip6_sopt_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> Result<(), Invalid> {
    let mut i = 0;
    while i < len {
        let (opttype, optlen) = opt_header(ndo, bp, i, len)?;
        match opttype {
            IP6OPT_PAD1 => nd_print!(ndo, ", pad1")?,
            IP6OPT_PADN => nd_print!(ndo, ", padn")?,
            _ => nd_print!(
                ndo,
                ", unknown subopt-type 0x{opttype:02x} len={}",
                optlen - 2
            )?,
        }
        i += optlen;
    }
    Ok(())
}

/// What a Hop-by-Hop header tells about a Jumbo Payload option: whether a
/// valid one was found and the payload length, which the option replaces
/// when the IPv6 header has 0 there.
pub struct Jumbo<'a> {
    pub found: &'a mut bool,
    pub payload_len: &'a mut u32,
}

/// The options of `len` bytes. `jumbo` is `None` for destination options,
/// where a Jumbo Payload option is invalid. print-ip6opts.c,
/// ip6_opt_process.
fn ip6_opt_process(
    ndo: &mut Netdissect,
    bp: &[u8],
    len: u32,
    jumbo: Option<Jumbo>,
) -> Result<(), Invalid> {
    if len == 0 {
        return Ok(());
    }
    let mut seen_jumbo = false;
    let mut jumbo = jumbo;
    let mut i = 0;
    while i < len {
        let (opttype, optlen) = opt_header(ndo, bp, i, len)?;
        let at = i as usize;
        match opttype {
            IP6OPT_PAD1 => {
                if ndo.vflag != 0 {
                    nd_print!(ndo, "(pad1)")?;
                }
            }
            IP6OPT_PADN => {
                if ndo.vflag != 0 {
                    nd_print!(ndo, "(padn)")?;
                }
            }
            IP6OPT_ROUTER_ALERT => {
                let message = "(rtalert) remaining length";
                nd_icheckmsg_u(ndo, message, len - i, Cmp::Lt, IP6OPT_RTALERT_LEN)?;
                let wanted = IP6OPT_RTALERT_LEN - 2;
                nd_icheckmsg_u(ndo, "(rtalert) length", optlen - 2, Cmp::Ne, wanted)?;
                if ndo.vflag != 0 {
                    nd_print!(ndo, "(rtalert: 0x{:04x}) ", get_be_u16(bp, at + 2)?)?;
                }
            }
            IP6OPT_JUMBO => {
                let message = "(jumbo) remaining length";
                nd_icheckmsg_u(ndo, message, len - i, Cmp::Lt, IP6OPT_JUMBO_LEN)?;
                let wanted = IP6OPT_JUMBO_LEN - 2;
                nd_icheckmsg_u(ndo, "(jumbo) length", optlen - 2, Cmp::Ne, wanted)?;
                let jumbolen = get_be_u32(bp, at + 2)?;
                let problem = if seen_jumbo {
                    Some("already seen")
                } else {
                    seen_jumbo = true;
                    match &mut jumbo {
                        None => Some("not a hop-by-hop option"),
                        Some(jumbo) if *jumbo.payload_len != 0 => Some("payload len != 0"),
                        Some(_) if jumbolen < 65536 => Some("< 65536"),
                        Some(jumbo) => {
                            *jumbo.found = true;
                            *jumbo.payload_len = jumbolen;
                            None
                        }
                    }
                };
                if ndo.vflag != 0 {
                    match problem {
                        Some(problem) => nd_print!(ndo, "(jumbo: {jumbolen} - {problem}) ")?,
                        None => nd_print!(ndo, "(jumbo: {jumbolen}) ")?,
                    }
                }
            }
            IP6OPT_HOME_ADDRESS => {
                let message = "(homeaddr) remaining length";
                nd_icheckmsg_u(ndo, message, len - i, Cmp::Lt, IP6OPT_HOMEADDR_MINLEN)?;
                let wanted = IP6OPT_HOMEADDR_MINLEN - 2;
                nd_icheckmsg_u(ndo, "(homeaddr) length", optlen - 2, Cmp::Lt, wanted)?;
                if ndo.vflag != 0 {
                    let addr = get_ip6addr_string(ndo, bp, at + 2)?;
                    nd_print!(ndo, "(homeaddr: {addr}")?;
                    if optlen > IP6OPT_HOMEADDR_MINLEN {
                        let sub = after(bp, at + IP6OPT_HOMEADDR_MINLEN as usize);
                        ip6_sopt_print(ndo, sub, optlen - IP6OPT_HOMEADDR_MINLEN)?;
                    }
                    nd_print!(ndo, ")")?;
                }
            }
            _ => {
                if ndo.vflag != 0 {
                    let optlen = optlen - 2;
                    nd_print!(ndo, "(unknown opt-type 0x{opttype:02x} len={optlen})")?;
                }
            }
        }
        i += optlen;
    }
    if ndo.vflag != 0 {
        nd_print!(ndo, " ")?;
    }
    Ok(())
}

/// The length of the header at the start of `bp`, which counts units of
/// 8 bytes after the first 8, checked against the captured data.
fn ext_header_len(bp: &[u8]) -> Result<u32, Stop> {
    let len = (u32::from(get_u8(bp, 1)?) + 1) << 3;
    tcheck_len_longjmp(bp, 0, len as usize)?;
    Ok(len)
}

/// Prints `HBH` with the options. Returns the length of the header, or
/// `None` when it is invalid. print-ip6opts.c, hbhopt_process.
pub fn hbhopt_process(ndo: &mut Netdissect, bp: &[u8], jumbo: Jumbo) -> Result<Option<u32>, Stop> {
    ndo.protocol = "hbh";
    let hbhlen = ext_header_len(bp)?;
    nd_print_protocol_caps(ndo)?;
    nd_print!(ndo, " ")?;
    let options = after(bp, IP6_EXT_HDRLEN as usize);
    match ip6_opt_process(ndo, options, hbhlen - IP6_EXT_HDRLEN, Some(jumbo)) {
        Ok(()) => Ok(Some(hbhlen)),
        Err(Invalid::Jump) => nd_print_invalid(ndo).map(|()| None),
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// Prints `DSTOPT` with the options from `-v` on. Returns the length of
/// the header, or `None` when it is invalid. print-ip6opts.c,
/// dstopt_process.
pub fn dstopt_process(ndo: &mut Netdissect, bp: &[u8]) -> Result<Option<u32>, Stop> {
    ndo.protocol = "dstopt";
    let dstoptlen = ext_header_len(bp)?;
    nd_print_protocol_caps(ndo)?;
    nd_print!(ndo, " ")?;
    if ndo.vflag != 0 {
        // A Jumbo Payload option is valid only among hop-by-hop options.
        let options = after(bp, IP6_EXT_HDRLEN as usize);
        match ip6_opt_process(ndo, options, dstoptlen - IP6_EXT_HDRLEN, None) {
            Ok(()) => {}
            Err(Invalid::Jump) => return nd_print_invalid(ndo).map(|()| None),
            Err(Invalid::Stop(stop)) => return Err(stop),
        }
    }
    Ok(Some(dstoptlen))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, read, rust_constants};

    #[test]
    fn constants_match_the_original() {
        let source = read("ip6.h");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_ip6opts.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }

    /// The output of `print` with -n and the given level of -v, and its
    /// result.
    fn run<T>(
        vflag: u32,
        print: impl FnOnce(&mut Netdissect) -> Result<T, Stop>,
    ) -> (String, Result<T, Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            result = print(&mut ndo);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// A Hop-by-Hop header and what it tells about a Jumbo Payload
    /// option, after a payload length of `payload_len` in the IPv6 header.
    fn hbh(bp: &[u8], vflag: u32, payload_len: u32) -> (String, Option<u32>, bool, u32) {
        let mut found = false;
        let mut payload_len = payload_len;
        let (text, result) = run(vflag, |ndo| {
            let jumbo = Jumbo {
                found: &mut found,
                payload_len: &mut payload_len,
            };
            hbhopt_process(ndo, bp, jumbo)
        });
        (text, result.expect("printed"), found, payload_len)
    }

    #[test]
    fn hop_by_hop_options() {
        // mld v2 report in icmpv6.out, a router alert and padding.
        let bp = [58, 0, 5, 2, 0, 0, 1, 0];
        assert_eq!(hbh(&bp, 0, 56), ("HBH ".into(), Some(8), false, 56));
        assert_eq!(
            hbh(&bp, 1, 56),
            ("HBH (rtalert: 0x0000) (padn) ".into(), Some(8), false, 56)
        );
        // bigtcp-ipv6-hbh.out.
        let bp = [6, 0, 0xc2, 4, 0, 1, 0x38, 0x98];
        assert_eq!(
            hbh(&bp, 1, 0),
            ("HBH (jumbo: 80024)  ".into(), Some(8), true, 80024)
        );
        assert_eq!(hbh(&bp, 0, 0), ("HBH ".into(), Some(8), true, 80024));
        assert_eq!(
            hbh(&bp, 1, 8),
            (
                "HBH (jumbo: 80024 - payload len != 0)  ".into(),
                Some(8),
                false,
                8
            )
        );
        let small = [6, 0, 0xc2, 4, 0, 0, 0xff, 0xff];
        assert_eq!(
            hbh(&small, 1, 0),
            ("HBH (jumbo: 65535 - < 65536)  ".into(), Some(8), false, 0)
        );
        let twice = [6, 1, 0xc2, 4, 0, 1, 0, 0, 0, 0xc2, 4, 0, 1, 0, 1, 0];
        assert_eq!(
            hbh(&twice, 1, 0),
            (
                "HBH (jumbo: 65536) (pad1)(jumbo: 65537 - already seen) (pad1) ".into(),
                Some(16),
                true,
                65536
            )
        );
        let unknown = [6, 0, 0x3e, 2, 0, 0, 0, 0];
        assert_eq!(
            hbh(&unknown, 1, 8),
            (
                "HBH (unknown opt-type 0x3e len=2)(pad1)(pad1) ".into(),
                Some(8),
                false,
                8
            )
        );
    }

    #[test]
    fn bad_hop_by_hop_options_are_invalid() {
        // ipv6hdr-heapoverflow-v.out.
        let bp = [0, 0, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30];
        assert_eq!(hbh(&bp, 1, 8).0, "HBH  [remaining length 6 < 50] (invalid)");
        let bp = [0, 0, 5, 4, 0, 0, 0, 0];
        assert_eq!(hbh(&bp, 1, 8).0, "HBH  [(rtalert) length 4 != 2] (invalid)");
        let bp = [0, 0, 0xc2, 2, 0, 0, 1, 0];
        assert_eq!(hbh(&bp, 1, 0).0, "HBH  [(jumbo) length 2 != 4] (invalid)");
        let bp = [0, 0, 1, 0, 0, 0, 0xc2, 0];
        assert_eq!(
            hbh(&bp, 1, 0).0,
            "HBH (padn)(pad1)(pad1) [(jumbo) remaining length 2 < 6] (invalid)"
        );
        // The checks of the lengths come before the options are printed,
        // without -v too.
        let bp = [0, 0, 0xc9, 4, 0, 0, 0, 0];
        assert_eq!(
            hbh(&bp, 0, 8).0,
            "HBH  [(homeaddr) remaining length 6 < 18] (invalid)"
        );
        // A header longer than the captured data is cut.
        let (text, result) = run(1, |ndo| {
            let (mut found, mut payload_len) = (false, 0);
            let jumbo = Jumbo {
                found: &mut found,
                payload_len: &mut payload_len,
            };
            hbhopt_process(ndo, &[0, 1, 0, 0, 0, 0, 0, 0], jumbo)
        });
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn home_address_options() {
        let addr = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut bp = vec![0, 2, 0, 0, 0xc9, 16];
        bp.extend(addr);
        bp.extend([0, 0]);
        let (text, result) = run(1, |ndo| dstopt_process(ndo, &bp));
        assert_eq!(
            text,
            "DSTOPT (pad1)(pad1)(homeaddr: 2001:db8::1)(pad1)(pad1) "
        );
        assert_eq!(result.expect("printed"), Some(24));
        // Suboptions follow the address.
        let mut bp = vec![0, 3, 0, 0, 0xc9, 22];
        bp.extend(addr);
        bp.extend([0, 1, 0, 0x33, 1, 0, 0, 0, 0, 0]);
        let (text, result) = run(1, |ndo| dstopt_process(ndo, &bp));
        assert_eq!(
            text,
            "DSTOPT (pad1)(pad1)(homeaddr: 2001:db8::1, pad1, padn, unknown subopt-type 0x33 \
             len=1)(pad1)(pad1)(pad1)(pad1) "
        );
        assert_eq!(result.expect("printed"), Some(32));
        bp[26] = 9;
        let (text, result) = run(1, |ndo| dstopt_process(ndo, &bp));
        assert_eq!(
            text,
            "DSTOPT (pad1)(pad1)(homeaddr: 2001:db8::1, pad1, padn [remaining length 3 < 11] \
             (invalid)"
        );
        assert_eq!(result.expect("printed"), None);
    }

    #[test]
    fn destination_options_print_from_v_on() {
        let bp = [58, 0, 0xc2, 4, 0, 1, 0, 0];
        let (text, result) = run(0, |ndo| dstopt_process(ndo, &bp));
        assert_eq!(
            (text.as_str(), result.expect("printed")),
            ("DSTOPT ", Some(8))
        );
        let (text, _) = run(1, |ndo| dstopt_process(ndo, &bp));
        assert_eq!(text, "DSTOPT (jumbo: 65536 - not a hop-by-hop option)  ");
    }
}
