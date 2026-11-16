// Copyright (C) 2002 WIDE Project.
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
//
// RFC 6275

//! The IPv6 Mobility header, after print-mobility.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ip6addr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_u8};
use crate::ipproto::IPPROTO_NONE;
use crate::netdissect::{Cmp, Invalid, Netdissect, Stop, nd_icheckmsg_u, nd_print};
use crate::print_ip6opts::opt_header;
use crate::util_print::{bittok2str_nosep, nd_print_invalid, nd_print_protocol, tok2str};

// The values below are defines of print-mobility.c, a test compares them.
pub const IP6M_MINLEN: u32 = 8;
pub const IP6M_BINDING_REQUEST: u8 = 0;
pub const IP6M_HOME_TEST_INIT: u8 = 1;
pub const IP6M_CAREOF_TEST_INIT: u8 = 2;
pub const IP6M_HOME_TEST: u8 = 3;
pub const IP6M_CAREOF_TEST: u8 = 4;
pub const IP6M_BINDING_UPDATE: u8 = 5;
pub const IP6M_BINDING_ACK: u8 = 6;
pub const IP6M_BINDING_ERROR: u8 = 7;
pub const IP6MOPT_PAD1: u8 = 0x0;
pub const IP6MOPT_PADN: u8 = 0x1;
pub const IP6MOPT_REFRESH: u8 = 0x2;
pub const IP6MOPT_REFRESH_MINLEN: u32 = 4;
pub const IP6MOPT_ALTCOA: u8 = 0x3;
pub const IP6MOPT_ALTCOA_MINLEN: u32 = 18;
pub const IP6MOPT_NONCEID: u8 = 0x4;
pub const IP6MOPT_NONCEID_MINLEN: u32 = 6;
pub const IP6MOPT_AUTH: u8 = 0x5;
pub const IP6MOPT_AUTH_MINLEN: u32 = 12;

/// print-mobility.c, ip6m_str.
pub const IP6M_STR: &[(u8, &str)] = &[
    (IP6M_BINDING_REQUEST, "BRR"),
    (IP6M_HOME_TEST_INIT, "HoTI"),
    (IP6M_CAREOF_TEST_INIT, "CoTI"),
    (IP6M_HOME_TEST, "HoT"),
    (IP6M_CAREOF_TEST, "CoT"),
    (IP6M_BINDING_UPDATE, "BU"),
    (IP6M_BINDING_ACK, "BA"),
    (IP6M_BINDING_ERROR, "BE"),
];

/// The least length of each message type. print-mobility.c, ip6m_hdrlen.
const IP6M_HDRLEN: [u32; 8] = [
    IP6M_MINLEN,
    IP6M_MINLEN + 8,
    IP6M_MINLEN + 8,
    IP6M_MINLEN + 16,
    IP6M_MINLEN + 16,
    IP6M_MINLEN + 8,
    IP6M_MINLEN + 8,
    IP6M_MINLEN + 16,
];

/// print-mobility.c, ip6m_binding_update_bits.
pub const IP6M_BINDING_UPDATE_BITS: &[(u8, &str)] =
    &[(0x08, "A"), (0x04, "H"), (0x02, "L"), (0x01, "K")];

/// The options of `len` bytes after the message. print-mobility.c,
/// mobility_opt_print.
fn mobility_opt_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> Result<(), Invalid> {
    let mut i = 0;
    while i < len {
        let (opttype, optlen) = opt_header(ndo, bp, i, len)?;
        let at = i as usize;
        let remaining = len - i;
        match opttype {
            IP6MOPT_PAD1 => nd_print!(ndo, "(pad1)")?,
            IP6MOPT_PADN => nd_print!(ndo, "(padn)")?,
            IP6MOPT_REFRESH => {
                nd_print!(ndo, "(refresh: ")?;
                let wanted = IP6MOPT_REFRESH_MINLEN;
                nd_icheckmsg_u(ndo, "remaining length", remaining, Cmp::Lt, wanted)?;
                // Units of 4 seconds.
                nd_print!(ndo, "{})", u32::from(get_be_u16(bp, at + 2)?) << 2)?;
            }
            IP6MOPT_ALTCOA => {
                nd_print!(ndo, "(alt-CoA: ")?;
                let wanted = IP6MOPT_ALTCOA_MINLEN;
                nd_icheckmsg_u(ndo, "remaining length", remaining, Cmp::Lt, wanted)?;
                let addr = get_ip6addr_string(ndo, bp, at + 2)?;
                nd_print!(ndo, "{addr})")?;
            }
            IP6MOPT_NONCEID => {
                nd_print!(ndo, "(ni: ")?;
                let wanted = IP6MOPT_NONCEID_MINLEN;
                nd_icheckmsg_u(ndo, "remaining length", remaining, Cmp::Lt, wanted)?;
                let home = get_be_u16(bp, at + 2)?;
                let care_of = get_be_u16(bp, at + 4)?;
                nd_print!(ndo, "ho=0x{home:04x} co=0x{care_of:04x})")?;
            }
            IP6MOPT_AUTH => {
                nd_print!(ndo, "(auth)")?;
                let wanted = IP6MOPT_AUTH_MINLEN;
                nd_icheckmsg_u(ndo, "remaining length", remaining, Cmp::Lt, wanted)?;
            }
            _ => nd_print!(ndo, "(unknown: type-#{opttype} len={})", optlen - 2)?,
        }
        i += optlen;
    }
    Ok(())
}

/// The two halves of a cookie or a token of 8 bytes at `offset`.
fn halves(bp: &[u8], offset: usize) -> Result<String, Stop> {
    let high = get_be_u32(bp, offset)?;
    let low = get_be_u32(bp, offset + 4)?;
    Ok(format!("{high:08x}:{low:08x}"))
}

/// Prints `mobility: ` with the message and, from `-v` on, its options.
/// Returns the length of the header, or `None` when it is invalid.
/// print-mobility.c, mobility_print.
pub fn mobility_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<Option<u32>, Stop> {
    ndo.protocol = "mobility";
    nd_print_protocol(ndo)?;
    nd_print!(ndo, ": ")?;
    let pproto = get_u8(bp, 0)?;
    if pproto != IPPROTO_NONE {
        nd_print!(ndo, "(payload protocol {pproto} should be {IPPROTO_NONE}) ")?;
    }
    let mhlen = (u32::from(get_u8(bp, 1)?) + 1) << 3;
    let mtype = get_u8(bp, 2)?;
    match tok2str(IP6M_STR, mtype) {
        Some(name) => nd_print!(ndo, "{name}")?,
        None => nd_print!(ndo, "type-#{mtype}")?,
    }
    if let Some(&least) = IP6M_HDRLEN.get(usize::from(mtype))
        && mhlen < least
    {
        nd_print!(ndo, " (header length {mhlen} < {least})")?;
        nd_print_invalid(ndo)?;
        return Ok(None);
    }
    let side = if matches!(mtype, IP6M_HOME_TEST_INIT | IP6M_HOME_TEST) {
        "Home"
    } else {
        "Care-of"
    };
    let min = IP6M_MINLEN as usize;
    // The length of the message before the options. It is not more than
    // the least length of its type, which mhlen reaches.
    let hlen = match mtype {
        IP6M_BINDING_REQUEST => IP6M_MINLEN,
        IP6M_HOME_TEST_INIT | IP6M_CAREOF_TEST_INIT => {
            if ndo.vflag != 0 {
                nd_print!(ndo, " {side} Init Cookie={}", halves(bp, min)?)?;
            }
            IP6M_MINLEN + 8
        }
        IP6M_HOME_TEST | IP6M_CAREOF_TEST => {
            nd_print!(ndo, " nonce id=0x{:x}", get_be_u16(bp, 6)?)?;
            if ndo.vflag != 0 {
                nd_print!(ndo, " {side} Init Cookie={}", halves(bp, min)?)?;
                nd_print!(ndo, " {side} Keygen Token={}", halves(bp, min + 8)?)?;
            }
            IP6M_MINLEN + 16
        }
        IP6M_BINDING_UPDATE => {
            nd_print!(ndo, " seq#={}", get_be_u16(bp, 6)?)?;
            let bits = (get_u8(bp, min)? & 0xf0) >> 4;
            if bits != 0 {
                let names = bittok2str_nosep(IP6M_BINDING_UPDATE_BITS, u32::from(bits))
                    .unwrap_or_else(|| format!("bits-#0x{bits:x}"));
                nd_print!(ndo, " {names}")?;
            }
            // Units of 4 seconds, after 12 reserved bits.
            nd_print!(
                ndo,
                " lifetime={}",
                u32::from(get_be_u16(bp, min + 2)?) << 2
            )?;
            IP6M_MINLEN + 4
        }
        IP6M_BINDING_ACK => {
            nd_print!(ndo, " status={}", get_u8(bp, 6)?)?;
            if get_u8(bp, 7)? & 0x80 != 0 {
                nd_print!(ndo, " K")?;
            }
            nd_print!(ndo, " seq#={}", get_be_u16(bp, min)?)?;
            // Units of 4 seconds.
            nd_print!(
                ndo,
                " lifetime={}",
                u32::from(get_be_u16(bp, min + 2)?) << 2
            )?;
            IP6M_MINLEN + 4
        }
        IP6M_BINDING_ERROR => {
            nd_print!(ndo, " status={}", get_u8(bp, 6)?)?;
            let addr = get_ip6addr_string(ndo, bp, min)?;
            nd_print!(ndo, " homeaddr {addr}")?;
            IP6M_MINLEN + 16
        }
        _ => {
            nd_print!(ndo, " len={}", get_u8(bp, 1)?)?;
            return Ok(Some(mhlen));
        }
    };
    if ndo.vflag != 0 {
        match mobility_opt_print(ndo, after(bp, hlen as usize), mhlen - hlen) {
            Ok(()) => {}
            Err(Invalid::Jump) => {
                nd_print_invalid(ndo)?;
                return Ok(None);
            }
            Err(Invalid::Stop(stop)) => return Err(stop),
        }
    }
    Ok(Some(mhlen))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, eval, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-mobility.c");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_mobility.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(IP6M_STR), "ip6m_str"),
            // The original has a space before the brackets of this table.
            (
                values(IP6M_BINDING_UPDATE_BITS),
                "ip6m_binding_update_bits ",
            ),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
        let (_, body) = source
            .split_once("ip6m_hdrlen[IP6M_MAX + 1] = {")
            .expect("table");
        let lengths: Vec<u64> = body
            .lines()
            .map(str::trim)
            .take_while(|line| !line.starts_with("};"))
            .filter_map(|line| line.split_once(',').map(|(sum, _)| sum))
            .map(|sum| sum.split('+').map(|term| eval(term, &defines)).sum())
            .collect();
        assert_eq!(lengths, IP6M_HDRLEN.map(u64::from));
        assert_eq!(
            defines.get("IP6M_MAX"),
            Some(&(IP6M_HDRLEN.len() as u64 - 1))
        );
    }

    /// The output of mobility_print with -n and the given level of -v, and
    /// its result.
    fn mobility(bp: &[u8], vflag: u32) -> (String, Result<Option<u32>, Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            result = mobility_print(&mut ndo, bp);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// A message of `mtype` with `body` after the first 6 bytes.
    fn message(mtype: u8, body: &[u8]) -> Vec<u8> {
        let len = ((6 + body.len()) / 8 - 1) as u8;
        let mut bp = vec![59, len, mtype, 0, 0, 0];
        bp.extend(body);
        bp
    }

    /// Asserts the output and the result of a message.
    #[track_caller]
    fn check(bp: &[u8], vflag: u32, text: &str, result: Option<u32>) {
        let (printed, printed_result) = mobility(bp, vflag);
        assert_eq!(printed, text);
        assert_eq!(printed_result.expect("printed"), result);
    }

    const ADDR: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    // ipv6_mobility_1.out and ipv6_mobility_1-v.out.
    #[test]
    fn messages() {
        check(&message(0, &[0, 0]), 1, "mobility: BRR", Some(8));
        let cookie = [0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        check(&message(1, &cookie), 0, "mobility: HoTI", Some(16));
        check(
            &message(1, &cookie),
            1,
            "mobility: HoTI Home Init Cookie=01020304:05060708",
            Some(16),
        );
        check(
            &message(2, &cookie),
            1,
            "mobility: CoTI Care-of Init Cookie=01020304:05060708",
            Some(16),
        );
        let mut test = vec![9, 10, 11, 12, 13, 14, 15, 16, 4, 0xd2];
        test.extend([0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        check(
            &message(3, &test),
            0,
            "mobility: HoT nonce id=0x90a",
            Some(24),
        );
        check(
            &message(3, &test),
            1,
            "mobility: HoT nonce id=0x90a Home Init Cookie=0b0c0d0e:0f1004d2 Home Keygen \
             Token=11121314:15161718",
            Some(24),
        );
        check(
            &message(4, &test),
            1,
            "mobility: CoT nonce id=0x90a Care-of Init Cookie=0b0c0d0e:0f1004d2 Care-of Keygen \
             Token=11121314:15161718",
            Some(24),
        );
        let update = [3, 0xe8, 0x80, 0, 0x0e, 0x10, 1, 2, 0, 0];
        check(
            &message(5, &update),
            0,
            "mobility: BU seq#=1000 A lifetime=14400",
            Some(16),
        );
        check(
            &message(5, &update),
            1,
            "mobility: BU seq#=1000 A lifetime=14400(padn)",
            Some(16),
        );
        let mut bits = update;
        bits[2] = 0xf0;
        check(
            &message(5, &bits),
            0,
            "mobility: BU seq#=1000 AHLK lifetime=14400",
            Some(16),
        );
        bits[2] = 0x0f;
        check(
            &message(5, &bits),
            0,
            "mobility: BU seq#=1000 lifetime=14400",
            Some(16),
        );
        let ack = [0, 0x80, 3, 0xe8, 0x0e, 0x10, 2, 2, 7, 8];
        check(
            &message(6, &ack),
            1,
            "mobility: BA status=0 K seq#=1000 lifetime=14400(refresh: 7200)",
            Some(16),
        );
        let mut error = vec![1, 0];
        error.extend(ADDR);
        check(
            &message(7, &error),
            1,
            "mobility: BE status=1 homeaddr 2001:db8::1",
            Some(24),
        );
        check(&message(9, &[0, 0]), 1, "mobility: type-#9 len=0", Some(8));
    }

    #[test]
    fn options() {
        let mut update = vec![3, 0xe8, 0x80, 0, 0x0e, 0x10, 3, 16];
        update.extend(ADDR);
        update.extend([4, 4, 4, 0xd2, 0x16, 0x2e, 1, 2, 0, 0]);
        check(
            &message(5, &update),
            1,
            "mobility: BU seq#=1000 A lifetime=14400(alt-CoA: 2001:db8::1)(ni: ho=0x04d2 \
             co=0x162e)(padn)",
            Some(40),
        );
        let auth = [3, 0xe8, 0, 0, 0, 1, 5, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        check(
            &message(5, &auth),
            1,
            "mobility: BU seq#=1000 lifetime=4(auth)",
            Some(24),
        );
        let unknown = [3, 0xe8, 0, 0, 0, 1, 9, 2, 0, 0];
        check(
            &message(5, &unknown),
            1,
            "mobility: BU seq#=1000 lifetime=4(unknown: type-#9 len=2)",
            Some(16),
        );
    }

    #[test]
    fn bad_messages_are_invalid() {
        let mut bp = message(6, &[0, 0]);
        bp[0] = 0;
        check(
            &bp,
            0,
            "mobility: (payload protocol 0 should be 59) BA (header length 8 < 16) (invalid)",
            None,
        );
        let short_auth = [3, 0xe8, 0, 0, 0, 1, 5, 2, 0, 0];
        check(
            &message(5, &short_auth),
            1,
            "mobility: BU seq#=1000 lifetime=4(auth) [remaining length 4 < 12] (invalid)",
            None,
        );
        let long = [3, 0xe8, 0, 0, 0, 1, 1, 3, 0, 0];
        check(
            &message(5, &long),
            1,
            "mobility: BU seq#=1000 lifetime=4 [remaining length 4 < 5] (invalid)",
            None,
        );
        let short_refresh = [3, 0xe8, 0, 0, 0, 1, 0, 2, 0, 0];
        check(
            &message(5, &short_refresh),
            1,
            "mobility: BU seq#=1000 lifetime=4(pad1)(refresh:  [remaining length 3 < 4] (invalid)",
            None,
        );
    }

    #[test]
    fn cut_messages() {
        // mobility_opt_asan.out, the option is cut after its length.
        let mut bp = message(
            5,
            &[
                0, 0x74, 0x80, 0, 0x0f, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        );
        bp.truncate(14);
        bp[12] = 2;
        bp[13] = 0;
        let (text, result) = mobility(&bp, 1);
        assert_eq!(text, "mobility: BU seq#=116 A lifetime=15872(refresh: ");
        assert!(matches!(result, Err(Stop::Truncated)));
        // ipv6-mobility-header-oobr.out.
        let (text, result) = mobility(&[0x30, 0x30, 6, 0x30, 0x30, 0x30, 0x30], 0);
        assert_eq!(
            text,
            "mobility: (payload protocol 48 should be 59) BA status=48"
        );
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
