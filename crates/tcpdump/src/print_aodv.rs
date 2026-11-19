// Copyright (c) 2003 Bruce M. Simpson <bms@spc.org>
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
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//        This product includes software developed by Bruce M. Simpson.
// 4. Neither the name of Bruce M. Simpson nor the names of co-
//    contributors may be used to endorse or promote products derived
//    from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY Bruce M. Simpson AND CONTRIBUTORS
// ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL Bruce M. Simpson OR CONTRIBUTORS
// BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Ad hoc On-Demand Distance Vector routing, RFC 3561. print-aodv.c.
//!
//! A message shorter than its structure prints the mark of a cut and ends
//! there, and the printer of UDP goes on as after a whole message.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::nd_print_trunc;

// The flags of a route request.
const RREQ_JOIN: u8 = 0x80;
const RREQ_REPAIR: u8 = 0x40;
const RREQ_GRAT: u8 = 0x20;
const RREQ_DEST: u8 = 0x10;
const RREQ_UNKNOWN: u8 = 0x08;

// The flags of a route reply.
const RREP_REPAIR: u8 = 0x80;
const RREP_ACK: u8 = 0x40;
const RREP_PREFIX_MASK: u8 = 0x1F;

// The flag of a route error.
const RERR_NODELETE: u8 = 0x80;

// The types of message.
const AODV_RREQ: u8 = 1;
const AODV_RREP: u8 = 2;
const AODV_RERR: u8 = 3;
const AODV_RREP_ACK: u8 = 4;
const AODV_V6_DRAFT_01_RREQ: u8 = 16;
const AODV_V6_DRAFT_01_RREP: u8 = 17;
const AODV_V6_DRAFT_01_RERR: u8 = 18;
const AODV_V6_DRAFT_01_RREP_ACK: u8 = 19;

// The type of the hello extension.
const AODV_EXT_HELLO: u8 = 1;

/// The sizes of struct aodv_ext and struct aodv_hello.
struct Ext;

impl Ext {
    const SIZE: usize = 2;
    const HELLO_SIZE: usize = 6;
}

/// Where the fields of a route request or reply lie, which differs
/// between IPv4, IPv6 and the draft for IPv6. The structures in
/// print-aodv.c.
struct Layout {
    /// The word of the message in the output.
    name: &'static str,
    size: usize,
    ipv6: bool,
    /// The destination address and sequence number.
    da: usize,
    ds: usize,
    /// The originator address, and the sequence number of a request or
    /// the lifetime of a reply.
    oa: usize,
    os: usize,
}

/// struct aodv_rreq.
const RREQ: Layout = Layout {
    name: "rreq",
    size: 24,
    ipv6: false,
    da: 8,
    ds: 12,
    oa: 16,
    os: 20,
};
/// struct aodv_rreq6.
const RREQ6: Layout = Layout {
    name: "v6 rreq",
    size: 48,
    ipv6: true,
    da: 8,
    ds: 24,
    oa: 28,
    os: 44,
};
/// struct aodv_rreq6_draft_01.
const RREQ6_DRAFT_01: Layout = Layout {
    name: "rreq",
    size: 48,
    ipv6: true,
    da: 16,
    ds: 8,
    oa: 32,
    os: 12,
};
/// struct aodv_rrep.
const RREP: Layout = Layout {
    name: "rrep",
    size: 20,
    ipv6: false,
    da: 4,
    ds: 8,
    oa: 12,
    os: 16,
};
/// struct aodv_rrep6.
const RREP6: Layout = Layout {
    name: "rrep",
    size: 44,
    ipv6: true,
    da: 4,
    ds: 20,
    oa: 24,
    os: 40,
};
/// struct aodv_rrep6_draft_01.
const RREP6_DRAFT_01: Layout = Layout {
    name: "rrep",
    size: 44,
    ipv6: true,
    da: 8,
    ds: 4,
    oa: 24,
    os: 40,
};

/// The size of struct aodv_rerr, and of struct rerr_unreach and its IPv6
/// forms after it.
struct Rerr;

impl Rerr {
    const SIZE: usize = 4;
    const UNREACH: usize = 8;
    const UNREACH6: usize = 20;
}

/// The address at `off`, of IPv6 or IPv4.
fn addr_string(ndo: &mut Netdissect, bp: &[u8], off: usize, ipv6: bool) -> Result<String, Stop> {
    if ipv6 {
        Ok(get_ip6addr_string(ndo, bp, off)?)
    } else {
        Ok(get_ipaddr_string(ndo, bp, off)?)
    }
}

/// `text` when `flags` has `flag`.
fn flag(flags: u8, flag: u8, text: &'static str) -> &'static str {
    if flags & flag != 0 { text } else { "" }
}

/// Prints the extension at `ep` with `length` bytes left. print-aodv.c,
/// aodv_extension.
fn aodv_extension(ndo: &mut Netdissect, dat: &[u8], ep: usize, length: u32) -> PrintResult {
    if tcheck_len(dat, ep, Ext::SIZE).is_err() {
        return nd_print_trunc(ndo);
    }
    let ext_type = get_u8(dat, ep)?;
    let ext_length = get_u8(dat, ep + 1)?;
    match ext_type {
        AODV_EXT_HELLO => {
            if tcheck_len(dat, ep, Ext::HELLO_SIZE).is_err() || length < Ext::HELLO_SIZE as u32 {
                return nd_print_trunc(ndo);
            }
            if ext_length < 4 {
                return nd_print!(ndo, "\n\text HELLO - bad length {ext_length}");
            }
            nd_print!(ndo, "\n\text HELLO {} ms", get_be_u32(dat, ep + 2)?)
        }
        _ => nd_print!(ndo, "\n\text {ext_type} {ext_length}"),
    }
}

/// Prints the extension after a request or a reply of `length` bytes
/// when there is room for one.
fn extension_after(ndo: &mut Netdissect, dat: &[u8], layout: &Layout, length: u32) -> PrintResult {
    let rest = length - layout.size as u32;
    if rest >= Ext::SIZE as u32 {
        aodv_extension(ndo, dat, layout.size, rest)?;
    }
    Ok(())
}

/// Prints a route request. print-aodv.c, aodv_rreq, aodv_v6_rreq and
/// aodv_v6_draft_01_rreq.
fn aodv_rreq(ndo: &mut Netdissect, dat: &[u8], length: u32, layout: &Layout) -> PrintResult {
    if tcheck_len(dat, 0, layout.size).is_err() || length < layout.size as u32 {
        return nd_print_trunc(ndo);
    }
    // The original takes the flags from the type byte.
    let flags = get_u8(dat, 0)?;
    let hops = get_u8(dat, 3)?;
    let id = get_be_u32(dat, 4)?;
    let da = addr_string(ndo, dat, layout.da, layout.ipv6)?;
    let ds = get_be_u32(dat, layout.ds)?;
    let oa = addr_string(ndo, dat, layout.oa, layout.ipv6)?;
    let os = get_be_u32(dat, layout.os)?;
    nd_print!(
        ndo,
        " {} {length} {}{}{}{}{}hops {hops} id 0x{id:08x}\n\tdst {da} seq {ds} src {oa} seq {os}",
        layout.name,
        flag(flags, RREQ_JOIN, "[J]"),
        flag(flags, RREQ_REPAIR, "[R]"),
        flag(flags, RREQ_GRAT, "[G]"),
        flag(flags, RREQ_DEST, "[D]"),
        if flags & RREQ_UNKNOWN != 0 {
            "[U] "
        } else {
            " "
        },
    )?;
    extension_after(ndo, dat, layout, length)
}

/// Prints a route reply. print-aodv.c, aodv_rrep, aodv_v6_rrep and
/// aodv_v6_draft_01_rrep.
fn aodv_rrep(ndo: &mut Netdissect, dat: &[u8], length: u32, layout: &Layout) -> PrintResult {
    if tcheck_len(dat, 0, layout.size).is_err() || length < layout.size as u32 {
        return nd_print_trunc(ndo);
    }
    // The original takes the flags from the type byte.
    let flags = get_u8(dat, 0)?;
    let prefix = get_u8(dat, 2)? & RREP_PREFIX_MASK;
    let hops = get_u8(dat, 3)?;
    let da = addr_string(ndo, dat, layout.da, layout.ipv6)?;
    let ds = get_be_u32(dat, layout.ds)?;
    let oa = addr_string(ndo, dat, layout.oa, layout.ipv6)?;
    let life = get_be_u32(dat, layout.os)?;
    nd_print!(
        ndo,
        " {} {length} {}{}prefix {prefix} hops {hops}\n\tdst {da} dseq {ds} src {oa} {life} ms",
        layout.name,
        flag(flags, RREP_REPAIR, "[R]"),
        if flags & RREP_ACK != 0 { "[A] " } else { " " },
    )?;
    extension_after(ndo, dat, layout, length)
}

/// Prints a route error with unreachable destinations of IPv6 or IPv4.
/// print-aodv.c, aodv_rerr, aodv_v6_rerr and aodv_v6_draft_01_rerr.
fn aodv_rerr(ndo: &mut Netdissect, dat: &[u8], length: u32, ipv6: bool) -> PrintResult {
    if tcheck_len(dat, 0, Rerr::SIZE).is_err() || length < Rerr::SIZE as u32 {
        return nd_print_trunc(ndo);
    }
    let flags = get_u8(dat, 1)?;
    let mut dc = get_u8(dat, 3)?;
    nd_print!(
        ndo,
        " rerr {} [items {dc}] [{length}]:",
        flag(flags, RERR_NODELETE, "[D]")
    )?;
    let size = if ipv6 { Rerr::UNREACH6 } else { Rerr::UNREACH };
    let mut dp = Rerr::SIZE;
    let mut i = length - Rerr::SIZE as u32;
    while dc != 0 {
        if tcheck_len(dat, dp, size).is_err() || i < size as u32 {
            return nd_print_trunc(ndo);
        }
        let da = addr_string(ndo, dat, dp, ipv6)?;
        nd_print!(ndo, " {{{da}}}({})", get_be_u32(dat, dp + size - 4)?)?;
        dp += size;
        i -= size as u32;
        dc -= 1;
    }
    Ok(())
}

/// Prints an AODV message of `length` bytes, carried over IPv6 when
/// `is_ip6`. print-aodv.c, aodv_print.
pub fn aodv_print(ndo: &mut Netdissect, dat: &[u8], length: u32, is_ip6: bool) -> PrintResult {
    ndo.protocol = "aodv";
    let msg_type = get_u8(dat, 0)?;
    nd_print!(ndo, " aodv")?;
    match msg_type {
        AODV_RREQ => aodv_rreq(ndo, dat, length, if is_ip6 { &RREQ6 } else { &RREQ }),
        AODV_RREP => aodv_rrep(ndo, dat, length, if is_ip6 { &RREP6 } else { &RREP }),
        AODV_RERR => aodv_rerr(ndo, dat, length, is_ip6),
        AODV_RREP_ACK | AODV_V6_DRAFT_01_RREP_ACK => nd_print!(ndo, " rrep-ack {length}"),
        AODV_V6_DRAFT_01_RREQ => aodv_rreq(ndo, dat, length, &RREQ6_DRAFT_01),
        AODV_V6_DRAFT_01_RREP => aodv_rrep(ndo, dat, length, &RREP6_DRAFT_01),
        AODV_V6_DRAFT_01_RERR => aodv_rerr(ndo, dat, length, true),
        _ => nd_print!(ndo, " type {msg_type} {length}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_struct_size, module_constants, read};

    fn print(data: &[u8], length: u32, is_ip6: bool) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            aodv_print(&mut ndo, data, length, is_ip6).expect("printed");
        }
        String::from_utf8(out).expect("text")
    }

    /// Prints `data` as a message of its own length.
    fn whole(data: &[u8], is_ip6: bool) -> String {
        print(data, u32::try_from(data.len()).expect("length"), is_ip6)
    }

    #[test]
    fn constants_and_structures_match_the_original() {
        let source = read("print-aodv.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_aodv.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 18);
        let sizes = [
            ("aodv_rreq", RREQ.size),
            ("aodv_rreq6", RREQ6.size),
            ("aodv_rreq6_draft_01", RREQ6_DRAFT_01.size),
            ("aodv_rrep", RREP.size),
            ("aodv_rrep6", RREP6.size),
            ("aodv_rrep6_draft_01", RREP6_DRAFT_01.size),
            ("aodv_rerr", Rerr::SIZE),
            ("rerr_unreach", Rerr::UNREACH),
            ("rerr_unreach6", Rerr::UNREACH6),
            ("rerr_unreach6_draft_01", Rerr::UNREACH6),
            ("aodv_ext", Ext::SIZE),
        ];
        for (name, size) in sizes {
            assert_eq!(c_struct_size(&source, name) as usize, size, "{name}");
        }
    }

    #[test]
    fn a_request_takes_the_flags_from_the_type_byte() {
        // The type 1 has none of the flags, the flags byte is ignored.
        let mut data = vec![1, 0xf8, 0, 2, 0, 0, 0, 7];
        data.extend_from_slice(&[10, 0, 0, 1, 0, 0, 0, 5, 10, 0, 0, 2, 0, 0, 0, 6]);
        assert_eq!(
            whole(&data, false),
            " aodv rreq 24  hops 2 id 0x00000007\n\tdst 10.0.0.1 seq 5 src 10.0.0.2 seq 6"
        );
        // A hello extension after it.
        data.extend_from_slice(&[1, 4, 0, 0, 3, 0xe8]);
        assert!(whole(&data, false).ends_with("seq 6\n\text HELLO 1000 ms"));
        // A short extension prints the mark of a cut.
        let mut short = data.clone();
        short.truncate(28);
        assert!(whole(&short, false).ends_with("seq 6 [|aodv]"));
    }

    #[test]
    fn a_reply_over_ipv6_and_a_short_one() {
        // The type 2 with a prefix of 3 bits and 4 hops.
        let mut data = vec![2, 0, 0xe3, 4];
        data.extend_from_slice(&[0xfe, 0x80]);
        data.extend_from_slice(&[0; 13]);
        data.push(1);
        data.extend_from_slice(&[0, 0, 0, 9]);
        data.extend_from_slice(&[0xfe, 0x80]);
        data.extend_from_slice(&[0; 13]);
        data.push(2);
        data.extend_from_slice(&[0, 0, 0x0b, 0xb8]);
        assert_eq!(
            whole(&data, true),
            " aodv rrep 44  prefix 3 hops 4\n\tdst fe80::1 dseq 9 src fe80::2 3000 ms"
        );
        assert_eq!(print(&data, 43, true), " aodv [|aodv]");
    }

    #[test]
    fn an_error_lists_destinations_until_the_data_ends() {
        let mut data = vec![3, 0x80, 0, 2, 10, 0, 0, 1, 0, 0, 0, 5];
        assert_eq!(
            whole(&data, false),
            " aodv rerr [D] [items 2] [12]: {10.0.0.1}(5) [|aodv]"
        );
        data.extend_from_slice(&[10, 0, 0, 2, 0, 0, 0, 6]);
        assert_eq!(
            whole(&data, false),
            " aodv rerr [D] [items 2] [20]: {10.0.0.1}(5) {10.0.0.2}(6)"
        );
    }

    #[test]
    fn acks_and_unknown_types_print_the_length() {
        assert_eq!(whole(&[19, 0], true), " aodv rrep-ack 2");
        assert_eq!(whole(&[9, 0, 0], false), " aodv type 9 3");
    }
}
