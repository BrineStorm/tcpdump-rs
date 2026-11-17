// Copyright (c) 2015, bugyo
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
// ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
// ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! The Network Service Header, RFC 8300. print-nsh.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print_ether::ether_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::util_print::{bittok2str_nosep, nd_print_invalid, tok2str};

const NSH_FLAGS: &[(u8, &str)] = &[(0x2, "O")];

const NSH_BASE_HDR_LEN: u32 = 4;
const NSH_SERVICE_PATH_HDR_LEN: u32 = 4;
const NSH_HDR_WORD_SIZE: u32 = 4;

const MD_RSV: u8 = 0x00;
const MD_TYPE1: u8 = 0x01;
const MD_TYPE2: u8 = 0x02;
const MD_EXP: u8 = 0x0F;

const MD_STR: &[(u8, &str)] = &[
    (MD_RSV, "reserved"),
    (MD_TYPE1, "1"),
    (MD_TYPE2, "2"),
    (MD_EXP, "experimental"),
];

const NP_IPV4: u8 = 0x01;
const NP_IPV6: u8 = 0x02;
const NP_ETH: u8 = 0x03;
const NP_NSH: u8 = 0x04;
const NP_MPLS: u8 = 0x05;
const NP_EXP1: u8 = 0xFE;
const NP_EXP2: u8 = 0xFF;

const NP_STR: &[(u8, &str)] = &[
    (NP_IPV4, "IPv4"),
    (NP_IPV6, "IPv6"),
    (NP_ETH, "Ethernet"),
    (NP_NSH, "NSH"),
    (NP_MPLS, "MPLS"),
    (NP_EXP1, "Experiment 1"),
    (NP_EXP2, "Experiment 2"),
];

/// The name of `value` in `table`, or the fallback of the original.
fn name_or_hex(table: &[(u8, &'static str)], value: u8) -> String {
    tok2str(table, value).map_or_else(|| format!("unknown (0x{value:02x})"), str::to_owned)
}

/// Prints an NSH packet of `len` bytes, its headers and the packet after
/// them. print-nsh.c, nsh_print.
pub fn nsh_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "nsh";
    let fixed = NSH_BASE_HDR_LEN + NSH_SERVICE_PATH_HDR_LEN;
    if len < fixed {
        nd_print!(ndo, " (packet length {len} < {fixed})")?;
        return nd_print_invalid(ndo);
    }

    // The fields of the base header, after NSH_VER and the macros after it.
    let basehdr = get_be_u32(bp, 0)?;
    let ver = (basehdr & 0xc000_0000) >> 30;
    let flags = (basehdr & 0x3000_0000) >> 28;
    let ttl = (basehdr & 0x0fc0_0000) >> 22;
    let length = (basehdr & 0x003f_0000) >> 16;
    let md_type = ((basehdr & 0x0000_0f00) >> 8) as u8;
    let next_protocol = (basehdr & 0x0000_00ff) as u8;

    nd_print!(ndo, "NSH, ")?;
    if ndo.vflag > 1 {
        nd_print!(ndo, "ver {ver}, ")?;
    }
    if ver != 0 {
        return Ok(());
    }
    let names = bittok2str_nosep(NSH_FLAGS, flags);
    nd_print!(ndo, "flags [{}], ", names.as_deref().unwrap_or("none"))?;
    if ndo.vflag > 2 {
        nd_print!(ndo, "TTL {ttl}, ")?;
        nd_print!(ndo, "length {length}, ")?;
        nd_print!(ndo, "md type {}, ", name_or_hex(MD_STR, md_type))?;
    }
    if ndo.vflag > 1 {
        let name = name_or_hex(NP_STR, next_protocol);
        nd_print!(ndo, "next-protocol {name}, ")?;
    }

    // The length counts words of all the headers.
    if len < length * NSH_HDR_WORD_SIZE {
        nd_print!(ndo, " (too many headers for packet length {len})")?;
        return nd_print_invalid(ndo);
    }

    nd_print!(ndo, "service-path-id 0x{:06x}, ", get_be_u24(bp, 4)?)?;
    nd_print!(ndo, "service-index 0x{:x}", get_u8(bp, 7)?)?;
    let mut off = fixed as usize;

    // The base and service path headers make two words.
    if length < 2 {
        nd_print!(ndo, " (less than two headers)")?;
        return nd_print_invalid(ndo);
    }

    // Prints or skips the context headers of `length - 2` words.
    let mut past_headers = false;
    if ndo.vflag > 2 {
        if md_type == MD_TYPE1 {
            if length != 6 {
                nd_print!(ndo, " (length for the MD type)")?;
                return nd_print_invalid(ndo);
            }
            for n in 0..length - 2 {
                let context = get_be_u32(bp, off)?;
                nd_print!(ndo, "\n        Context[{n:02}]: 0x{context:08x}")?;
                off += NSH_HDR_WORD_SIZE as usize;
            }
            past_headers = true;
        } else if md_type == MD_TYPE2 {
            let mut n = 0;
            while n < length - 2 {
                let tlv_class = get_be_u16(bp, off)?;
                let tlv_type = get_u8(bp, off + 2)?;
                let tlv_len = get_u8(bp, off + 3)? & 0x7f;
                off += 4;
                // roundup2 to a whole word.
                let tlv_len_padded = (tlv_len + 3) & !3;
                nd_print!(
                    ndo,
                    "\n        TLV Class {tlv_class}, Type {tlv_type}, Len {tlv_len}"
                )?;
                n += 1;
                let words = u32::from(tlv_len_padded) / NSH_HDR_WORD_SIZE;
                if length - 2 < n + words {
                    nd_print!(ndo, " (length too big)")?;
                    return nd_print_invalid(ndo);
                }
                if tlv_len != 0 {
                    nd_print!(ndo, "\n            Value: ")?;
                    let mut sep = "0x";
                    for _ in 0..tlv_len {
                        nd_print!(ndo, "{sep}{:02x}", get_u8(bp, off)?)?;
                        off += 1;
                        sep = ":";
                    }
                    // The padding of the value.
                    let padding = usize::from(tlv_len_padded - tlv_len);
                    tcheck_len(bp, off, padding)?;
                    off += padding;
                    n += words;
                }
            }
            past_headers = true;
        }
    }
    if !past_headers {
        let skip = ((length - 2) * NSH_HDR_WORD_SIZE) as usize;
        tcheck_len(bp, off, skip)?;
        off += skip;
    }
    nd_print!(ndo, "{}", if ndo.vflag != 0 { "\n    " } else { ": " })?;

    let next_len = len - length * NSH_HDR_WORD_SIZE;
    let bp = after(bp, off);
    match next_protocol {
        NP_IPV4 => ip_print(ndo, bp, next_len),
        NP_IPV6 => ip6_print(ndo, bp, next_len),
        NP_ETH => {
            let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
            ether_print(ndo, bp, next_len, caplen).map(|_| ())
        }
        _ => nd_print!(ndo, "ERROR: unknown-next-protocol"),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as an NSH packet of `len` bytes at verbosity `vflag`,
    /// with the truncation marker that the caller of the original adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = nsh_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        run(data, data.len() as u32, vflag)
    }

    /// A packet with the base header `basehdr`, service path 0x123456 and
    /// index 0xff, and the words `context` after them.
    fn packet(basehdr: u32, context: &[u32]) -> Vec<u8> {
        let mut p = basehdr.to_be_bytes().to_vec();
        p.extend_from_slice(&[0x12, 0x34, 0x56, 0xff]);
        for word in context {
            p.extend_from_slice(&word.to_be_bytes());
        }
        p
    }

    /// Flag O, TTL 63, six words of headers, MD type 1 and an unknown next
    /// protocol.
    const TYPE1: u32 = 0x2fc6_0110;

    /// MD type 2 with five words of headers, a TTL of 0 and the next
    /// protocol Experiment 1.
    const TYPE2: u32 = 0x0005_02fe;

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-nsh.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_nsh.rs"));
        assert_eq!(constants.len(), 14);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(NSH_FLAGS),
            c_table_values(&source, "nsh_flags", &defines)
        );
        assert_eq!(values(MD_STR), c_table_values(&source, "md_str", &defines));
        assert_eq!(values(NP_STR), c_table_values(&source, "np_str", &defines));
    }

    #[test]
    fn verbosity_picks_the_fields() {
        let p = packet(TYPE1, &[1, 2, 3, 0xdead_beef]);
        let path = "service-path-id 0x123456, service-index 0xff";
        assert_eq!(
            print(&p, 0),
            format!("NSH, flags [O], {path}: ERROR: unknown-next-protocol")
        );
        assert_eq!(
            print(&p, 2),
            format!(
                "NSH, ver 0, flags [O], next-protocol unknown (0x10), {path}\
                 \n    ERROR: unknown-next-protocol"
            )
        );
        assert_eq!(
            print(&p, 3),
            format!(
                "NSH, ver 0, flags [O], TTL 63, length 6, md type 1, \
                 next-protocol unknown (0x10), {path}\
                 \n        Context[00]: 0x00000001\n        Context[01]: 0x00000002\
                 \n        Context[02]: 0x00000003\n        Context[03]: 0xdeadbeef\
                 \n    ERROR: unknown-next-protocol"
            )
        );
        // Other versions stop after the version.
        assert_eq!(print(&packet(0x4000_0000, &[]), 2), "NSH, ver 1, ");
        assert_eq!(print(&packet(0xc000_0000, &[]), 1), "NSH, ");
    }

    #[test]
    fn md_type_2_has_tlvs() {
        // A value of one byte padded to a word, then a TLV without a value
        // and the top bit of its length set.
        let p = packet(TYPE2, &[0x0001_0201, 0x1200_0000, 0x0102_0380]);
        assert_eq!(
            print(&p, 3),
            "NSH, ver 0, flags [none], TTL 0, length 5, md type 2, \
             next-protocol Experiment 1, service-path-id 0x123456, service-index 0xff\
             \n        TLV Class 1, Type 2, Len 1\n            Value: 0x12\
             \n        TLV Class 258, Type 3, Len 0\n    ERROR: unknown-next-protocol"
        );
        // A value longer than the headers.
        let long = packet(0x0003_0200, &[0x0001_0205]);
        assert_eq!(
            print(&long, 3),
            "NSH, ver 0, flags [none], TTL 0, length 3, md type 2, \
             next-protocol unknown (0x00), service-path-id 0x123456, service-index 0xff\
             \n        TLV Class 1, Type 2, Len 5 (length too big) (invalid)"
        );
        // The other MD types are skipped.
        for (md, name) in [(0, "reserved"), (3, "unknown (0x03)"), (15, "experimental")] {
            let p = packet(0x0003_0000 | md << 8, &[7]);
            let out = print(&p, 3);
            assert!(out.contains(&format!(", md type {name}, ")), "{out}");
            assert!(
                out.ends_with("0xff\n    ERROR: unknown-next-protocol"),
                "{out}"
            );
        }
    }

    #[test]
    fn damaged_headers_are_invalid() {
        assert_eq!(print(&[0; 7], 3), " (packet length 7 < 8) (invalid)");
        let six = packet(0x0006_0000, &[]);
        assert_eq!(
            print(&six, 0),
            "NSH, flags [none],  (too many headers for packet length 8) (invalid)"
        );
        assert_eq!(
            print(&packet(0x0001_0000, &[]), 0),
            "NSH, flags [none], service-path-id 0x123456, service-index 0xff \
             (less than two headers) (invalid)"
        );
        assert!(
            print(&packet(0x0005_0100, &[0, 0, 0]), 3)
                .ends_with("0xff (length for the MD type) (invalid)")
        );
        // At lower verbosity the context headers are skipped.
        assert!(
            print(&packet(0x0005_0100, &[0, 0, 0]), 2)
                .ends_with("0xff\n    ERROR: unknown-next-protocol")
        );
    }

    #[test]
    fn short_captures_are_cut() {
        let p = packet(TYPE1, &[1, 2, 3, 4]);
        let len = p.len() as u32;
        assert_eq!(run(&p[..3], len, 0), " [|nsh]");
        assert_eq!(run(&p[..6], len, 0), "NSH, flags [O],  [|nsh]");
        assert_eq!(
            run(&p[..20], len, 0),
            "NSH, flags [O], service-path-id 0x123456, service-index 0xff [|nsh]"
        );
        assert!(run(&p[..15], len, 3).ends_with("\n        Context[00]: 0x00000001 [|nsh]"));
        let t = packet(TYPE2, &[0x0001_0201, 0x1200_0000, 0x0102_0380]);
        let len = t.len() as u32;
        assert!(run(&t[..11], len, 3).ends_with("0xff [|nsh]"));
        assert!(run(&t[..12], len, 3).ends_with("Len 1\n            Value:  [|nsh]"));
        assert!(run(&t[..13], len, 3).ends_with("Value: 0x12 [|nsh]"));
        assert!(run(&t[..19], len, 3).ends_with("Value: 0x12 [|nsh]"));
    }
}
