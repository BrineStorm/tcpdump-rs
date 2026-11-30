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

//! The Generic Protocol Extension for VXLAN, draft-ietf-nvo3-vxlan-gpe-10.
//! print-vxlan-gpe.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u24, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print_ether::ether_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_nsh::nsh_print;
use crate::util_print::{bittok2str_nosep, nd_print_invalid};

const VXLAN_GPE_FLAGS: &[(u8, &str)] = &[(0x08, "I"), (0x04, "P"), (0x02, "B"), (0x01, "O")];

const VXLAN_GPE_HDR_LEN: u32 = 8;

/// Prints a VXLAN GPE header of 8 bytes and the packet after it.
/// print-vxlan-gpe.c, vxlan_gpe_print.
pub fn vxlan_gpe_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "vxlan_gpe";
    nd_print!(ndo, "VXLAN-GPE, ")?;
    if len < VXLAN_GPE_HDR_LEN {
        nd_print!(ndo, " (len {len} < {VXLAN_GPE_HDR_LEN})")?;
        return nd_print_invalid(ndo);
    }
    let flags = get_u8(bp, 0)?;
    let names = bittok2str_nosep(VXLAN_GPE_FLAGS, flags.into());
    nd_print!(ndo, "flags [{}], ", names.as_deref().unwrap_or("none"))?;
    // Two reserved bytes, and one after the VNI.
    let next_protocol = get_u8(bp, 3)?;
    let vni = get_be_u24(bp, 4)?;
    tcheck_len_longjmp(bp, 7, 1)?;
    let bp = after(bp, VXLAN_GPE_HDR_LEN as usize);
    let len = len - VXLAN_GPE_HDR_LEN;

    nd_print!(ndo, "vni {vni}")?;
    nd_print!(ndo, "{}", if ndo.vflag != 0 { "\n    " } else { ": " })?;
    match next_protocol {
        0x1 => ip_print(ndo, bp, len),
        0x2 => ip6_print(ndo, bp, len),
        0x3 => {
            let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
            ether_print(ndo, bp, len, caplen).map(|_| ())
        }
        0x4 => nsh_print(ndo, bp, len),
        _ => {
            nd_print!(ndo, "ERROR: unknown-next-protocol")?;
            nd_print_invalid(ndo)
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as a VXLAN GPE packet of `len` bytes at verbosity
    /// `vflag`, with the truncation marker that the caller of the original
    /// adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = vxlan_gpe_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        run(data, data.len() as u32, vflag)
    }

    #[test]
    fn constants_and_flags_match_the_original() {
        let source = read("print-vxlan-gpe.c");
        let defines = c_constants(&[&source]);
        assert_eq!(
            defines.get("VXLAN_GPE_HDR_LEN"),
            Some(&u64::from(VXLAN_GPE_HDR_LEN))
        );
        assert_eq!(
            values(VXLAN_GPE_FLAGS),
            c_table_values(&source, "vxlan_gpe_flags", &defines)
        );
    }

    #[test]
    fn the_header_comes_before_the_next_protocol() {
        // An NSH header of version 1 stops after its version.
        let nsh = [0x0c, 0, 0, 4, 0, 0, 1, 0, 0x40, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            print(&nsh, 2),
            "VXLAN-GPE, flags [IP], vni 1\n    NSH, ver 1, "
        );
        assert_eq!(print(&nsh, 0), "VXLAN-GPE, flags [IP], vni 1: NSH, ");
        let mut other = nsh;
        other[0] = 0xf0;
        other[3] = 5;
        assert_eq!(
            print(&other, 0),
            "VXLAN-GPE, flags [none], vni 1: ERROR: unknown-next-protocol (invalid)"
        );
        other[0] = 0x0f;
        other[3] = 4;
        assert_eq!(
            print(&other[..8], 0),
            "VXLAN-GPE, flags [IPBO], vni 1:  (packet length 0 < 8) (invalid)"
        );
    }

    #[test]
    fn short_packets_are_invalid_or_cut() {
        assert_eq!(print(&[0; 7], 0), "VXLAN-GPE,  (len 7 < 8) (invalid)");
        let header = [0x08, 0, 0, 4, 0xff, 0xff, 0xfe, 0];
        assert_eq!(run(&[], 8, 0), "VXLAN-GPE,  [|vxlan_gpe]");
        assert_eq!(
            run(&header[..1], 8, 0),
            "VXLAN-GPE, flags [I],  [|vxlan_gpe]"
        );
        assert_eq!(
            run(&header[..7], 8, 0),
            "VXLAN-GPE, flags [I],  [|vxlan_gpe]"
        );
        assert_eq!(
            run(&header, 8, 0),
            "VXLAN-GPE, flags [I], vni 16777214:  (packet length 0 < 8) (invalid)"
        );
    }
}
