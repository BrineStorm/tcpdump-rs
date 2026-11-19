// Copyright (c) 1997 Yen Yen Lim and North Dakota State University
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
//      This product includes software developed by Yen Yen Lim and
//	North Dakota State University
// 4. The name of the author may not be used to endorse or promote products
//    derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
// INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! The SunATM pseudo-header. print-sunatm.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print_atm::{ATM_LANE, ATM_LLC, ATM_UNKNOWN, atm_print};

// The offsets in the header.
/// The direction, 0x80 for transmit and 0x00 for receive.
const DIR_POS: usize = 0;
const VPI_POS: usize = 1;
const VCI_POS: usize = 2;
/// The start of the ATM packet.
const PKT_BEGIN_POS: u32 = 4;

// The protocol types in the low bits of the direction byte.
const PT_LANE: u8 = 0x01;
const PT_LLC: u8 = 0x02;

/// The printer for `DLT_SUNATM`. print-sunatm.c, sunatm_if_print.
pub fn sunatm_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "sunatm";
    if ndo.eflag != 0 {
        let direction = if get_u8(p, DIR_POS)? & 0x80 != 0 {
            "Tx: "
        } else {
            "Rx: "
        };
        nd_print!(ndo, "{direction}")?;
    }
    let traftype = match get_u8(p, DIR_POS)? & 0x0f {
        PT_LANE => ATM_LANE,
        PT_LLC => ATM_LLC,
        _ => ATM_UNKNOWN,
    };
    let vpi = get_u8(p, VPI_POS)?;
    let vci = get_be_u16(p, VCI_POS)?;
    // The lengths are unsigned in the original and wrap around the same.
    let caplen = h.caplen.wrapping_sub(PKT_BEGIN_POS);
    let length = h.len.wrapping_sub(PKT_BEGIN_POS);
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(PKT_BEGIN_POS);
    let p = after(p, PKT_BEGIN_POS as usize);
    atm_print(ndo, vpi.into(), vci.into(), traftype, p, length, caplen)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, module_constants, read};

    fn print(data: &[u8]) -> (String, PrintResult, u32) {
        let mut out = Vec::new();
        let result;
        let hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.eflag = 1;
            let h = PacketHeader {
                caplen: data.len() as u32,
                len: data.len() as u32,
                ..PacketHeader::default()
            };
            result = sunatm_if_print(&mut ndo, &h, data);
            hdr_len = ndo.ll_hdr_len;
        }
        (String::from_utf8(out).expect("text"), result, hdr_len)
    }

    #[test]
    fn constants_match_the_original() {
        let source = read("print-sunatm.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_sunatm.rs"));
        assert_eq!(constants.len(), 6);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
    }

    #[test]
    fn headers() {
        let (text, result, hdr_len) = print(&[0x82, 0, 0, 2, 9]);
        assert!(result.is_ok());
        assert_eq!(
            (text.as_str(), hdr_len),
            ("Tx: VPI:0 VCI:2 broadcast sig: ", 4)
        );
        // The signalling message is cut off, like in the test of the
        // original.
        let (text, result, _) = print(&[0x00, 0, 0, 5]);
        assert_eq!(text, "Rx: VPI:0 VCI:5 ");
        assert!(matches!(result, Err(Stop::Truncated)));
        let (text, result, _) = print(&[0x01, 7, 0]);
        assert_eq!(text, "Rx: ");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
