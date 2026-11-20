//	$NetBSD: print-ah.c,v 1.4 1996/05/20 00:41:16 fvdl Exp $
//
// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994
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
// Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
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

//! The Encapsulated Security Payload of RFC 1827 and RFC 2406. print-esp.c.
//!
//! The original decrypts the payload when it is built with libcrypto. The
//! port prints the header like a build without it.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_be_u32;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::nd_print_trunc;

/// struct newesp, the SPI and the sequence number before the payload.
struct NewEsp;

impl NewEsp {
    const SPI: usize = 0;
    const SEQ: usize = 4;
    const SIZE: usize = 8;
}

/// Prints the header of an ESP packet. print-esp.c, esp_print.
pub fn esp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "esp";
    // The original wants at least one byte of the captured data after the
    // header.
    if bp.len() <= NewEsp::SIZE {
        return nd_print_trunc(ndo);
    }
    nd_print!(ndo, "ESP(spi=0x{:08x}", get_be_u32(bp, NewEsp::SPI)?)?;
    nd_print!(ndo, ",seq=0x{:x})", get_be_u32(bp, NewEsp::SEQ)?)?;
    nd_print!(ndo, ", length {length}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_struct_size, read};

    fn print(data: &[u8], length: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let result = esp_print(&mut ndo, data, length);
            assert!(result.is_ok());
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn structure_matches_the_original() {
        let size = c_struct_size(&read("print-esp.c"), "newesp");
        assert_eq!(size, u32::try_from(NewEsp::SIZE).expect("size"));
    }

    #[test]
    fn headers() {
        // The first packet of 02-sunrise-sunset-esp.pcap, as esp0.out
        // shows it.
        let packet = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1, 0xaa];
        assert_eq!(
            print(&packet, 116),
            "ESP(spi=0x12345678,seq=0x1), length 116"
        );
        assert_eq!(
            print(&[0, 0, 0, 1, 0xab, 0, 0, 0, 0], 9),
            "ESP(spi=0x00000001,seq=0xab000000), length 9"
        );
        assert_eq!(print(&[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1], 116), " [|esp]");
        assert_eq!(print(&[], 0), " [|esp]");
    }
}
