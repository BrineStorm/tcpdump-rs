//	$NetBSD: print-mobile.c,v 1.2 1998/09/30 08:57:01 hwr Exp $
//
// (c) 1998 The NetBSD Foundation, Inc.
// All rights reserved.
//
// This code is derived from software contributed to The NetBSD Foundation
// by Heiko W.Rupp <hwr@pilhuhn.de>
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
//        This product includes software developed by the NetBSD
//        Foundation, Inc. and its contributors.
// 4. Neither the name of The NetBSD Foundation nor the names of its
//    contributors may be used to endorse or promote products derived
//    from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
// ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
// BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! IPv4 datagrams tunneled with the minimal encapsulation of RFC 2004.
//! print-mobile.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{get_be_u16, get_bytes, ttest_len};
use crate::in_cksum::in_cksum;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::nd_print_trunc;

const MOBILE_SIZE: u32 = 8;

/// The size of struct mobile_ip, with the old source address.
const MOBILE_IP_SIZE: usize = 12;

/// The offsets of the fields of struct mobile_ip.
mod field {
    pub const PROTO: usize = 0;
    pub const HCHECK: usize = 2;
    pub const ODST: usize = 4;
    pub const OSRC: usize = 8;
}

/// The old source address is present.
const OSRC_PRES: u16 = 0x0080;

/// Prints the header of a tunneled datagram of `length` bytes.
/// print-mobile.c, mobile_print.
pub fn mobile_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "mobile";
    if length < MOBILE_SIZE || !ttest_len(bp, 0, MOBILE_IP_SIZE) {
        return nd_print_trunc(ndo);
    }
    nd_print!(ndo, "mobile: ")?;

    let proto = get_be_u16(bp, field::PROTO)?;
    let crc = get_be_u16(bp, field::HCHECK)?;
    let osp = proto & OSRC_PRES != 0;
    if osp {
        nd_print!(ndo, "[S] ")?;
        if ndo.vflag != 0 {
            let osrc = get_ipaddr_string(ndo, bp, field::OSRC)?;
            nd_print!(ndo, "{osrc} ")?;
        }
    } else {
        nd_print!(ndo, "[] ")?;
    }
    if ndo.vflag != 0 {
        let odst = get_ipaddr_string(ndo, bp, field::ODST)?;
        nd_print!(ndo, "> {odst} ")?;
        nd_print!(ndo, "(oproto={})", proto >> 8)?;
    }
    let header = get_bytes(bp, 0, if osp { 12 } else { 8 })?;
    if in_cksum(&[header]) != 0 {
        nd_print!(ndo, " (bad checksum {crc})")?;
    }
    Ok(())
}
