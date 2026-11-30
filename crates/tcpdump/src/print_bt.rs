// Copyright (c) 2007
//	paolo.abeni@email.it  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by Paolo Abeni.''
// The name of author may not be used to endorse or promote products derived
// from this software without specific prior written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.

//! Bluetooth HCI H4 with the pseudo-header of the direction. print-bt.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u32, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::util_print::nd_print_protocol;

/// The size of struct _bluetooth_h4_header.
const BT_HDRLEN: u32 = 4;

/// Prints the direction for -e and dumps the HCI packet.
/// print-bt.c, bt_if_print.
pub fn bt_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "bluetooth";
    nd_print_protocol(ndo)?;
    tcheck_len_longjmp(p, 0, BT_HDRLEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(BT_HDRLEN);
    let caplen = h.caplen.wrapping_sub(BT_HDRLEN);
    let length = h.len.wrapping_sub(BT_HDRLEN);
    if ndo.eflag != 0 {
        let direction = if get_be_u32(p, 0)? & 0x1 != 0 {
            "in"
        } else {
            "out"
        };
        nd_print!(ndo, ", hci length {length}, direction {direction}")?;
    }
    if ndo.suppress_default_print == 0 {
        nd_default_print(ndo, after(p, BT_HDRLEN as usize), caplen)?;
    }
    Ok(())
}
