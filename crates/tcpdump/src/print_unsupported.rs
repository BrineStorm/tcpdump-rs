// Copyright (c) 2020 The TCPDUMP project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.

//! The printer for link types that the program does not know, after
//! print-unsupported.c.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::{Netdissect, PrintResult};
use crate::pcap::PacketHeader;
use crate::print_ascii::hex_and_ascii_print;
use crate::util_print::nd_print_protocol_caps;

/// Prints the name of the printer and a dump of the whole packet.
/// print-unsupported.c, unsupported_if_print.
pub fn unsupported_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "unsupported";
    nd_print_protocol_caps(ndo)?;
    hex_and_ascii_print(ndo, "\n\t", p, h.caplen)
}
