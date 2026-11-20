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

//! File Transfer Protocol (FTP) printer, after print-ftp.c.

#![deny(clippy::indexing_slicing)]

use crate::netdissect::{Netdissect, PrintResult};
use crate::util_print::txtproto_print;

/// print-ftp.c, ftp_print.
pub fn ftp_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "ftp";
    txtproto_print(ndo, pptr, len, None, 0)
}
