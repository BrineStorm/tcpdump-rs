// Copyright (C) 2001 Julian Cowley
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

//! The Cisco Hot Standby Router Protocol, RFC 2281 for version 1.
//! print-hsrp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::get_u8;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_printjnp, tok2str, unsigned_relts_print};

/// The names of the op codes. print-hsrp.c, op_code_str.
const OP_CODE_STR: [&str; 3] = ["hello", "coup", "resign"];

/// The names of the states. print-hsrp.c, states.
const STATES: &[(u8, &str)] = &[
    (0, "initial"),
    (1, "learn"),
    (2, "listen"),
    (4, "speak"),
    (8, "standby"),
    (16, "active"),
];

const HSRP_AUTH_SIZE: u32 = 8;

// The fields of struct hsrp in print-hsrp.c.
const HSRP_VERSION: usize = 0;
const HSRP_OP_CODE: usize = 1;
const HSRP_STATE: usize = 2;
const HSRP_HELLOTIME: usize = 3;
const HSRP_HOLDTIME: usize = 4;
const HSRP_PRIORITY: usize = 5;
const HSRP_GROUP: usize = 6;
const HSRP_RESERVED: usize = 7;
const HSRP_AUTHDATA: usize = 8;
const HSRP_VIRTADDR: usize = 16;

/// Prints an HSRP message of `len` bytes. print-hsrp.c, hsrp_print.
pub fn hsrp_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "hsrp";
    let version = get_u8(bp, HSRP_VERSION)?;
    nd_print!(ndo, "HSRPv{version}")?;
    if version != 0 {
        return Ok(());
    }
    nd_print!(ndo, "-")?;
    let op_code = get_u8(bp, HSRP_OP_CODE)?;
    match OP_CODE_STR.get(usize::from(op_code)) {
        Some(name) => nd_print!(ndo, "{name} ")?,
        None => nd_print!(ndo, "unknown ({op_code}) ")?,
    }
    nd_print!(ndo, "{len}: ")?;
    let state = get_u8(bp, HSRP_STATE)?;
    match tok2str(STATES, state) {
        Some(name) => nd_print!(ndo, "state={name} ")?,
        None => nd_print!(ndo, "state=Unknown ({state}) ")?,
    }
    nd_print!(ndo, "group={} ", get_u8(bp, HSRP_GROUP)?)?;
    let reserved = get_u8(bp, HSRP_RESERVED)?;
    if reserved != 0 {
        nd_print!(ndo, "[reserved={reserved}!] ")?;
    }
    let addr = get_ipaddr_string(ndo, bp, HSRP_VIRTADDR)?;
    nd_print!(ndo, "addr={addr}")?;
    if ndo.vflag != 0 {
        nd_print!(ndo, " hellotime=")?;
        unsigned_relts_print(ndo, get_u8(bp, HSRP_HELLOTIME)?.into())?;
        nd_print!(ndo, " holdtime=")?;
        unsigned_relts_print(ndo, get_u8(bp, HSRP_HOLDTIME)?.into())?;
        nd_print!(ndo, " priority={}", get_u8(bp, HSRP_PRIORITY)?)?;
        // RFC 2281, section 5.1, implies zeros after a shorter password.
        nd_print!(ndo, " auth=\"")?;
        nd_printjnp(ndo, bp, HSRP_AUTHDATA, HSRP_AUTH_SIZE)?;
        nd_print!(ndo, "\"")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as an HSRP message of `len` bytes at verbosity
    /// `vflag`, with the truncation marker that the caller of the original
    /// adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = hsrp_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// The first message of HSRP_coup.pcap.
    const HELLO: [u8; 20] = [
        0, 0, 16, 3, 10, 100, 1, 0, b'c', b'i', b's', b'c', b'o', 0, 0, 0, 192, 168, 0, 1,
    ];

    #[test]
    fn tables_match_the_original() {
        let source = read("print-hsrp.c");
        let defines = c_constants(&[&source]);
        assert_eq!(
            defines.get("HSRP_AUTH_SIZE"),
            Some(&u64::from(HSRP_AUTH_SIZE))
        );
        assert_eq!(values(STATES), c_table_values(&source, "states", &defines));
        let start = source.find("op_code_str[] = {").expect("table");
        let table = &source[start..start + source[start..].find("};").expect("end")];
        let names: Vec<&str> = table.split('"').skip(1).step_by(2).collect();
        assert_eq!(names, OP_CODE_STR);
        // The offsets of struct hsrp.
        assert_eq!(HSRP_AUTHDATA + HSRP_AUTH_SIZE as usize, HSRP_VIRTADDR);
        assert_eq!(
            [HSRP_VERSION, HSRP_OP_CODE, HSRP_STATE, HSRP_HELLOTIME],
            [0, 1, 2, 3]
        );
        assert_eq!(
            [HSRP_HOLDTIME, HSRP_PRIORITY, HSRP_GROUP, HSRP_RESERVED],
            [4, 5, 6, 7]
        );
    }

    #[test]
    fn version_0_messages_are_printed() {
        let brief = "HSRPv0-hello 20: state=active group=1 addr=192.168.0.1";
        assert_eq!(run(&HELLO, 20, 0), brief);
        assert_eq!(
            run(&HELLO, 20, 1),
            format!("{brief} hellotime=3s holdtime=10s priority=100 auth=\"cisco\"")
        );
        let mut m = HELLO;
        m[1] = 2;
        m[2] = 3;
        m[7] = 9;
        m[4] = 200;
        m[8..16].copy_from_slice(b"12345678");
        assert_eq!(
            run(&m, 20, 1),
            "HSRPv0-resign 20: state=Unknown (3) group=1 [reserved=9!] addr=192.168.0.1 \
             hellotime=3s holdtime=3m20s priority=100 auth=\"12345678\""
        );
        m[1] = 3;
        assert!(run(&m, 20, 0).starts_with("HSRPv0-unknown (3) 20: "));
    }

    #[test]
    fn other_versions_stop_after_the_version() {
        assert_eq!(run(&[1], 20, 1), "HSRPv1");
        assert_eq!(run(&[255, 0], 2, 1), "HSRPv255");
    }

    #[test]
    fn short_captures_are_cut() {
        assert_eq!(run(&[], 20, 1), " [|hsrp]");
        assert_eq!(run(&HELLO[..1], 20, 1), "HSRPv0- [|hsrp]");
        assert_eq!(run(&HELLO[..2], 20, 1), "HSRPv0-hello 20:  [|hsrp]");
        assert_eq!(
            run(&HELLO[..7], 20, 1),
            "HSRPv0-hello 20: state=active group=1  [|hsrp]"
        );
        assert_eq!(
            run(&HELLO[..19], 20, 0),
            "HSRPv0-hello 20: state=active group=1  [|hsrp]"
        );
        let mut long = HELLO.to_vec();
        long[10..16].copy_from_slice(b"abcdef");
        assert_eq!(
            run(&long[..20], 20, 1),
            "HSRPv0-hello 20: state=active group=1 addr=192.168.0.1 hellotime=3s \
             holdtime=10s priority=100 auth=\"ciabcdef\""
        );
    }
}
