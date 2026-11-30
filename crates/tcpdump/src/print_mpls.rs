// Copyright (C) 2001 WIDE Project.  All rights reserved.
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

//! MPLS label stack printer, after print-mpls.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::mpls::{mpls_label, mpls_stack, mpls_tc, mpls_ttl};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print::nd_default_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_isoclns::isoclns_print;
use crate::util_print::{nd_print_invalid, nd_print_protocol_caps};

/// The names of the reserved labels.
const MPLS_LABELNAME: [&str; 16] = [
    "IPv4 explicit NULL",
    "router alert",
    "IPv6 explicit NULL",
    "implicit NULL",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
    "rsvd",
];

/// The protocol of the payload after the label stack.
enum PacketType {
    Unknown,
    Ipv4,
    Ipv6,
    Osi,
}

/// Prints an MPLS label stack and its payload, RFC 3032.
/// print-mpls.c, mpls_print.
pub fn mpls_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "mpls";
    nd_print_protocol_caps(ndo)?;
    let mut length = length;
    let mut at = 0;
    let mut depth = 0;
    let label_entry = loop {
        if length < 4 {
            nd_print_invalid(ndo)?;
            tcheck_len_longjmp(bp, at, usize::try_from(length).unwrap_or(usize::MAX))?;
            return Ok(());
        }
        let entry = get_be_u32(bp, at)?;
        let label = mpls_label(entry);
        let sep = if depth > 0 && ndo.vflag != 0 {
            "\n\t"
        } else {
            " "
        };
        nd_print!(ndo, "{sep}(label {label}")?;
        depth += 1;
        if ndo.vflag != 0
            && let Some(name) = usize::try_from(label)
                .ok()
                .and_then(|i| MPLS_LABELNAME.get(i))
        {
            nd_print!(ndo, " ({name})")?;
        }
        nd_print!(ndo, ", tc {}", mpls_tc(entry))?;
        if mpls_stack(entry) {
            nd_print!(ndo, ", [S]")?;
        }
        nd_print!(ndo, ", ttl {})", mpls_ttl(entry))?;
        at += 4;
        length -= 4;
        if mpls_stack(entry) {
            break entry;
        }
    };

    // The labels of the explicit and implicit NULL tell the protocol.
    // Other labels do not, but Cisco sends control traffic with the
    // protocol in the first byte, after draft-hsmit-isis-aal5mux-00.
    let pt = match mpls_label(label_entry) {
        0 | 3 => PacketType::Ipv4,
        2 => PacketType::Ipv6,
        _ => {
            if length < 1 {
                return Ok(());
            }
            match get_u8(bp, at)? {
                0x45..=0x4f => PacketType::Ipv4,
                0x60..=0x6f => PacketType::Ipv6,
                0x81..=0x83 => PacketType::Osi,
                _ => PacketType::Unknown,
            }
        }
    };

    let p = after(bp, at);
    if !matches!(pt, PacketType::Unknown) {
        nd_print!(ndo, "{}", if ndo.vflag != 0 { "\n\t" } else { " " })?;
    }
    match pt {
        PacketType::Unknown => {
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, p, length)?;
            }
            Ok(())
        }
        PacketType::Ipv4 => ip_print(ndo, p, length),
        PacketType::Ipv6 => ip6_print(ndo, p, length),
        PacketType::Osi => isoclns_print(ndo, p, length),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::read;

    #[test]
    fn label_names_match_the_original() {
        let source = read("print-mpls.c");
        let (_, body) = source
            .split_once("mpls_labelname[] = {")
            .expect("the table");
        let (body, _) = body.split_once("};").expect("the end of the table");
        let names: Vec<&str> = body.split('"').skip(1).step_by(2).collect();
        assert_eq!(names, MPLS_LABELNAME);
    }

    /// The output of mpls_print with -n, `vflag` and the default print
    /// left out, for `data` of `length` bytes.
    fn print_len(data: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.suppress_default_print = 1;
            if let Err(stop) = mpls_print(&mut ndo, data, length) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A label stack entry.
    fn entry(label: u32, tc: u32, bottom: bool, ttl: u32) -> [u8; 4] {
        (label << 12 | tc << 9 | u32::from(bottom) << 8 | ttl).to_be_bytes()
    }

    #[test]
    fn label_stacks() {
        let mut data = entry(16, 5, true, 64).to_vec();
        data.push(0);
        assert_eq!(print(&data, 0), "MPLS (label 16, tc 5, [S], ttl 64)");

        let mut data = entry(1, 0, false, 1).to_vec();
        data.extend_from_slice(&entry(15, 7, false, 2));
        data.extend_from_slice(&entry(1_048_575, 0, true, 255));
        assert_eq!(
            print(&data, 0),
            "MPLS (label 1, tc 0, ttl 1) (label 15, tc 7, ttl 2) \
             (label 1048575, tc 0, [S], ttl 255)"
        );
        // With -v each entry has its own line and reserved labels a name.
        assert_eq!(
            print(&data, 1),
            "MPLS (label 1 (router alert), tc 0, ttl 1)\n\t(label 15 (rsvd), tc 7, ttl 2)\
             \n\t(label 1048575, tc 0, [S], ttl 255)"
        );
    }

    #[test]
    fn short_stacks() {
        assert_eq!(print(&[0, 1, 2], 0), "MPLS (invalid)");
        assert_eq!(print(&[], 0), "MPLS (invalid)");
        // The bytes of a short stack must still be in the capture.
        assert_eq!(print_len(&[0, 1], 3, 0), "MPLS (invalid) [Truncated]");
        // A stack without its bottom entry.
        assert_eq!(
            print(&entry(16, 0, false, 1), 0),
            "MPLS (label 16, tc 0, ttl 1) (invalid)"
        );
        assert_eq!(
            print_len(&entry(16, 0, false, 1), 8, 0),
            "MPLS (label 16, tc 0, ttl 1) [Truncated]"
        );
    }

    #[test]
    fn payload_protocols() {
        let with = |label, first: &[u8], vflag| {
            let mut data = entry(label, 0, true, 1).to_vec();
            data.extend_from_slice(first);
            print(&data, vflag)
        };
        let stack = "MPLS (label 16, tc 0, [S], ttl 1)";
        // The NULL labels name the protocol.
        assert!(with(0, &[0x60], 0).starts_with("MPLS (label 0, tc 0, [S], ttl 1) IP "));
        assert!(with(3, &[0x60], 0).starts_with("MPLS (label 3, tc 0, [S], ttl 1) IP "));
        assert!(with(2, &[0x45], 0).starts_with("MPLS (label 2, tc 0, [S], ttl 1) IP6 "));
        // Other labels go by the first byte.
        assert!(with(16, &[0x4f], 0).starts_with(&format!("{stack} IP ")));
        assert!(with(16, &[0x60], 0).starts_with(&format!("{stack} IP6 ")));
        assert!(with(16, &[0x6f], 1).starts_with(&format!("{stack}\n\tIP6 ")));
        assert_eq!(
            with(16, &[0x82], 0),
            format!("{stack} ES-ISno header at all!")
        );
        assert_eq!(with(16, &[0x44], 0), stack);
        assert_eq!(with(16, &[0x70], 0), stack);
        assert_eq!(with(16, &[0x84], 0), stack);
        assert_eq!(with(16, &[], 0), stack);
        assert_eq!(
            print_len(&entry(16, 0, true, 1), 5, 0),
            format!("{stack} [Truncated]")
        );
    }

    #[test]
    fn unknown_payloads_are_dumped() {
        let mut data = entry(16, 0, true, 1).to_vec();
        data.extend_from_slice(&[0, 1]);
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            mpls_print(&mut ndo, &data, 6).expect("printed");
        }
        let out = String::from_utf8(out).expect("text");
        assert!(
            out.starts_with("MPLS (label 16, tc 0, [S], ttl 1)\n\t0x0000:  0001"),
            "{out}"
        );
    }

    #[test]
    fn damaged_stacks_do_not_panic() {
        let mut data = Vec::new();
        for (label, bottom) in [(0, false), (1, false), (16, false), (2, true)] {
            data.extend_from_slice(&entry(label, 3, bottom, 9));
        }
        data.extend_from_slice(&[0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17]);
        for cut in 0..=data.len() {
            for vflag in 0..3 {
                for length in [0, 3, 4, 100, u32::MAX] {
                    print_len(&data[..cut], length, vflag);
                }
            }
        }
    }
}
