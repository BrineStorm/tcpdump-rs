//	$OpenBSD: print-gre.c,v 1.6 2002/10/30 03:04:04 fgsch Exp $
//
// Copyright (c) 2002 Jason L. Wright (jason@thought.net)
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
//
// netdissect printer for GRE - Generic Routing Encapsulation
// RFC1701 (GRE), RFC1702 (GRE IPv4), and RFC2637 (Enhanced GRE)

//! Generic Routing Encapsulation (GRE), RFC 1701 and RFC 2637. print-gre.c.

#![deny(clippy::indexing_slicing)]

use crate::ethertype::{
    ETHERTYPE_ATALK, ETHERTYPE_GRE_ISO, ETHERTYPE_IP, ETHERTYPE_IPV6, ETHERTYPE_IPX,
    ETHERTYPE_MPLS, ETHERTYPE_PPP, ETHERTYPE_TEB,
};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_atalk::atalk_print;
use crate::print_ether::{ETHERTYPE_VALUES, ether_print};
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ipx::ipx_print;
use crate::print_isoclns::isoclns_print;
use crate::print_mpls::mpls_print;
use crate::print_ppp::ppp_print;
use crate::util_print::{bittok2str_or, nd_print_trunc, tok2str};

const GRE_CP: u16 = 0x8000;
const GRE_RP: u16 = 0x4000;
const GRE_KP: u16 = 0x2000;
const GRE_SP: u16 = 0x1000;
const GRE_S_P: u16 = 0x0800;
const GRE_AP: u16 = 0x0080;

const GRE_FLAG_VALUES: &[(u16, &str)] = &[
    (GRE_CP, "checksum present"),
    (GRE_RP, "routing present"),
    (GRE_KP, "key present"),
    (GRE_SP, "sequence# present"),
    (GRE_S_P, "source routing present"),
    (GRE_AP, "ack present"),
];

const GRE_VERS_MASK: u16 = 0x0007;

const GRESRE_IP: u16 = 0x0800;
const GRESRE_ASN: u16 = 0xfffe;

/// Whether both the capture and the length `len` have `n` more bytes at
/// `off`. print-gre.c, ND_TCHECK_n followed by a check of the length.
fn have(bp: &[u8], off: usize, n: u32, len: u32) -> bool {
    tcheck_len(bp, off, n as usize).is_ok() && len >= n
}

/// Prints the GRE packet of `length` bytes at `bp`. print-gre.c, gre_print.
pub fn gre_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "gre";
    if !have(bp, 0, 2, length) {
        return nd_print_trunc(ndo);
    }
    let vers = get_be_u16(bp, 0)? & GRE_VERS_MASK;
    nd_print!(ndo, "GREv{vers}")?;
    let printed = match vers {
        0 => gre_print_0(ndo, bp, length)?,
        1 => gre_print_1(ndo, bp, length)?,
        _ => {
            nd_print!(ndo, " ERROR: unknown-version")?;
            true
        }
    };
    if !printed {
        nd_print_trunc(ndo)?;
    }
    Ok(())
}

/// Prints the flags of the first word with -v.
fn flags_print(ndo: &mut Netdissect, flags: u16) -> PrintResult {
    if ndo.vflag != 0 {
        nd_print!(
            ndo,
            ", Flags [{}]",
            bittok2str_or(GRE_FLAG_VALUES, flags.into(), "none")
        )?;
    }
    Ok(())
}

/// Prints the protocol with -e, the length and the separator before the
/// payload.
fn proto_print(ndo: &mut Netdissect, prot: u16, length: u32, payload: bool) -> PrintResult {
    if ndo.eflag != 0 {
        let name = tok2str(ETHERTYPE_VALUES, prot).unwrap_or("unknown");
        nd_print!(ndo, ", proto {name} (0x{prot:04x})")?;
    }
    nd_print!(ndo, ", length {length}")?;
    if !payload {
        return Ok(());
    }
    // Verbose output goes multiline.
    if ndo.vflag < 1 {
        nd_print!(ndo, ": ")
    } else {
        nd_print!(ndo, "\n\t")
    }
}

/// Prints a version 0 packet. Returns false where the original jumps to
/// its label `trunc`. print-gre.c, gre_print_0.
fn gre_print_0(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<bool, Stop> {
    let flags = get_be_u16(bp, 0)?;
    flags_print(ndo, flags)?;
    let (mut off, mut len) = (2, length - 2);
    if !have(bp, off, 2, len) {
        return Ok(false);
    }
    let prot = get_be_u16(bp, off)?;
    off += 2;
    len -= 2;
    if flags & (GRE_CP | GRE_RP) != 0 {
        if !have(bp, off, 2, len) {
            return Ok(false);
        }
        if ndo.vflag != 0 {
            nd_print!(ndo, ", sum 0x{:x}", get_be_u16(bp, off)?)?;
        }
        off += 2;
        len -= 2;
        if !have(bp, off, 2, len) {
            return Ok(false);
        }
        nd_print!(ndo, ", off 0x{:x}", get_be_u16(bp, off)?)?;
        off += 2;
        len -= 2;
    }
    if flags & GRE_KP != 0 {
        if !have(bp, off, 4, len) {
            return Ok(false);
        }
        nd_print!(ndo, ", key=0x{:x}", get_be_u32(bp, off)?)?;
        off += 4;
        len -= 4;
    }
    if flags & GRE_SP != 0 {
        if !have(bp, off, 4, len) {
            return Ok(false);
        }
        nd_print!(ndo, ", seq {}", get_be_u32(bp, off)?)?;
        off += 4;
        len -= 4;
    }
    if flags & GRE_RP != 0 {
        loop {
            if !have(bp, off, 4, len) {
                return Ok(false);
            }
            let af = get_be_u16(bp, off)?;
            let (sreoff, srelen) = (get_u8(bp, off + 2)?, get_u8(bp, off + 3)?);
            off += 4;
            len -= 4;
            if af == 0 && srelen == 0 {
                break;
            }
            if !gre_sre_print(ndo, af, sreoff, srelen, after(bp, off), len)?
                || len < u32::from(srelen)
            {
                return Ok(false);
            }
            off += usize::from(srelen);
            len -= u32::from(srelen);
        }
    }
    proto_print(ndo, prot, length, true)?;
    let bp = after(bp, off);
    match prot {
        ETHERTYPE_IP => ip_print(ndo, bp, len)?,
        ETHERTYPE_IPV6 => ip6_print(ndo, bp, len)?,
        ETHERTYPE_MPLS => mpls_print(ndo, bp, len)?,
        ETHERTYPE_IPX => ipx_print(ndo, bp, len)?,
        ETHERTYPE_ATALK => atalk_print(ndo, bp, len)?,
        ETHERTYPE_GRE_ISO => isoclns_print(ndo, bp, len)?,
        ETHERTYPE_TEB => {
            let caplen = u32::try_from(bp.len()).unwrap_or(u32::MAX);
            ether_print(ndo, bp, len, caplen)?;
        }
        _ => nd_print!(ndo, "gre-proto-0x{prot:x}")?,
    }
    Ok(true)
}

/// Prints a version 1 packet, the enhanced GRE of PPTP. Returns false
/// where the original jumps to its label `trunc`. print-gre.c,
/// gre_print_1.
fn gre_print_1(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<bool, Stop> {
    let flags = get_be_u16(bp, 0)?;
    let (mut off, mut len) = (2, length - 2);
    flags_print(ndo, flags)?;
    if !have(bp, off, 2, len) {
        return Ok(false);
    }
    let prot = get_be_u16(bp, off)?;
    off += 2;
    len -= 2;
    if flags & GRE_KP != 0 {
        if !have(bp, off, 4, len) {
            return Ok(false);
        }
        nd_print!(ndo, ", call {}", get_be_u32(bp, off)? & 0xffff)?;
        off += 4;
        len -= 4;
    }
    for (flag, name) in [(GRE_SP, "seq"), (GRE_AP, "ack")] {
        if flags & flag != 0 {
            if !have(bp, off, 4, len) {
                return Ok(false);
            }
            nd_print!(ndo, ", {name} {}", get_be_u32(bp, off)?)?;
            off += 4;
            len -= 4;
        }
    }
    let payload = flags & GRE_SP != 0;
    if !payload {
        nd_print!(ndo, ", no-payload")?;
    }
    proto_print(ndo, prot, length, payload)?;
    if !payload {
        return Ok(true);
    }
    let bp = after(bp, off);
    match prot {
        ETHERTYPE_PPP => {
            ppp_print(ndo, bp, len)?;
        }
        _ => nd_print!(ndo, "gre-proto-0x{prot:x}")?,
    }
    Ok(true)
}

/// Prints a source route entry. Returns false when it is cut short.
/// print-gre.c, gre_sre_print.
fn gre_sre_print(
    ndo: &mut Netdissect,
    af: u16,
    sreoff: u8,
    srelen: u8,
    bp: &[u8],
    len: u32,
) -> Result<bool, Stop> {
    let (name, size) = match af {
        GRESRE_IP => ("ip", 4),
        GRESRE_ASN => ("asn", 2),
        _ => {
            nd_print!(ndo, ", (rtaf=0x{af:x})")?;
            return Ok(true);
        }
    };
    nd_print!(ndo, ", (rtaf={name}")?;
    let ret = gre_sre_addrs_print(ndo, sreoff, srelen, bp, len, size)?;
    nd_print!(ndo, ")")?;
    Ok(ret)
}

/// Prints the IPv4 addresses or the AS numbers of `size` bytes in a
/// source route entry, with a star on the current one. print-gre.c,
/// gre_sre_ip_print and gre_sre_asn_print.
fn gre_sre_addrs_print(
    ndo: &mut Netdissect,
    sreoff: u8,
    srelen: u8,
    bp: &[u8],
    len: u32,
    size: u8,
) -> Result<bool, Stop> {
    if sreoff & (size - 1) != 0 {
        nd_print!(ndo, ", badoffset={sreoff}")?;
        return Ok(true);
    }
    if srelen & (size - 1) != 0 {
        nd_print!(ndo, ", badlength={srelen}")?;
        return Ok(true);
    }
    if sreoff >= srelen {
        nd_print!(ndo, ", badoff/len={sreoff}/{srelen}")?;
        return Ok(true);
    }
    let mut len = len;
    for off in (0..srelen).step_by(size.into()) {
        if !have(bp, off.into(), size.into(), len) {
            return Ok(false);
        }
        let star = if off == sreoff { "*" } else { "" };
        let at = usize::from(off);
        if size == 4 {
            let a: Vec<String> = (at..at + 4)
                .map(|i| get_u8(bp, i).map(|b| b.to_string()))
                .collect::<Result<_, _>>()?;
            nd_print!(ndo, " {star}{}", a.join("."))?;
        } else {
            nd_print!(ndo, " {star}{:x}", get_be_u16(bp, at)?)?;
        }
        len -= u32::from(size);
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], length: u32, vflag: u32, eflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.eflag = eflag;
            assert!(gre_print(&mut ndo, data, length).is_ok());
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-gre.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_gre.rs"));
        assert_eq!(constants.len(), 9);
        for (name, value) in constants {
            let c_name = if name == "GRE_S_P" { "GRE_sP" } else { name };
            assert_eq!(defines.get(c_name), Some(&value), "{name}");
        }
        assert_eq!(
            values(GRE_FLAG_VALUES),
            c_table_values(&source, "gre_flag_values", &defines)
        );
    }

    #[test]
    fn version_0() {
        let mut data = vec![
            0xb0, 0x00, 0x12, 0x34, 0, 9, 0, 0, 0, 0, 0xab, 0xcd, 0, 0, 0, 7,
        ];
        let length = data.len() as u32;
        assert_eq!(
            print(&data, length, 1, 1),
            "GREv0, Flags [checksum present, key present, sequence# present], sum 0x9, off 0x0, \
             key=0xabcd, seq 7, proto unknown (0x1234), length 16\n\tgre-proto-0x1234"
        );
        assert_eq!(
            print(&data, length, 0, 0),
            "GREv0, off 0x0, key=0xabcd, seq 7, length 16: gre-proto-0x1234"
        );
        data.truncate(14);
        assert_eq!(print(&data, 16, 0, 0), "GREv0, off 0x0, key=0xabcd [|gre]");
        assert_eq!(print(&data, 13, 0, 0), "GREv0, off 0x0, key=0xabcd [|gre]");
        assert_eq!(
            print(&[0x00, 0x02], 2, 0, 0),
            "GREv2 ERROR: unknown-version"
        );
        assert_eq!(print(&[0x00, 0x00], 2, 0, 0), "GREv0 [|gre]");
        assert_eq!(print(&[0x00], 2, 0, 0), " [|gre]");
    }

    #[test]
    fn source_routes() {
        let mut data = vec![0x40, 0x00, 0x12, 0x34, 0, 0, 0, 0];
        data.extend([0x08, 0x00, 4, 8, 10, 0, 0, 1, 10, 0, 0, 2]);
        data.extend([0xff, 0xfe, 0, 4, 0, 1, 0xab, 0xcd]);
        data.extend([0x00, 0x07, 0, 2, 0, 0]);
        data.extend([0x08, 0x00, 2, 4, 0, 0, 0, 0]);
        data.extend([0xff, 0xfe, 2, 2, 0, 0]);
        data.extend([0, 0, 0, 0]);
        let length = data.len() as u32;
        assert_eq!(
            print(&data, length, 0, 0),
            format!(
                "GREv0, off 0x0, (rtaf=ip 10.0.0.1 *10.0.0.2), (rtaf=asn *1 abcd), (rtaf=0x7), \
                 (rtaf=ip, badoffset=2), (rtaf=asn, badoff/len=2/2), length {length}: \
                 gre-proto-0x1234"
            )
        );
        assert_eq!(
            print(&data[..17], length, 0, 0),
            "GREv0, off 0x0, (rtaf=ip 10.0.0.1) [|gre]"
        );
    }

    #[test]
    fn version_1() {
        let data = [0x30, 0x81, 0x88, 0x0b, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7];
        assert_eq!(
            print(&data, 16, 0, 1),
            "GREv1, call 5, seq 6, ack 7, proto PPP (0x880b), length 16:  [|ppp]"
        );
        let data = [0x20, 0x01, 0x88, 0x0b, 0, 0, 0, 5];
        assert_eq!(
            print(&data, 8, 1, 0),
            "GREv1, Flags [key present], call 5, no-payload, length 8"
        );
    }
}
