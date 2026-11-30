// Copyright (C) 2001 WIDE Project.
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

//! The lightweight resolver protocol of BIND 9. print-lwres.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_domain::{C_IN, NS_CLASS2STR, NS_TYPE2STR};
use crate::util_print::{nd_print_invalid, nd_printn_get, tok2str_or_else, unsigned_relts_print};

const LWRES_LWPACKETFLAG_RESPONSE: u16 = 0x0001;
const LWRES_LWPACKETVERSION_0: u16 = 0;

// The operations and the sizes of their fixed parts.
const LWRES_OPCODE_NOOP: u32 = 0x00000000;
const LWRES_OPCODE_GETADDRSBYNAME: u32 = 0x00010001;
const LWRES_OPCODE_GETNAMEBYADDR: u32 = 0x00010002;
const LWRES_OPCODE_GETRDATABYNAME: u32 = 0x00010003;
const LWRES_ADDR_LEN: usize = 6;
const LWRES_GABNREQUEST_LEN: usize = 10;
const LWRES_GABNRESPONSE_LEN: usize = 10;
const LWRES_GNBAREQUEST_LEN: usize = 4;
const LWRES_GNBARESPONSE_LEN: usize = 8;
const LWRES_GRBNREQUEST_LEN: usize = 10;
const LWRES_GRBNRESPONSE_LEN: usize = 16;

const LWRES_ADDRTYPE_V4: u32 = 0x00000001;
const LWRES_ADDRTYPE_V6: u32 = 0x00000002;

/// The offsets of the fields of struct lwres_lwpacket.
struct Packet;

impl Packet {
    const LENGTH: usize = 0;
    const VERSION: usize = 4;
    const PKTFLAGS: usize = 6;
    const SERIAL: usize = 8;
    const OPCODE: usize = 12;
    const RESULT: usize = 16;
    const RECVLENGTH: usize = 20;
    const AUTHTYPE: usize = 24;
    const AUTHLENGTH: usize = 26;
    const SIZE: usize = 28;
}

const OPCODE: &[(u32, &str)] = &[
    (LWRES_OPCODE_NOOP, "noop"),
    (LWRES_OPCODE_GETADDRSBYNAME, "getaddrsbyname"),
    (LWRES_OPCODE_GETNAMEBYADDR, "getnamebyaddr"),
    (LWRES_OPCODE_GETRDATABYNAME, "getrdatabyname"),
];

/// Prints the name of `l` bytes at `p0` with the NUL byte after it, and
/// returns their size. print-lwres.c, lwres_printname.
fn lwres_printname(ndo: &mut Netdissect, bp: &[u8], l: u32, p0: usize) -> Result<usize, Stop> {
    nd_print!(ndo, " ")?;
    nd_printn_get(ndo, bp, p0, l)?;
    if get_u8(bp, p0 + l as usize)? != 0 {
        nd_print!(ndo, " (not NUL-terminated!)")?;
    }
    Ok(l as usize + 1)
}

/// Prints the name with its length before it at `p`, and returns its
/// size. print-lwres.c, lwres_printnamelen.
fn lwres_printnamelen(ndo: &mut Netdissect, bp: &[u8], p: usize) -> Result<usize, Stop> {
    let l = u32::from(get_be_u16(bp, p)?);
    Ok(2 + lwres_printname(ndo, bp, l, p + 2)?)
}

/// Prints the bytes with their length before them at `p` in hex, and
/// returns their size. print-lwres.c, lwres_printbinlen.
fn lwres_printbinlen(ndo: &mut Netdissect, bp: &[u8], p: usize) -> Result<usize, Stop> {
    let l = usize::from(get_be_u16(bp, p)?);
    for i in 0..l {
        nd_print!(ndo, "{:02x}", get_u8(bp, p + 2 + i)?)?;
    }
    Ok(2 + l)
}

/// Prints the address at `p0`, and returns how far the original moves
/// on, which for IPv4 and IPv6 is the size of the address and not of the
/// field. None for an address too short for its family. print-lwres.c,
/// lwres_printaddr.
fn lwres_printaddr(ndo: &mut Netdissect, bp: &[u8], p0: usize) -> Result<Option<usize>, Stop> {
    let l = usize::from(get_be_u16(bp, p0 + 4)?);
    let p = p0 + LWRES_ADDR_LEN;
    tcheck_len_longjmp(bp, p, l)?;
    match get_be_u32(bp, p0)? {
        1 => {
            if l < 4 {
                return Ok(None);
            }
            let address = get_ipaddr_string(ndo, bp, p)?;
            nd_print!(ndo, " {address}")?;
            Ok(Some(LWRES_ADDR_LEN + 4))
        }
        2 => {
            if l < 16 {
                return Ok(None);
            }
            let address = get_ip6addr_string(ndo, bp, p)?;
            nd_print!(ndo, " {address}")?;
            Ok(Some(LWRES_ADDR_LEN + 16))
        }
        family => {
            nd_print!(ndo, " {family}/")?;
            for i in 0..l {
                nd_print!(ndo, "{:02x}", get_u8(bp, p + i)?)?;
            }
            Ok(Some(LWRES_ADDR_LEN + l))
        }
    }
}

/// Prints the type of a record, and its class unless it is IN.
fn type_and_class(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    let rdtype = tok2str_or_else(NS_TYPE2STR, get_be_u16(bp, p + 6)?, |t| format!("Type{t}"));
    nd_print!(ndo, " {rdtype}")?;
    let rdclass = get_be_u16(bp, p + 4)?;
    if rdclass != C_IN {
        let rdclass = tok2str_or_else(NS_CLASS2STR, rdclass, |c| format!("Class{c}"));
        nd_print!(ndo, " {rdclass}")?;
    }
    Ok(())
}

/// Prints the flags of an operation from -vvv on.
fn flags_print(ndo: &mut Netdissect, bp: &[u8], p: usize) -> PrintResult {
    if ndo.vflag > 2 {
        nd_print!(ndo, " flags:0x{:x}", get_be_u32(bp, p)?)?;
    }
    Ok(())
}

/// Prints the request of `opcode` at `p`, and returns where it ends, or
/// None for an invalid one. print-lwres.c, lwres_print.
fn request_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    opcode: u32,
    p: usize,
) -> Result<Option<usize>, Stop> {
    let s = match opcode {
        LWRES_OPCODE_GETADDRSBYNAME => {
            tcheck_len_longjmp(bp, p + 8, 2)?;
            flags_print(ndo, bp, p)?;
            let v = get_be_u32(bp, p + 4)?;
            let both = LWRES_ADDRTYPE_V4 | LWRES_ADDRTYPE_V6;
            match v & both {
                LWRES_ADDRTYPE_V4 => nd_print!(ndo, " IPv4")?,
                LWRES_ADDRTYPE_V6 => nd_print!(ndo, " IPv6")?,
                x if x == both => nd_print!(ndo, " IPv4/6")?,
                _ => {}
            }
            if v & !both != 0 {
                nd_print!(ndo, "[0x{v:x}]")?;
            }
            let s = p + LWRES_GABNREQUEST_LEN;
            let l = u32::from(get_be_u16(bp, p + 8)?);
            s + lwres_printname(ndo, bp, l, s)?
        }
        LWRES_OPCODE_GETNAMEBYADDR => {
            tcheck_len_longjmp(bp, p, 4)?;
            flags_print(ndo, bp, p)?;
            let s = p + LWRES_GNBAREQUEST_LEN;
            let Some(advance) = lwres_printaddr(ndo, bp, s)? else {
                return Ok(None);
            };
            s + advance
        }
        LWRES_OPCODE_GETRDATABYNAME => {
            tcheck_len_longjmp(bp, p + 8, 2)?;
            flags_print(ndo, bp, p)?;
            type_and_class(ndo, bp, p)?;
            let s = p + LWRES_GRBNREQUEST_LEN;
            let l = u32::from(get_be_u16(bp, p + 8)?);
            s + lwres_printname(ndo, bp, l, s)?
        }
        _ => p,
    };
    Ok(Some(s))
}

/// Prints the response of `opcode` at `p`, and returns where it ends, or
/// None for an invalid one. print-lwres.c, lwres_print.
fn response_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    opcode: u32,
    p: usize,
) -> Result<Option<usize>, Stop> {
    let s = match opcode {
        LWRES_OPCODE_GETADDRSBYNAME => {
            tcheck_len_longjmp(bp, p + 8, 2)?;
            flags_print(ndo, bp, p)?;
            let naliases = get_be_u16(bp, p + 4)?;
            let naddrs = get_be_u16(bp, p + 6)?;
            nd_print!(ndo, " {naliases}/{naddrs}")?;
            let mut s = p + LWRES_GABNRESPONSE_LEN;
            let l = u32::from(get_be_u16(bp, p + 8)?);
            s += lwres_printname(ndo, bp, l, s)?;
            for _ in 0..naliases {
                s += lwres_printnamelen(ndo, bp, s)?;
            }
            for _ in 0..naddrs {
                let Some(advance) = lwres_printaddr(ndo, bp, s)? else {
                    return Ok(None);
                };
                s += advance;
            }
            s
        }
        LWRES_OPCODE_GETNAMEBYADDR => {
            tcheck_len_longjmp(bp, p + 6, 2)?;
            flags_print(ndo, bp, p)?;
            let naliases = get_be_u16(bp, p + 4)?;
            nd_print!(ndo, " {naliases}")?;
            let mut s = p + LWRES_GNBARESPONSE_LEN;
            let l = u32::from(get_be_u16(bp, p + 6)?);
            s += lwres_printname(ndo, bp, l, s)?;
            for _ in 0..naliases {
                s += lwres_printnamelen(ndo, bp, s)?;
            }
            s
        }
        LWRES_OPCODE_GETRDATABYNAME => {
            tcheck_len_longjmp(bp, p + 14, 2)?;
            flags_print(ndo, bp, p)?;
            type_and_class(ndo, bp, p)?;
            nd_print!(ndo, " TTL ")?;
            unsigned_relts_print(ndo, get_be_u32(bp, p + 8)?)?;
            let nrdatas = get_be_u16(bp, p + 12)?;
            let nsigs = get_be_u16(bp, p + 14)?;
            nd_print!(ndo, " {nrdatas}/{nsigs}")?;
            let mut s = p + LWRES_GRBNRESPONSE_LEN;
            s += lwres_printnamelen(ndo, bp, s)?;
            for _ in 0..u32::from(nrdatas) + u32::from(nsigs) {
                s += lwres_printbinlen(ndo, bp, s)?;
            }
            s
        }
        _ => p,
    };
    Ok(Some(s))
}

/// Prints a lightweight resolver packet of `length` bytes.
/// print-lwres.c, lwres_print.
pub fn lwres_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "lwres";
    tcheck_len_longjmp(bp, Packet::AUTHLENGTH, 2)?;
    nd_print!(ndo, " lwres")?;
    let version = get_be_u16(bp, Packet::VERSION)?;
    if ndo.vflag != 0 || version != LWRES_LWPACKETVERSION_0 {
        nd_print!(ndo, " v{version}")?;
    }
    let mut unsupported = false;
    let s = if version != LWRES_LWPACKETVERSION_0 {
        let pkt_len = get_be_u32(bp, Packet::LENGTH)? as usize;
        tcheck_len_longjmp(bp, 0, pkt_len)?;
        pkt_len
    } else {
        let pktflags = get_be_u16(bp, Packet::PKTFLAGS)?;
        let response = pktflags & LWRES_LWPACKETFLAG_RESPONSE != 0;
        let opcode = get_be_u32(bp, Packet::OPCODE)?;
        let name = tok2str_or_else(OPCODE, opcode, |v| format!("#0x{v:x}"));
        nd_print!(ndo, " {name}{}", if response { "" } else { "?" })?;
        if pktflags & !LWRES_LWPACKETFLAG_RESPONSE != 0 {
            nd_print!(ndo, "[0x{pktflags:x}]")?;
        }
        if ndo.vflag > 1 {
            nd_print!(ndo, " (serial:0x{:x}", get_be_u32(bp, Packet::SERIAL)?)?;
            nd_print!(ndo, " result:0x{:x}", get_be_u32(bp, Packet::RESULT)?)?;
            nd_print!(ndo, " recvlen:{}", get_be_u32(bp, Packet::RECVLENGTH)?)?;
            if ndo.vflag > 2 {
                nd_print!(ndo, " authtype:0x{:x}", get_be_u16(bp, Packet::AUTHTYPE)?)?;
                nd_print!(ndo, " authlen:{}", get_be_u16(bp, Packet::AUTHLENGTH)?)?;
            }
            nd_print!(ndo, ")")?;
        }
        unsupported = !matches!(
            opcode,
            LWRES_OPCODE_NOOP
                | LWRES_OPCODE_GETADDRSBYNAME
                | LWRES_OPCODE_GETNAMEBYADDR
                | LWRES_OPCODE_GETRDATABYNAME
        );
        let end = if response {
            response_print(ndo, bp, opcode, Packet::SIZE)?
        } else {
            request_print(ndo, bp, opcode, Packet::SIZE)?
        };
        let Some(end) = end else {
            return nd_print_invalid(ndo);
        };
        end
    };
    let pkt_len = get_be_u32(bp, Packet::LENGTH)?;
    if pkt_len != length {
        nd_print!(ndo, " [len: {pkt_len} != {length}]")?;
    }
    if !unsupported && (s as u64) < u64::from(pkt_len) {
        nd_print!(ndo, "[extra]")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            lwres_print(&mut ndo, data, length).expect("printed");
        }
        String::from_utf8(out).expect("text")
    }

    /// A packet of version 0 with `pktflags`, `opcode` and `body`, its
    /// length field `extra` bytes larger than the data.
    fn packet(pktflags: u16, opcode: u32, body: &[u8], extra: u32) -> Vec<u8> {
        let length = u32::try_from(Packet::SIZE + body.len()).expect("length") + extra;
        let mut data = length.to_be_bytes().to_vec();
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&pktflags.to_be_bytes());
        data.extend_from_slice(&[0, 0, 0, 0x2a]);
        data.extend_from_slice(&opcode.to_be_bytes());
        data.extend_from_slice(&[0; 12]);
        data.extend_from_slice(body);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-lwres.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_lwres.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 15);
        assert_eq!(
            c_struct_size(&source, "lwres_lwpacket") as usize,
            Packet::SIZE
        );
        assert_eq!(
            c_struct_size(&source, "lwres_addr") as usize,
            LWRES_ADDR_LEN
        );
        assert_eq!(values(OPCODE), c_table_values(&source, "opcode", &defines));
    }

    #[test]
    fn a_request_for_addresses_prints_the_types_and_the_name() {
        let mut body = vec![0, 0, 0, 0, 0, 0, 0, 0x07, 0, 3];
        body.extend_from_slice(b"abc\0");
        let data = packet(0, LWRES_OPCODE_GETADDRSBYNAME, &body, 0);
        assert_eq!(
            print(&data, 42, 0),
            " lwres getaddrsbyname? IPv4/6[0x7] abc"
        );
        assert_eq!(
            print(&data, 40, 2),
            " lwres v0 getaddrsbyname? (serial:0x2a result:0x0 recvlen:0) IPv4/6[0x7] abc \
             [len: 42 != 40]"
        );
        // A name without the NUL byte, and a length field longer than the
        // data.
        let mut body = vec![0, 0, 0, 0, 0, 0, 0, 0x01, 0, 2];
        body.extend_from_slice(b"ab!");
        let data = packet(0, LWRES_OPCODE_GETADDRSBYNAME, &body, 2);
        assert_eq!(
            print(&data, 43, 0),
            " lwres getaddrsbyname? IPv4 ab (not NUL-terminated!)[extra]"
        );
    }

    #[test]
    fn a_response_with_addresses_moves_on_by_the_address_size() {
        // One name with no aliases, and two addresses. The IPv4 one has a
        // field of 6 bytes, of which the original moves on over 4.
        let mut body = vec![0, 0, 0, 0, 0, 0, 0, 2, 0, 1, b'x', 0];
        body.extend_from_slice(&[0, 0, 0, 1, 0, 6, 10, 0, 0, 1]);
        body.extend_from_slice(&[0, 0, 0, 9, 0, 2, 0xab, 0xcd]);
        let data = packet(1, LWRES_OPCODE_GETADDRSBYNAME, &body, 0);
        let length = u32::try_from(data.len()).expect("length");
        assert_eq!(
            print(&data, length, 0),
            " lwres getaddrsbyname 0/2 x 10.0.0.1 9/abcd"
        );
        // An IPv6 address of 4 bytes is invalid.
        let mut body = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        body.extend_from_slice(&[0, 0, 0, 2, 0, 4, 1, 2, 3, 4]);
        let data = packet(1, LWRES_OPCODE_GETADDRSBYNAME, &body, 0);
        assert_eq!(print(&data, 49, 0), " lwres getaddrsbyname 0/1  (invalid)");
    }

    #[test]
    fn a_response_with_records_prints_them_in_hex() {
        // Type A in class CHAOS, a TTL of an hour, a record and a
        // signature.
        let mut body = vec![0, 0, 0, 0, 0, 3, 0, 1, 0, 0, 0x0e, 0x10, 0, 1, 0, 1];
        body.extend_from_slice(&[0, 1, b'n', 0, 0, 2, 0xde, 0xad, 0, 1, 0xff]);
        let data = packet(1, LWRES_OPCODE_GETRDATABYNAME, &body, 0);
        let length = u32::try_from(data.len()).expect("length");
        assert_eq!(
            print(&data, length, 0),
            " lwres getrdatabyname A CHAOS TTL 1h 1/1 ndeadff"
        );
    }

    #[test]
    fn another_version_and_an_unknown_operation() {
        let mut data = packet(0, 7, &[], 0);
        data.splice(4..6, [0, 1]);
        assert_eq!(print(&data, 28, 0), " lwres v1");
        let data = packet(0x10, 7, &[], 4);
        assert_eq!(print(&data, 32, 0), " lwres #0x7?[0x10]");
    }
}
