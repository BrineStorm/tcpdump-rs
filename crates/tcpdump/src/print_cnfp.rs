//	$OpenBSD: print-cnfp.c,v 1.2 1998/06/25 20:26:59 mickey Exp $
//
// Copyright (c) 1998 Michael Shalayeff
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
//	This product includes software developed by Michael Shalayeff.
// 4. The name of the author may not be used to endorse or promote products
//    derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
// IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
// NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Cisco NetFlow protocol
//
// See
//
//    https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html#wp1005892

//! Cisco NetFlow of versions 1, 5 and 6. print-cnfp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::addrtostr;
use crate::extract::{get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::ipproto::{IPPROTO_TCP, netdb_protoname};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, tcheck, trunc_here};
use crate::print_tcp::TCP_FLAG_VALUES;
use crate::util_print::bittok2str_nosep;

/// The size of struct nfhdr_v1. The headers of versions 5 and 6 add the
/// sequence number and 4 more bytes.
const NFHDR_V1_LEN: usize = 16;
const NFHDR_V5_LEN: usize = 24;
/// The offset of `sequence` in struct nfhdr_v5 and nfhdr_v6.
const NFHDR_SEQUENCE: usize = 16;

/// The size of struct nfrec_v1. The records of versions 5 and 6 end with
/// the next hop inside the peer.
const NFREC_V1_LEN: usize = 48;
const NFREC_V5_LEN: usize = 52;

// The offsets shared by the records of all versions.
const NR_SRC_INA: usize = 0;
const NR_DST_INA: usize = 4;
const NR_NHOP_INA: usize = 8;
const NR_PACKETS: usize = 16;
const NR_OCTETS: usize = 20;
const NR_START_TIME: usize = 24;
const NR_LAST_TIME: usize = 28;
const NR_SRCPORT: usize = 32;
const NR_DSTPORT: usize = 34;
const NR_PROTO: usize = 38;
const NR_TOS: usize = 39;

/// `tcp_flags` moved in front of `proto` after version 1.
const NR_V1_TCP_FLAGS: usize = 40;
const NR_V5_TCP_FLAGS: usize = 37;
// The offsets of versions 5 and 6 alone.
const NR_SRC_AS: usize = 40;
const NR_DST_AS: usize = 42;
const NR_SRC_MASK: usize = 44;
const NR_DST_MASK: usize = 45;
/// `flags` of version 6, which version 5 keeps as padding.
const NR_V6_FLAGS: usize = 46;

/// Prints a NetFlow datagram. print-cnfp.c, cnfp_print.
pub fn cnfp_print(ndo: &mut Netdissect, cp: &[u8]) -> PrintResult {
    ndo.protocol = "cnfp";
    let ver = get_be_u16(cp, 0)?;
    match ver {
        1 | 5 | 6 => trunc_here(ndo, |ndo| cnfp_v_print(ndo, cp, ver)),
        _ => nd_print!(ndo, "NetFlow v{ver:x}"),
    }
}

/// The three printers of the original, cnfp_v1_print, cnfp_v5_print and
/// cnfp_v6_print, differ only in the fields that each version has.
fn cnfp_v_print(ndo: &mut Netdissect, cp: &[u8], ver: u16) -> Result<(), Goto> {
    let v1 = ver == 1;
    let (header_len, record_len) = if v1 {
        (NFHDR_V1_LEN, NFREC_V1_LEN)
    } else {
        (NFHDR_V5_LEN, NFREC_V5_LEN)
    };
    tcheck(cp, 0, header_len)?;
    // The original reads the 16-bit count as 32 bits, so the upper half of
    // the uptime ends up in the number of records.
    let mut nrecs = get_be_u32(cp, 2)?;
    let uptime = get_be_u32(cp, 4)?;
    let (utc_sec, utc_nsec) = (get_be_u32(cp, 8)?, get_be_u32(cp, 12)?);
    nd_print!(
        ndo,
        "NetFlow v{ver:x}, {}.{:03} uptime, {utc_sec}.{utc_nsec:09}, ",
        uptime / 1000,
        uptime % 1000
    )?;
    if !v1 {
        nd_print!(ndo, "#{}, ", get_be_u32(cp, NFHDR_SEQUENCE)?)?;
    }
    nd_print!(ndo, "{nrecs:2} recs")?;

    let mut nr = header_len;
    while nrecs != 0 {
        tcheck(cp, nr, record_len)?;
        let (start, last) = (
            get_be_u32(cp, nr + NR_START_TIME)?,
            get_be_u32(cp, nr + NR_LAST_TIME)?,
        );
        nd_print!(
            ndo,
            "\n  started {}.{:03}, last {}.{:03}",
            start / 1000,
            start % 1000,
            last / 1000,
            last % 1000
        )?;
        let (src_mask_as, dst_mask_as) = if v1 {
            (String::new(), String::new())
        } else {
            (
                format!(
                    "/{}:{}",
                    get_u8(cp, nr + NR_SRC_MASK)?,
                    get_be_u16(cp, nr + NR_SRC_AS)?
                ),
                format!(
                    "/{}:{}",
                    get_u8(cp, nr + NR_DST_MASK)?,
                    get_be_u16(cp, nr + NR_DST_AS)?
                ),
            )
        };
        let src = ipv4(cp, nr + NR_SRC_INA)?;
        let srcport = get_be_u16(cp, nr + NR_SRCPORT)?;
        nd_print!(ndo, "\n    {src}{src_mask_as}:{srcport} ")?;
        let dst = ipv4(cp, nr + NR_DST_INA)?;
        let dstport = get_be_u16(cp, nr + NR_DSTPORT)?;
        nd_print!(ndo, "> {dst}{dst_mask_as}:{dstport} ")?;
        nd_print!(ndo, ">> {}\n    ", ipv4(cp, nr + NR_NHOP_INA)?)?;

        let proto = get_u8(cp, nr + NR_PROTO)?;
        match netdb_protoname(proto) {
            Some(name) if ndo.nflag == 0 => nd_print!(ndo, "{name} ")?,
            _ => nd_print!(ndo, "{proto} ")?,
        }
        // The TCP flags count only for TCP.
        if proto == IPPROTO_TCP {
            let flags_at = if v1 { NR_V1_TCP_FLAGS } else { NR_V5_TCP_FLAGS };
            let flags = get_u8(cp, nr + flags_at)?;
            if flags != 0 {
                let names = bittok2str_nosep(TCP_FLAG_VALUES, flags.into()).unwrap_or_default();
                nd_print!(ndo, "{names} ")?;
            }
        }
        let encaps = if ver == 6 {
            let flags = get_be_u16(cp, nr + NR_V6_FLAGS)?;
            format!("({}<>{} encaps)", flags >> 8, flags & 0xff)
        } else {
            String::new()
        };
        let tos = get_u8(cp, nr + NR_TOS)?;
        let packets = get_be_u32(cp, nr + NR_PACKETS)?;
        let octets = get_be_u32(cp, nr + NR_OCTETS)?;
        nd_print!(ndo, "tos {tos}, {packets} ({octets} octets) {encaps}")?;
        nr += record_len;
        nrecs -= 1;
    }
    Ok(())
}

/// An IPv4 address of the record in dotted notation, through intoa.
fn ipv4(cp: &[u8], offset: usize) -> Result<String, Goto> {
    let bytes = get_bytes(cp, offset, 4)?;
    let mut addr = [0; 4];
    addr.copy_from_slice(bytes);
    Ok(addrtostr(addr))
}
