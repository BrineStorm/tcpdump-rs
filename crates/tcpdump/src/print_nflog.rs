// Copyright (c) 2013, Petar Alilovic,
// Faculty of Electrical Engineering and Computing, University of Zagreb
// All rights reserved
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// * Redistributions of source code must retain the above copyright notice,
//	 this list of conditions and the following disclaimer.
// * Redistributions in binary form must reproduce the above copyright
//	 notice, this list of conditions and the following disclaimer in the
//	 documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR ANY
// DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
// DAMAGE.

//! The NFLOG header of Linux netfilter. print-nflog.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_le_u16, get_u8, ttest_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::util_print::{nd_print_trunc, tok2str};

/// The TLV that contains the packet.
const NFULA_PAYLOAD: u16 = 9;

/// The address families of the NFLOG link type, which are those of Linux on
/// every system.
const NFLOG_AF_INET: u8 = 2;
const NFLOG_AF_INET6: u8 = 10;

const NFLOG_VALUES: &[(u8, &str)] = &[(NFLOG_AF_INET, "IPv4"), (NFLOG_AF_INET6, "IPv6")];

/// struct nflog_hdr. Big-endian.
struct Hdr;

impl Hdr {
    const FAMILY: usize = 0;
    const VERSION: usize = 1;
    const RID: usize = 2;
    /// NFLOG_HDR_LEN.
    const SIZE: u32 = 4;
}

/// struct nflog_tlv. The length and the type are in the byte order of the
/// host that wrote the file. The original reads them with GET_HE_U_2, and
/// its expected output comes from a little-endian host.
struct Tlv;

impl Tlv {
    const LENGTH: usize = 0;
    const TYPE: usize = 2;
    /// NFLOG_TLV_LEN.
    const SIZE: u16 = 4;
}

/// print-nflog.c, nflog_hdr_print.
fn nflog_hdr_print(ndo: &mut Netdissect, hdr: &[u8], length: u32) -> PrintResult {
    let version = get_u8(hdr, Hdr::VERSION)?;
    let rid = get_be_u16(hdr, Hdr::RID)?;
    nd_print!(ndo, "version {version}, resource ID {rid}")?;
    let family = get_u8(hdr, Hdr::FAMILY)?;
    if ndo.qflag == 0 {
        let name = tok2str(NFLOG_VALUES, family).unwrap_or("Unknown");
        nd_print!(ndo, ", family {name} ({family})")?;
    } else {
        match tok2str(NFLOG_VALUES, family) {
            Some(name) => nd_print!(ndo, ", {name}")?,
            None => nd_print!(ndo, ", Unknown NFLOG (0x{family:02x})")?,
        }
    }
    nd_print!(ndo, ", length {length}: ")
}

/// Prints the NFLOG header, skips its TLVs and prints the packet in the
/// payload TLV. print-nflog.c, nflog_if_print.
pub fn nflog_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let hdr = p;
    let mut h_size = Hdr::SIZE as u16;
    let mut caplen = h.caplen;
    let mut length = h.len;
    ndo.protocol = "nflog";
    if caplen < Hdr::SIZE {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return Ok(());
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(Hdr::SIZE);
    if !ttest_len(hdr, 0, Hdr::SIZE as usize) {
        return nd_print_trunc(ndo);
    }
    let version = get_u8(hdr, Hdr::VERSION)?;
    if version != 0 {
        return nd_print!(ndo, "version {version} (unknown)");
    }
    if ndo.eflag != 0 {
        nflog_hdr_print(ndo, hdr, length)?;
    }
    let mut off = Hdr::SIZE as usize;
    length = length.wrapping_sub(Hdr::SIZE);
    caplen -= Hdr::SIZE;
    // The sizes wrap like the unsigned variables of the original.
    let mut truncated = false;
    while length > 0 {
        if caplen < u32::from(Tlv::SIZE) {
            truncated = true;
            break;
        }
        if !ttest_len(p, off, usize::from(Tlv::SIZE)) {
            truncated = true;
            break;
        }
        let mut size = get_le_u16(p, off + Tlv::LENGTH)?;
        if size % 4 != 0 {
            size = size.wrapping_add(4 - size % 4);
        }
        if size < Tlv::SIZE || caplen < u32::from(size) {
            truncated = true;
            break;
        }
        if get_le_u16(p, off + Tlv::TYPE)? == NFULA_PAYLOAD {
            off += usize::from(Tlv::SIZE);
            h_size = h_size.wrapping_add(Tlv::SIZE);
            length = length.wrapping_sub(u32::from(Tlv::SIZE));
            caplen -= u32::from(Tlv::SIZE);
            break;
        }
        off += usize::from(size);
        h_size = h_size.wrapping_add(size);
        length = length.wrapping_sub(u32::from(size));
        caplen -= u32::from(size);
    }
    if truncated {
        nd_print_trunc(ndo)?;
    } else {
        let packet = after(p, off);
        match get_u8(hdr, Hdr::FAMILY)? {
            NFLOG_AF_INET => ip_print(ndo, packet, length)?,
            NFLOG_AF_INET6 => ip6_print(ndo, packet, length)?,
            _ => {
                if ndo.eflag == 0 {
                    nflog_hdr_print(ndo, hdr, length.wrapping_add(Hdr::SIZE))?;
                }
                if ndo.suppress_default_print == 0 {
                    nd_default_print(ndo, packet, caplen)?;
                }
            }
        }
    }
    ndo.ll_hdr_len = ndo
        .ll_hdr_len
        .wrapping_add(u32::from(h_size).wrapping_sub(Hdr::SIZE));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], len: u32, eflag: u32, qflag: u32) -> (String, u32) {
        let mut out = Vec::new();
        let ll_hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.eflag = eflag;
            ndo.qflag = qflag;
            let caplen = u32::try_from(data.len()).expect("length");
            let h = PacketHeader {
                caplen,
                len,
                ..PacketHeader::default()
            };
            let result = nflog_if_print(&mut ndo, &h, data);
            assert!(result.is_ok());
            ll_hdr_len = ndo.ll_hdr_len;
        }
        (String::from_utf8(out).expect("text"), ll_hdr_len)
    }

    fn whole(data: &[u8], eflag: u32, qflag: u32) -> (String, u32) {
        print(
            data,
            u32::try_from(data.len()).expect("length"),
            eflag,
            qflag,
        )
    }

    #[test]
    fn constants_tables_and_sizes_match_the_original() {
        let source = read("print-nflog.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_nflog.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 3);
        assert_eq!(
            c_table_values(&source, "nflog_values", &defines),
            values(NFLOG_VALUES)
        );
        assert_eq!(c_struct_size(&source, "nflog_hdr"), Hdr::SIZE);
        assert_eq!(c_struct_size(&source, "nflog_tlv"), u32::from(Tlv::SIZE));
    }

    #[test]
    fn the_header_and_a_cut_frame() {
        assert_eq!(whole(&[2, 0, 0], 0, 0), (" [|nflog]".to_owned(), 3));
        assert_eq!(
            whole(&[2, 1, 0, 0], 0, 0),
            ("version 1 (unknown)".to_owned(), 4)
        );
        // A TLV that does not fit.
        assert_eq!(
            whole(&[2, 0, 0, 7, 8, 0, 1, 0, 0, 0], 1, 0),
            (
                "version 0, resource ID 7, family IPv4 (2), length 10:  [|nflog]".to_owned(),
                4
            )
        );
    }

    #[test]
    fn tlvs_are_skipped_up_to_the_payload() {
        // A mark TLV of 5 bytes padded to 8, then the payload TLV, also
        // padded.
        let mut data = vec![7, 0, 0, 1];
        data.extend_from_slice(&[5, 0, 2, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&[6, 0, 9, 0, 0xab, 0xcd, 0, 0]);
        let (out, ll_hdr_len) = whole(&data, 0, 1);
        assert!(
            out.starts_with(
                "version 0, resource ID 1, Unknown NFLOG (0x07), length 8: \n\t0x0000:  abcd 0000"
            ),
            "{out}"
        );
        assert_eq!(ll_hdr_len, 16);
        let (out, _) = whole(&data, 1, 0);
        assert!(
            out.starts_with(
                "version 0, resource ID 1, family Unknown (7), length 20: \n\t0x0000:  abcd 0000"
            ),
            "{out}"
        );
    }
}
