// Copyright (c) 2017, Sabrina Dubroca <sd@queasysnail.net>
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
//   1. Redistributions of source code must retain the above copyright
//      notice, this list of conditions and the following disclaimer.
//   2. Redistributions in binary form must reproduce the above copyright
//      notice, this list of conditions and the following disclaimer in
//      the documentation and/or other materials provided with the
//      distribution.
//   3. The names of the authors may not be used to endorse or promote
//      products derived from this software without specific prior
//      written permission.
//
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.

//! The MACsec header (SecTAG) after an Ethernet header, IEEE 802.1AE.
//! print-macsec.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u32, get_be_u64, get_u8};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{bittok2str_nosep, nd_print_invalid, nd_print_trunc};

const MACSEC_DEFAULT_ICV_LEN: u32 = 16;

// The offsets in `struct macsec_sectag`.
const TCI_AN: usize = 0;
const SHORT_LENGTH: usize = 1;
const PACKET_NUMBER: usize = 2;
const SECURE_CHANNEL_ID: usize = 6;

const MACSEC_TCI_VERSION: u8 = 0x80;
const MACSEC_TCI_ES: u8 = 0x40;
const MACSEC_TCI_SC: u8 = 0x20;
const MACSEC_TCI_SCB: u8 = 0x10;
const MACSEC_TCI_E: u8 = 0x08;
const MACSEC_TCI_C: u8 = 0x04;
const MACSEC_AN_MASK: u8 = 0x03;
const MACSEC_TCI_FLAGS: u8 =
    MACSEC_TCI_ES | MACSEC_TCI_SC | MACSEC_TCI_SCB | MACSEC_TCI_E | MACSEC_TCI_C;
const MACSEC_TCI_CONFID: u8 = MACSEC_TCI_E | MACSEC_TCI_C;
const MACSEC_SL_MASK: u8 = 0x3f;

const MACSEC_SECTAG_LEN_NOSCI: u32 = 6;
const MACSEC_SECTAG_LEN_SCI: u32 = 14;

const MACSEC_FLAG_VALUES: &[(u8, &str)] = &[
    (MACSEC_TCI_E, "E"),
    (MACSEC_TCI_C, "C"),
    (MACSEC_TCI_ES, "S"),
    (MACSEC_TCI_SCB, "B"),
    (MACSEC_TCI_SC, "I"),
];

/// What the caller does after the header, the return value of
/// macsec_print.
#[derive(Debug, PartialEq, Eq)]
pub enum Macsec {
    /// The payload is in the clear and comes next, the negative value.
    Payload,
    /// The payload is encrypted and gets a dump, the value 0.
    Encrypted,
    /// The header is damaged. The caller returns this link-layer header
    /// length.
    Done(u32),
}

/// print-macsec.c, macsec_print_header.
fn macsec_print_header(ndo: &mut Netdissect, sectag: &[u8], short_length: u8) -> PrintResult {
    let tci_an = get_u8(sectag, TCI_AN)?;
    let number = get_be_u32(sectag, PACKET_NUMBER)?;
    let flags = bittok2str_nosep(MACSEC_FLAG_VALUES, u32::from(tci_an & MACSEC_TCI_FLAGS));
    nd_print!(
        ndo,
        "an {}, pn {number}, flags {}",
        tci_an & MACSEC_AN_MASK,
        flags.as_deref().unwrap_or("none")
    )?;
    if short_length != 0 {
        nd_print!(ndo, ", sl {short_length}")?;
    }
    if tci_an & MACSEC_TCI_SC != 0 {
        let sci = get_be_u64(sectag, SECURE_CHANNEL_ID)?;
        nd_print!(ndo, ", sci {sci:016x}")?;
    }
    nd_print!(ndo, ", ")
}

/// Prints the header at the start of `bp` and moves `bp` and the lengths
/// past it. For a payload in the clear the lengths and the end of `bp`
/// lose the ICV at the end of the frame. print-macsec.c, macsec_print.
pub fn macsec_print(
    ndo: &mut Netdissect,
    bp: &mut &[u8],
    lengthp: &mut u32,
    caplenp: &mut u32,
    hdrlenp: &mut u32,
    src: Option<&LladdrInfo>,
    dst: Option<&LladdrInfo>,
) -> Result<Macsec, Stop> {
    let save_protocol = ndo.protocol;
    ndo.protocol = "macsec";
    let result = sectag_print(ndo, bp, lengthp, caplenp, hdrlenp, src, dst);
    // A truncated field ends the packet with the name of this printer.
    if result.is_ok() {
        ndo.protocol = save_protocol;
    }
    result
}

/// The body of macsec_print, which restores the protocol name after it.
fn sectag_print(
    ndo: &mut Netdissect,
    bp: &mut &[u8],
    lengthp: &mut u32,
    caplenp: &mut u32,
    hdrlenp: &mut u32,
    src: Option<&LladdrInfo>,
    dst: Option<&LladdrInfo>,
) -> Result<Macsec, Stop> {
    let sectag: &[u8] = bp;
    let length = *lengthp;
    let caplen = *caplenp;
    let done = Macsec::Done(hdrlenp.wrapping_add(caplen));

    // The whole header has to be in the capture.
    if caplen < MACSEC_SECTAG_LEN_NOSCI || length < MACSEC_SECTAG_LEN_NOSCI {
        nd_print_trunc(ndo)?;
        return Ok(done);
    }
    let tci_an = get_u8(sectag, TCI_AN)?;
    let sectag_len = if tci_an & MACSEC_TCI_SC != 0 {
        if caplen < MACSEC_SECTAG_LEN_SCI || length < MACSEC_SECTAG_LEN_SCI {
            nd_print_trunc(ndo)?;
            return Ok(done);
        }
        MACSEC_SECTAG_LEN_SCI
    } else {
        MACSEC_SECTAG_LEN_NOSCI
    };

    let short_length = get_u8(sectag, SHORT_LENGTH)?;
    if short_length & !MACSEC_SL_MASK != 0 || tci_an & MACSEC_TCI_VERSION != 0 {
        nd_print_invalid(ndo)?;
        return Ok(done);
    }
    let short_length = short_length & MACSEC_SL_MASK;
    if ndo.eflag != 0 {
        macsec_print_header(ndo, sectag, short_length)?;
    }

    *bp = sectag.get(sectag_len as usize..).unwrap_or_default();
    *hdrlenp = hdrlenp.wrapping_add(sectag_len);
    *lengthp = lengthp.wrapping_sub(sectag_len);
    *caplenp = caplenp.wrapping_sub(sectag_len);

    if tci_an & MACSEC_TCI_CONFID != 0 {
        // The payload is encrypted. Without -e nobody printed the
        // link-layer addresses and the header yet.
        if ndo.eflag == 0 {
            if let (Some(src), Some(dst)) = (src, dst) {
                let src = src.string(ndo)?;
                let dst = dst.string(ndo)?;
                nd_print!(ndo, "{src} > {dst} ")?;
            }
            nd_print!(ndo, "802.1AE MACsec, ")?;
            macsec_print_header(ndo, sectag, short_length)?;
        }
        return Ok(Macsec::Encrypted);
    }

    // The payload is in the clear. The ICV at the end of the frame is no
    // payload for the caller, so the lengths and the end of the captured
    // bytes lose it.
    if *lengthp < MACSEC_DEFAULT_ICV_LEN || *caplenp < MACSEC_DEFAULT_ICV_LEN {
        nd_print_trunc(ndo)?;
        return Ok(done);
    }
    *lengthp -= MACSEC_DEFAULT_ICV_LEN;
    *caplenp -= MACSEC_DEFAULT_ICV_LEN;
    let end = bp.len().saturating_sub(MACSEC_DEFAULT_ICV_LEN as usize);
    *bp = bp.get(..end).unwrap_or_default();

    // A nonzero short length is the length of the secure data, which
    // must fit in what is left.
    let short_length = u32::from(short_length);
    if short_length != 0 {
        if short_length > *lengthp || short_length > *caplenp {
            nd_print_trunc(ndo)?;
            return Ok(done);
        }
        *lengthp = (*lengthp).min(short_length);
        *caplenp = (*caplenp).min(short_length);
    }
    Ok(Macsec::Payload)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::addrtoname::get_etheraddr_string;
    use crate::pcap::{PacketHeader, Timeval};
    use crate::print_ether::ether_if_print;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    /// What macsec_print gave back, with the lengths after it.
    #[derive(Debug, PartialEq)]
    struct Run {
        out: String,
        result: Macsec,
        rest: usize,
        length: u32,
        caplen: u32,
        hdrlen: u32,
    }

    /// Runs macsec_print on `sectag` after a 14-byte Ethernet header, with
    /// a frame length `length` and the addresses of `HEADER`.
    fn run(sectag: &[u8], length: u32, eflag: u32) -> Run {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.eflag = eflag;
        ndo.protocol = "ether";
        let src = LladdrInfo {
            addr_string: get_etheraddr_string,
            addr: &HEADER[6..],
        };
        let dst = LladdrInfo {
            addr_string: get_etheraddr_string,
            addr: &HEADER,
        };
        let mut bp = sectag;
        let (mut length, mut caplen, mut hdrlen) = (length, sectag.len() as u32, 14);
        let result = macsec_print(
            &mut ndo,
            &mut bp,
            &mut length,
            &mut caplen,
            &mut hdrlen,
            Some(&src),
            Some(&dst),
        )
        .expect("no truncation");
        assert_eq!(ndo.protocol, "ether");
        Run {
            out: String::from_utf8(out).expect("text"),
            result,
            rest: bp.len(),
            length,
            caplen,
            hdrlen,
        }
    }

    const HEADER: [u8; 12] = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2];

    /// A header without the SCI, with packet number 258, and `payload`
    /// bytes after it, the last 16 of them the ICV.
    fn sectag(tci_an: u8, short_length: u8, payload: usize) -> Vec<u8> {
        let mut p = vec![tci_an, short_length, 0, 0, 1, 2];
        p.resize(6 + payload, 0xaa);
        p
    }

    #[test]
    fn constants_and_flags_match_the_original() {
        let source = read("print-macsec.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_macsec.rs"));
        assert_eq!(constants.len(), 15);
        // The field offsets of struct macsec_sectag have no defines.
        let fields = [
            "TCI_AN",
            "SHORT_LENGTH",
            "PACKET_NUMBER",
            "SECURE_CHANNEL_ID",
        ];
        for (name, value) in constants
            .into_iter()
            .filter(|(name, _)| !fields.contains(name))
        {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (name, value) in [
            ("MACSEC_TCI_FLAGS", MACSEC_TCI_FLAGS),
            ("MACSEC_TCI_CONFID", MACSEC_TCI_CONFID),
        ] {
            assert_eq!(defines.get(name), Some(&u64::from(value)), "{name}");
        }
        assert_eq!(
            values(MACSEC_FLAG_VALUES),
            c_table_values(&source, "macsec_flag_values", &defines)
        );
    }

    #[test]
    fn short_headers_are_cut() {
        // Five captured bytes, and the 14 bytes that the SCI needs.
        let short = run(&sectag(0, 0, 0)[..5], 100, 1);
        assert_eq!(
            (short.out.as_str(), short.result),
            (" [|macsec]", Macsec::Done(19))
        );
        let sci = run(&sectag(MACSEC_TCI_SC, 0, 4), 10, 1);
        assert_eq!(
            (sci.out.as_str(), sci.result),
            (" [|macsec]", Macsec::Done(24))
        );
        // The frame length counts too.
        let length = run(&sectag(0, 0, 4), 5, 1);
        assert_eq!(
            (length.out.as_str(), length.result),
            (" [|macsec]", Macsec::Done(24))
        );
    }

    #[test]
    fn version_and_high_short_length_bits_are_invalid() {
        for (tci_an, short_length) in [(MACSEC_TCI_VERSION, 0), (0, 0x40), (0, 0x80)] {
            let r = run(&sectag(tci_an, short_length, 20), 26, 1);
            assert_eq!((r.out.as_str(), r.result), (" (invalid)", Macsec::Done(40)));
        }
    }

    #[test]
    fn encrypted_payloads_are_left_to_the_caller() {
        let mut p = vec![MACSEC_TCI_SC | MACSEC_TCI_E | 3, 5, 0, 0, 1, 2];
        p.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 0xaa, 0xbb]);
        let header = "an 3, pn 258, flags EI, sl 5, sci 0102030405060708, ";
        let with_e = run(&p, 16, 1);
        assert_eq!(
            with_e,
            Run {
                out: header.into(),
                result: Macsec::Encrypted,
                rest: 2,
                length: 2,
                caplen: 2,
                hdrlen: 28,
            }
        );
        // Without -e the addresses and the name come first.
        let without_e = run(&p, 16, 0);
        assert_eq!(
            without_e.out,
            format!("00:00:00:00:00:02 > 00:00:00:00:00:01 802.1AE MACsec, {header}")
        );
        // Changed text alone counts as encrypted.
        let changed = run(&sectag(MACSEC_TCI_C, 0, 0), 6, 1);
        assert_eq!(
            (changed.out.as_str(), changed.result),
            ("an 0, pn 258, flags C, ", Macsec::Encrypted)
        );
    }

    #[test]
    fn clear_payloads_lose_the_icv() {
        let r = run(&sectag(MACSEC_TCI_ES | MACSEC_TCI_SCB, 0, 20), 26, 1);
        assert_eq!(
            r,
            Run {
                out: "an 0, pn 258, flags SB, ".into(),
                result: Macsec::Payload,
                rest: 4,
                length: 4,
                caplen: 4,
                hdrlen: 20,
            }
        );
        // Without the ICV the header is cut.
        let short = run(&sectag(0, 0, 15), 21, 0);
        assert_eq!(
            (short.out.as_str(), short.result),
            (" [|macsec]", Macsec::Done(35))
        );
        // A frame longer than the capture.
        let capture = run(&sectag(0, 0, 15), 100, 0);
        assert_eq!(
            (capture.out.as_str(), capture.result),
            (" [|macsec]", Macsec::Done(35))
        );
    }

    #[test]
    fn the_short_length_limits_the_payload() {
        let r = run(&sectag(0, 2, 20), 26, 1);
        assert_eq!(
            (r.out.as_str(), r.result, r.rest, r.length, r.caplen),
            ("an 0, pn 258, flags none, sl 2, ", Macsec::Payload, 4, 2, 2)
        );
        let long = run(&sectag(0, 5, 20), 26, 0);
        assert_eq!(
            (long.out.as_str(), long.result),
            (" [|macsec]", Macsec::Done(40))
        );
    }

    /// Prints a MACsec frame with ether_if_print.
    fn ether(payload: &[u8], eflag: u32) -> (String, u32) {
        let mut frame = HEADER.to_vec();
        frame.extend_from_slice(&[0x88, 0xe5]);
        frame.extend_from_slice(payload);
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.eflag = eflag;
        let h = PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: frame.len() as u32,
            len: frame.len() as u32,
        };
        if let Err(Stop::Truncated) = ether_if_print(&mut ndo, &h, &frame) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        let hdrlen = ndo.ll_hdr_len;
        (String::from_utf8(out).expect("text"), hdrlen)
    }

    #[test]
    fn ethernet_goes_on_after_the_header() {
        // An encrypted payload gets a dump.
        let (out, hdrlen) = ether(&sectag(MACSEC_TCI_E, 0, 2), 0);
        assert_eq!(
            out,
            format!(
                "00:00:00:00:00:02 > 00:00:00:00:00:01 802.1AE MACsec, an 0, pn 258, flags E, \
                 \n\t0x0000: {:<40}  ..",
                " aaaa"
            )
        );
        assert_eq!(hdrlen, 20);
        // A short length of one leaves no room for the type.
        let (out, hdrlen) = ether(&sectag(0, 1, 18), 0);
        assert_eq!((out.as_str(), hdrlen), (" [caplen 1 < 2]", 20));
        // The type is read from the bytes before the ICV.
        assert_eq!(ether(&sectag(0, 0, 17), 0).0, " [|ether]");
        // A damaged header ends the frame.
        let (out, hdrlen) = ether(&sectag(MACSEC_TCI_VERSION, 0, 18), 1);
        assert_eq!(
            (out.as_str(), hdrlen),
            (
                "00:00:00:00:00:02 > 00:00:00:00:00:01, ethertype 802.1AE MACsec (0x88e5), \
                 length 38:  (invalid)",
                38
            )
        );
    }
}
