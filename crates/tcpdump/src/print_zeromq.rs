// Copyright (c) 2013 The TCPDUMP project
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
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! ZeroMQ Message Transport Protocol (ZMTP) printer, after
//! print-zeromq.c. ZMTP/1.0 follows https://rfc.zeromq.org/spec/13/ and
//! runs over TCP or in the data of PGM.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u64, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print_ascii::hex_and_ascii_print;
use crate::util_print::bittok2str;

/// The bytes of a body that -v prints.
const VBYTES: u32 = 128;

/// print-zeromq.c, flags_bm.
const FLAGS_BM: &[(u32, &str)] = &[
    (0x01, "MORE"),
    (0x02, "R1"),
    (0x04, "R2"),
    (0x08, "R3"),
    (0x10, "R4"),
    (0x20, "R5"),
    (0x40, "R6"),
    (0x80, "R7"),
];

/// Prints the frame at `cp` of `data`, where the frames end at `ep`, and
/// gives the offset of the next frame. A frame cut short ends the packet.
/// print-zeromq.c, zmtp1_print_frame.
fn zmtp1_print_frame(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    ep: usize,
) -> Result<usize, Stop> {
    nd_print!(ndo, "\n\t")?;
    let (header_len, declared) = match get_u8(data, cp)? {
        0xff => {
            nd_print!(ndo, " frame flags+body (64-bit) length")?;
            tcheck_len_longjmp(data, cp, 9)?;
            let declared = get_be_u64(data, cp + 1)?;
            nd_print!(ndo, " {declared}")?;
            (9, declared)
        }
        length => {
            nd_print!(ndo, " frame flags+body  (8-bit) length {length}")?;
            (1, u64::from(length))
        }
    };
    let body = cp + header_len;
    if declared == 0 {
        return Ok(body);
    }
    tcheck_len_longjmp(data, cp, header_len + 1)?;
    let flags = get_u8(data, body)?;
    // The original counts with pointers, which wrap where the frames end
    // before the header.
    let captured = (ep as u64).wrapping_sub(body as u64);
    if declared > captured {
        nd_print!(ndo, " ({captured} captured)")?;
    }
    nd_print!(ndo, ", flags 0x{flags:02x}")?;

    if ndo.vflag != 0 {
        let names = bittok2str(FLAGS_BM, flags.into());
        nd_print!(ndo, " ({})", names.as_deref().unwrap_or("none"))?;
        let mut printed = captured.min(declared);
        if ndo.vflag == 1 {
            printed = printed.min(u64::from(VBYTES) + 1);
        }
        if printed > 1 {
            nd_print!(ndo, ", first {} byte(s) of body:", printed - 1)?;
            // The original passes the count as an unsigned int.
            let count = (printed - 1) as u32;
            hex_and_ascii_print(ndo, "\n\t ", after(data, body + 1), count)?;
        }
    }

    // The original checks the body before it moves to the next frame,
    // so that a huge length cannot wrap around.
    let declared = usize::try_from(declared).map_err(|_| Truncated)?;
    tcheck_len_longjmp(data, body, declared)?;
    Ok(body + declared)
}

/// Prints the frames of a ZMTP/1.0 stream `cp` of `len` bytes over TCP.
/// print-zeromq.c, zmtp1_print.
pub fn zmtp1_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let ep = cp.len().min(usize::try_from(len).unwrap_or(usize::MAX));
    ndo.protocol = "zmtp1";
    nd_print!(ndo, ": ZMTP/1.0")?;
    let mut at = 0;
    while at < ep {
        at = zmtp1_print_frame(ndo, cp, at, ep)?;
    }
    Ok(())
}

/// Prints the offset of the first frame in a PGM datagram and the part
/// before it, and gives the offset of that frame. print-zeromq.c,
/// zmtp1_print_intermediate_part.
fn zmtp1_print_intermediate_part(ndo: &mut Netdissect, cp: &[u8], len: u32) -> Result<usize, Stop> {
    let mut frame_offset = u32::from(get_be_u16(cp, 0)?);
    nd_print!(ndo, "\n\t frame offset 0x{frame_offset:04x}")?;
    let part = after(cp, 2);
    let remaining_len = u32::try_from(part.len()).unwrap_or(u32::MAX);

    if frame_offset == 0xffff {
        // Always within the declared length, which may be short like in
        // the original.
        frame_offset = len.wrapping_sub(2);
    } else if 2 + frame_offset > len {
        nd_print!(ndo, " (exceeds datagram declared length)")?;
        return Err(Truncated.into());
    }

    if frame_offset != 0 {
        nd_print!(ndo, "\n\t frame intermediate part, {frame_offset} bytes")?;
        if frame_offset > remaining_len {
            nd_print!(ndo, " ({remaining_len} captured)")?;
        }
        if ndo.vflag != 0 {
            let mut len_printed = frame_offset.min(remaining_len);
            if ndo.vflag == 1 {
                len_printed = len_printed.min(VBYTES);
            }
            if len_printed > 1 {
                nd_print!(ndo, ", first {len_printed} byte(s):")?;
                hex_and_ascii_print(ndo, "\n\t ", part, len_printed)?;
            }
        }
    }
    let frame_offset = usize::try_from(frame_offset).unwrap_or(usize::MAX);
    Ok(frame_offset.saturating_add(2))
}

/// Prints the ZMTP/1.0 data `cp` of a PGM datagram of `len` bytes.
/// print-zeromq.c, zmtp1_datagram_print.
pub fn zmtp1_datagram_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let ep = cp.len().min(usize::try_from(len).unwrap_or(usize::MAX));
    ndo.protocol = "zmtp1";
    let mut at = zmtp1_print_intermediate_part(ndo, cp, len)?;
    while at < ep {
        at = zmtp1_print_frame(ndo, cp, at, ep)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-zeromq.c");
        let defines = c_constants(&[&source]);
        assert_eq!(defines["VBYTES"], u64::from(VBYTES));
        assert_eq!(
            c_table_values(&source, "flags_bm", &defines),
            values(FLAGS_BM)
        );
    }

    /// The output of `printer` for `data` with the length `len`.
    fn output(
        printer: fn(&mut Netdissect, &[u8], u32) -> PrintResult,
        data: &[u8],
        len: u32,
        vflag: u32,
    ) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = printer(&mut ndo, data, len) {
                let protocol = ndo.protocol;
                nd_print!(ndo, " [|{protocol}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn stream(data: &[u8], vflag: u32) -> String {
        let len = u32::try_from(data.len()).expect("small");
        output(zmtp1_print, data, len, vflag)
    }

    fn datagram(data: &[u8], len: u32, vflag: u32) -> String {
        output(zmtp1_datagram_print, data, len, vflag)
    }

    /// A line of the hex dump of the original with the offset 0.
    fn hex_line(hex: &str, text: &str) -> String {
        format!("\n\t 0x0000: {hex:<40}  {text}")
    }

    #[test]
    fn frames() {
        let data = [
            3, 1, b'h', b'i', 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 2, 0x80, b'x',
        ];
        assert_eq!(
            stream(&data, 0),
            ": ZMTP/1.0\n\t frame flags+body  (8-bit) length 3, flags 0x01\
             \n\t frame flags+body  (8-bit) length 0\
             \n\t frame flags+body (64-bit) length 2, flags 0x80"
        );
        assert_eq!(
            stream(&data, 1),
            format!(
                ": ZMTP/1.0\n\t frame flags+body  (8-bit) length 3, flags 0x01 (MORE), \
                 first 2 byte(s) of body:{}\
                 \n\t frame flags+body  (8-bit) length 0\
                 \n\t frame flags+body (64-bit) length 2, flags 0x80 (R7), \
                 first 1 byte(s) of body:{}",
                hex_line(" 6869", "hi"),
                hex_line(" 78", "x")
            )
        );
        assert!(stream(&[1, 0xff], 1).ends_with("flags 0xff (MORE, R1, R2, R3, R4, R5, R6, R7)"));
        assert!(stream(&[1, 0], 1).ends_with("flags 0x00 (none)"));
    }

    #[test]
    fn bodies_cut_short() {
        assert_eq!(
            stream(&[5, 2, 1], 0),
            ": ZMTP/1.0\n\t frame flags+body  (8-bit) length 5 (2 captured), flags 0x02 [|zmtp1]"
        );
        // A length that wraps around when added to the offset.
        let data = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf7, 1, 2];
        assert_eq!(
            stream(&data, 0),
            ": ZMTP/1.0\n\t frame flags+body (64-bit) length 18446744073709551607 \
             (2 captured), flags 0x01 [|zmtp1]"
        );
        assert!(stream(&data[..8], 0).ends_with("(64-bit) length [|zmtp1]"));
        assert!(stream(&[3], 0).ends_with("(8-bit) length 3 [|zmtp1]"));
        assert_eq!(stream(&[], 0), ": ZMTP/1.0");
    }

    #[test]
    fn declared_length_shorter_than_the_capture() {
        // The body counts up to the declared length only.
        let data = [3, 1, b'a', b'b'];
        assert_eq!(
            output(zmtp1_print, &data, 2, 1),
            (": ZMTP/1.0\n\t frame flags+body  (8-bit) length 3 (1 captured), flags 0x01 (MORE)")
        );
        // The original subtracts pointers, which wrap below the header.
        let data = [0xff, 0, 0, 0, 0, 0, 0, 0, 2, 0, b'x'];
        assert_eq!(
            output(zmtp1_print, &data, 4, 1),
            format!(
                ": ZMTP/1.0\n\t frame flags+body (64-bit) length 2, flags 0x00 (none), \
                 first 1 byte(s) of body:{}",
                hex_line(" 78", "x")
            )
        );
    }

    #[test]
    fn long_bodies() {
        let mut data = vec![0xff, 0, 0, 0, 0, 0, 0, 0, 201, 0];
        data.extend([b'z'; 200]);
        assert!(stream(&data, 1).contains(", first 128 byte(s) of body:"));
        assert!(stream(&data, 2).contains(", first 200 byte(s) of body:"));
    }

    #[test]
    fn intermediate_parts() {
        assert_eq!(
            datagram(&[0, 0, 1, 0], 4, 1),
            "\n\t frame offset 0x0000\n\t frame flags+body  (8-bit) length 1, flags 0x00 (none)"
        );
        assert_eq!(
            datagram(&[0, 3, b'a', b'b', b'c', 1, 0], 7, 1),
            format!(
                "\n\t frame offset 0x0003\n\t frame intermediate part, 3 bytes, \
                 first 3 byte(s):{}\
                 \n\t frame flags+body  (8-bit) length 1, flags 0x00 (none)",
                hex_line(" 6162 63", "abc")
            )
        );
        assert_eq!(
            datagram(&[0xff, 0xff, 1, 2, 3, 4], 6, 0),
            "\n\t frame offset 0xffff\n\t frame intermediate part, 4 bytes"
        );
        assert_eq!(
            datagram(&[0, 10, 1], 5, 0),
            "\n\t frame offset 0x000a (exceeds datagram declared length) [|zmtp1]"
        );
        assert_eq!(
            datagram(&[0, 4, 1], 6, 1),
            "\n\t frame offset 0x0004\n\t frame intermediate part, 4 bytes (1 captured)"
        );
        // A declared length below the offset field wraps like in the
        // original.
        assert_eq!(
            datagram(&[0xff, 0xff, 1], 1, 0),
            "\n\t frame offset 0xffff\n\t frame intermediate part, 4294967295 bytes (1 captured)"
        );
        let mut data = vec![0, 200];
        data.extend([b'q'; 200]);
        assert!(datagram(&data, 202, 1).contains(", first 128 byte(s):"));
        assert!(datagram(&data, 202, 2).contains(", first 200 byte(s):"));
        assert_eq!(datagram(&[0], 6, 0), " [|zmtp1]");
    }

    #[test]
    fn damaged_frames_do_not_panic() {
        let packet = [
            0, 3, 1, 2, 3, 2, 1, 9, 0xff, 0, 0, 0, 0, 0, 0, 0, 3, 0x81, 1, 2, 0, 4, 0, 1,
        ];
        for cut in 0..=packet.len() {
            let mut data = packet[..cut].to_vec();
            for at in 0..data.len() {
                for value in [0, 0xff] {
                    let old = data[at];
                    data[at] = value;
                    for len in [0, 1, 7, 24, u32::MAX] {
                        for vflag in 0..3 {
                            datagram(&data, len, vflag);
                            output(zmtp1_print, &data, len, vflag);
                        }
                    }
                    data[at] = old;
                }
            }
        }
    }
}
