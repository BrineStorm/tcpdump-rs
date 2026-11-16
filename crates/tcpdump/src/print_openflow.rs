// This module implements printing of the very basic (version-independent)
// OpenFlow header and iteration over OpenFlow messages. It is intended for
// dispatching of version-specific OpenFlow message decoding.
//
//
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

//! OpenFlow printer, after print-openflow.c. It prints the header of
//! every message and hands the body to the printer of the version.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Invalid, Netdissect, PrintResult, nd_print};
use crate::oui::OUI_VALUES;
use crate::print_ascii::hex_and_ascii_print;
use crate::print_openflow_1_0::of10_identify_msgtype;
use crate::print_openflow_1_3::of13_identify_msgtype;
use crate::util_print::{bittok2str, nd_print_invalid, tok2str};

const OF_VER_1_0: u32 = 0x01;
const OF_VER_1_1: u32 = 0x02;
const OF_VER_1_2: u32 = 0x03;
const OF_VER_1_3: u32 = 0x04;
const OF_VER_1_4: u32 = 0x05;
const OF_VER_1_5: u32 = 0x06;
const OF_HEADER_FIXLEN: u32 = 8;
const ONF_EXP_ONF: u32 = 0x4f4e4600;
const ONF_EXP_BUTE: u32 = 0xff000001;
const ONF_EXP_NOVIFLOW: u32 = 0xff000002;
const ONF_EXP_L3: u32 = 0xff000003;
const ONF_EXP_L4L7: u32 = 0xff000004;
const ONF_EXP_WMOB: u32 = 0xff000005;
const ONF_EXP_FABS: u32 = 0xff000006;
const ONF_EXP_OTRANS: u32 = 0xff000007;
const ONF_EXP_NBLNCTU: u32 = 0xff000008;
const ONF_EXP_MPCE: u32 = 0xff000009;
const ONF_EXP_MPLSTPSPTN: u32 = 0xff00000a;

/// print-openflow.c, ofver_str.
const OFVER_STR: &[(u32, &str)] = &[
    (OF_VER_1_0, "1.0"),
    (OF_VER_1_1, "1.1"),
    (OF_VER_1_2, "1.2"),
    (OF_VER_1_3, "1.3"),
    (OF_VER_1_4, "1.4"),
    (OF_VER_1_5, "1.5"),
];

/// print-openflow.c, onf_exp_str.
const ONF_EXP_STR: &[(u32, &str)] = &[
    (ONF_EXP_ONF, "ONF Extensions"),
    (
        ONF_EXP_BUTE,
        "Budapest University of Technology and Economics",
    ),
    (ONF_EXP_NOVIFLOW, "NoviFlow"),
    (ONF_EXP_L3, "L3+ Extensions, Vendor Neutral"),
    (ONF_EXP_L4L7, "L4-L7 Extensions"),
    (ONF_EXP_WMOB, "Wireless and Mobility Extensions"),
    (ONF_EXP_FABS, "Forwarding Abstractions Extensions"),
    (ONF_EXP_OTRANS, "Optical Transport Extensions"),
    (ONF_EXP_NBLNCTU, "Network Benchmarking Lab, NCTU"),
    (ONF_EXP_MPCE, "Mobile Packet Core Extensions"),
    (ONF_EXP_MPLSTPSPTN, "MPLS-TP OpenFlow Extensions for SPTN"),
];

/// The length of a message body that a message type requires.
/// openflow.h, the `req_what` values of struct of_msgtypeinfo.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Req {
    /// Any length.
    Any,
    /// Exactly this length.
    FixLen(u32),
    /// At least this length.
    MinLen(u32),
}

/// A printer of a message body of `len` bytes at the start of the data.
pub(crate) type Decoder = fn(&mut Netdissect, &[u8], u32) -> PrintResult;

/// A message type of one version of the protocol. openflow.h, struct
/// of_msgtypeinfo.
#[derive(Clone, Copy)]
pub(crate) struct MsgTypeInfo {
    pub name: &'static str,
    /// `None` where the original does not print the body.
    pub decoder: Option<Decoder>,
    pub req: Req,
}

/// The name of `value` in `table`, or the value formatted by `fallback`.
/// The `tok2str` calls of the printers with a format of their own.
pub(crate) fn name_or(
    table: &[(u32, &'static str)],
    value: u32,
    fallback: fn(u32) -> String,
) -> String {
    tok2str(table, value).map_or_else(|| fallback(value), str::to_owned)
}

/// Runs the part of a printer of `len` bytes at the start of `cp` up to
/// its label `invalid`. The label prints the mark of invalid data and
/// checks that the rest of the `len` bytes are there. The printers move
/// `cp` and `len` together, so the rest always ends at `len`.
pub(crate) fn skip_invalid(
    ndo: &mut Netdissect,
    cp: &[u8],
    len: u32,
    part: impl FnOnce(&mut Netdissect) -> Result<(), Invalid>,
) -> PrintResult {
    match part(ndo) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => {
            nd_print_invalid(ndo)?;
            Ok(tcheck_len(cp, 0, len as usize)?)
        }
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// The name of an OUI, or of an ONF experimenter ID when the top byte is
/// set. print-openflow.c, of_vendor_name.
pub(crate) fn of_vendor_name(vendor: u32) -> &'static str {
    let table = if vendor & 0xff00_0000 == 0 {
        OUI_VALUES
    } else {
        ONF_EXP_STR
    };
    tok2str(table, vendor).unwrap_or("unknown")
}

/// Prints the names of the assigned bits of `v`, and a mark when `v` has
/// any of the unassigned bits `u`. print-openflow.c, of_bitmap_print.
pub(crate) fn of_bitmap_print(
    ndo: &mut Netdissect,
    t: &[(u32, &str)],
    v: u32,
    u: u32,
) -> PrintResult {
    if v & !u != 0 {
        nd_print!(ndo, " ({})", bittok2str(t, v).unwrap_or_default())?;
    }
    if v & u != 0 {
        nd_print!(ndo, " (bogus)")?;
    }
    Ok(())
}

/// Prints the length of `len` bytes of data, and the data from -vv on.
/// print-openflow.c, of_data_print.
pub(crate) fn of_data_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len == 0 {
        return Ok(());
    }
    nd_print!(ndo, "\n\t data ({len} octets)")?;
    if ndo.vflag >= 2 {
        hex_and_ascii_print(ndo, "\n\t  ", cp, len)
    } else {
        Ok(tcheck_len(cp, 0, len as usize)?)
    }
}

/// Prints the body of `len` bytes of a message from -v on, after a check
/// of the length that its type requires. print-openflow.c,
/// of_message_print.
fn of_message_print(
    ndo: &mut Netdissect,
    cp: &[u8],
    len: u32,
    mti: Option<&MsgTypeInfo>,
) -> PrintResult {
    if let Some(mti) = mti {
        let invalid = match mti.req {
            Req::Any => false,
            Req::FixLen(n) => len != n,
            Req::MinLen(n) => len < n,
        };
        if invalid {
            nd_print_invalid(ndo)?;
        } else if ndo.vflag != 0
            && let Some(decoder) = mti.decoder
        {
            return decoder(ndo, cp, len);
        }
    }
    Ok(tcheck_len(cp, 0, len as usize)?)
}

/// Prints the OpenFlow messages in `len` bytes of a TCP segment, which
/// starts with a message. A message may go on past the segment.
/// print-openflow.c, openflow_print.
pub fn openflow_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "openflow";
    nd_print!(ndo, ": OpenFlow")?;
    let mut at = 0;
    let mut len = len;
    while len != 0 {
        let version = u32::from(get_u8(cp, at)?);
        at += 1;
        len -= 1;
        let name = tok2str(OFVER_STR, version);
        nd_print!(
            ndo,
            "\n\tversion {}",
            name.map_or_else(|| format!("unknown (0x{version:02x})"), str::to_owned)
        )?;
        if len < 1 {
            return partial_header(ndo, cp, at, len);
        }
        let msg_type = get_u8(cp, at)?;
        at += 1;
        len -= 1;
        let mti = match version {
            OF_VER_1_0 => of10_identify_msgtype(msg_type),
            OF_VER_1_3 => of13_identify_msgtype(msg_type),
            _ => None,
        };
        match mti {
            Some(mti) => nd_print!(ndo, ", type {}", mti.name)?,
            None => nd_print!(ndo, ", type unknown (0x{msg_type:02x})")?,
        }
        if len < 2 {
            return partial_header(ndo, cp, at, len);
        }
        let length = u32::from(get_be_u16(cp, at)?);
        at += 2;
        len -= 2;
        let short = if length < OF_HEADER_FIXLEN {
            " (too short!)"
        } else {
            ""
        };
        nd_print!(ndo, ", length {length}{short}")?;
        if len < 4 {
            return partial_header(ndo, cp, at, len);
        }
        nd_print!(ndo, ", xid 0x{:08x}", get_be_u32(cp, at)?)?;
        at += 4;
        len -= 4;
        // The header fits in the segment here. The body may go on past
        // the segment and is printed as far as it goes, but then the
        // segment has no more messages.
        let Some(body_len) = length.checked_sub(OF_HEADER_FIXLEN) else {
            // A length below the header fails the rest of the segment.
            nd_print_invalid(ndo)?;
            return Ok(tcheck_len(cp, at, len as usize)?);
        };
        of_message_print(ndo, after(cp, at), body_len, mti.as_ref())?;
        if body_len > len {
            break;
        }
        at += body_len as usize;
        len -= body_len;
    }
    Ok(())
}

/// The end of a segment within the header of a message.
/// print-openflow.c, openflow_print, label partial_header.
fn partial_header(ndo: &mut Netdissect, cp: &[u8], at: usize, len: u32) -> PrintResult {
    nd_print!(ndo, " (end of TCP payload)")?;
    Ok(tcheck_len(cp, at, len as usize)?)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{
        c_constants, c_eval, c_table_values, module_constants, read, values,
    };
    use crate::util_print::nd_print_trunc;

    #[test]
    fn constants_and_tables_match_the_original() {
        let header = read("openflow.h");
        let source = read("print-openflow.c");
        let defines = c_constants(&[&header, &source]);
        for (name, value) in module_constants(include_str!("print_openflow.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (name, table) in [("ofver_str", OFVER_STR), ("onf_exp_str", ONF_EXP_STR)] {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
    }

    /// Compares the table of message types of a version with the table
    /// `name` of `file`, whose rows are `{ "NAME", decoder, REQ_WHAT,
    /// value }` between comments. The table is indexed by the type.
    pub(crate) fn check_msgtypeinfo(file: &str, name: &str, table: &[MsgTypeInfo]) {
        let header = read("openflow.h");
        let source = read(file);
        let defines = c_constants(&[&header, &source]);
        let body = source
            .split(&format!("{name}[OFPT_MAX + 1] = {{"))
            .nth(1)
            .and_then(|rest| rest.split("\n};").next())
            .expect(name);
        let code: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("/*") && !line.starts_with('*'))
            .collect();
        let rows: Vec<String> = code
            .join(" ")
            .split('}')
            .filter_map(|row| row.split_once('{'))
            .map(|(_, row)| {
                let fields: Vec<&str> = row.split(',').map(str::trim).collect();
                let [name, decoder, what, value] = fields.as_slice() else {
                    panic!("{row}");
                };
                let value = c_eval(value, &defines).expect(value);
                let req = match *what {
                    "REQ_NONE" => "any".to_string(),
                    "REQ_FIXLEN" => format!("fix {value}"),
                    "REQ_MINLEN" => format!("min {value}"),
                    _ => panic!("{what}"),
                };
                format!("{} {} {req}", name.trim_matches('"'), *decoder != "NULL")
            })
            .collect();
        let ported: Vec<String> = table
            .iter()
            .map(|m| {
                let req = match m.req {
                    Req::Any => "any".to_string(),
                    Req::FixLen(n) => format!("fix {n}"),
                    Req::MinLen(n) => format!("min {n}"),
                };
                format!("{} {} {req}", m.name, m.decoder.is_some())
            })
            .collect();
        assert_eq!(rows, ported);
        for (at, m) in table.iter().enumerate() {
            let number = defines.get(format!("OFPT_{}", m.name).as_str());
            assert_eq!(number, Some(&(at as u64)), "{}", m.name);
        }
    }

    /// The output of openflow_print for `data` of `len` bytes with `-n`
    /// and `vflag`, with the marker of the original for a cut packet.
    pub(crate) fn print_with(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = openflow_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// One message of `version` of the type `name` of `table` with `body`.
    pub(crate) fn message_of(
        version: u8,
        table: &[MsgTypeInfo],
        name: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let msg_type = table.iter().position(|m| m.name == name).expect(name);
        let length = u16::try_from(8 + body.len()).expect("short");
        let mut data = vec![version, u8::try_from(msg_type).expect(name)];
        data.extend(length.to_be_bytes());
        data.extend([0, 0, 0, 7]);
        data.extend(body);
        data
    }

    /// The output of a message of `message_of` after its header.
    pub(crate) fn body_of(
        version: u8,
        table: &[MsgTypeInfo],
        name: &str,
        body: &[u8],
        vflag: u32,
    ) -> String {
        let data = message_of(version, table, name, body);
        let out = print_with(&data, u32::try_from(data.len()).expect("short"), vflag);
        let (_, rest) = out.split_once(", xid 0x00000007").expect("header");
        rest.to_string()
    }

    /// Prints each message of `messages` cut at every length and damaged at
    /// every byte, which must not panic.
    pub(crate) fn print_damaged(messages: &[Vec<u8>]) {
        for data in messages {
            let full = u32::try_from(data.len()).expect("short");
            for vflag in 0..5 {
                for cut in 0..=data.len() {
                    print_with(&data[..cut], full, vflag);
                    print_with(data, u32::try_from(cut).expect("short"), vflag);
                }
                let mut damaged = data.clone();
                for at in 0..damaged.len() {
                    for byte in [0, 3, 0x7f, 0xff] {
                        damaged[at] = byte;
                        print_with(&damaged, full, vflag);
                        damaged[at] = data[at];
                    }
                }
            }
        }
    }

    #[test]
    fn headers() {
        // Two messages of 1.3, ECHO_REQUEST and BARRIER_REPLY.
        let two = [4, 2, 0, 8, 0, 0, 1, 0x9a, 4, 21, 0, 8, 0, 0, 0, 1];
        assert_eq!(
            print_with(&two, 16, 1),
            ": OpenFlow\n\tversion 1.3, type ECHO_REQUEST, length 8, xid 0x0000019a\
             \n\tversion 1.3, type BARRIER_REPLY, length 8, xid 0x00000001"
        );
        // A version and a type that the original does not know.
        assert_eq!(
            print_with(&[9, 0xee, 0, 8, 0, 0, 0, 0], 8, 0),
            ": OpenFlow\n\tversion unknown (0x09), type unknown (0xee), length 8, xid 0x00000000"
        );
        assert_eq!(
            print_with(&[4, 30, 0, 8, 0, 0, 0, 0], 8, 0),
            ": OpenFlow\n\tversion 1.3, type unknown (0x1e), length 8, xid 0x00000000"
        );
    }

    #[test]
    fn segments_that_end_early() {
        for (len, end) in [
            (1, "version 1.3"),
            (2, "version 1.3, type HELLO"),
            (5, "version 1.3, type HELLO, length 8"),
        ] {
            assert_eq!(
                print_with(&[4, 0, 0, 8, 0, 0, 0, 0], len, 0),
                format!(": OpenFlow\n\t{end} (end of TCP payload)")
            );
        }
        // The rest of a short header past the capture cuts the packet.
        assert_eq!(
            print_with(&[4, 0, 0, 8], 5, 0),
            ": OpenFlow\n\tversion 1.3, type HELLO, length 8 (end of TCP payload) [|openflow]"
        );
        // A body past the segment ends the segment after the body.
        let long = [4, 2, 0, 12, 0, 0, 0, 0, 1, 2, 3, 4, 4, 2];
        assert_eq!(
            print_with(&long, 10, 1),
            ": OpenFlow\n\tversion 1.3, type ECHO_REQUEST, length 12, xid 0x00000000\
             \n\t data (4 octets)"
        );
        // A body past the capture cuts the packet.
        assert_eq!(
            print_with(&long[..10], 12, 0),
            ": OpenFlow\n\tversion 1.3, type ECHO_REQUEST, length 12, xid 0x00000000 [|openflow]"
        );
    }

    #[test]
    fn lengths_that_the_type_does_not_allow() {
        // A length below the header fails the rest of the segment.
        let short = [4, 2, 0, 7, 0, 0, 0, 0, 0xff, 0xff];
        assert_eq!(
            print_with(&short, 10, 1),
            ": OpenFlow\n\tversion 1.3, type ECHO_REQUEST, length 7 (too short!), xid 0x00000000 (invalid)"
        );
        assert_eq!(
            print_with(&short, 11, 1),
            ": OpenFlow\n\tversion 1.3, type ECHO_REQUEST, length 7 (too short!), xid 0x00000000 (invalid) [|openflow]"
        );
        // FEATURES_REQUEST has no body, the next message still prints.
        let body = [4, 5, 0, 9, 0, 0, 0, 0, 0, 4, 2, 0, 8, 0, 0, 0, 0];
        assert_eq!(
            print_with(&body, 17, 1),
            ": OpenFlow\n\tversion 1.3, type FEATURES_REQUEST, length 9, xid 0x00000000 (invalid)\
             \n\tversion 1.3, type ECHO_REQUEST, length 8, xid 0x00000000"
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(of_vendor_name(0x0000_2320), "Nicira Networks");
        assert_eq!(of_vendor_name(ONF_EXP_NOVIFLOW), "NoviFlow");
        assert_eq!(of_vendor_name(0xff00_00ff), "unknown");
        let bits = [(1, "A"), (2, "B")];
        let bitmap = |v| {
            let mut out = Vec::new();
            of_bitmap_print(&mut Netdissect::new(&mut out), &bits, v, !3).expect("printed");
            String::from_utf8(out).expect("text")
        };
        assert_eq!(bitmap(0), "");
        assert_eq!(bitmap(3), " (A, B)");
        assert_eq!(bitmap(0x12), " (B) (bogus)");
        assert_eq!(bitmap(0x10), " (bogus)");
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let message = [
            4, 0, 0, 16, 0, 0, 0, 1, 0, 1, 0, 8, 0, 0, 0, 0x12, //
            4, 1, 0, 0x14, 0, 0, 0, 2, 0, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        for vflag in 0..3 {
            for cut in 0..=message.len() {
                for len in [0, 1, 7, 8, 16, 35, 36, 1000] {
                    print_with(&message[..cut], len, vflag);
                }
            }
            let mut data = message;
            for at in 0..data.len() {
                for byte in [0, 1, 0x7f, 0xff] {
                    data[at] = byte;
                    print_with(&data, 36, vflag);
                    data[at] = message[at];
                }
            }
        }
    }
}
