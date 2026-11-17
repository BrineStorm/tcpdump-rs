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
//
// Original code by Partha S. Ghosh (psglinux dot gmail dot com)

//! The Precision Time Protocol of IEEE 1588-2008. print-ptp.c.
//!
//! Version 2 messages get the common header and the fields of their type.
//! The original prints nothing more for version 1.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_be_u48, get_be_u64, get_u8};
use crate::netdissect::{Cmp, Invalid, Netdissect, PrintResult, nd_icheckmsg_u, nd_print};
use crate::util_print::{bittok2str, nd_print_invalid, tok2str};

const M_SYNC: u8 = 0x0;
const M_DELAY_REQ: u8 = 0x1;
const M_PDELAY_REQ: u8 = 0x2;
const M_PDELAY_RESP: u8 = 0x3;
const M_FOLLOW_UP: u8 = 0x8;
const M_DELAY_RESP: u8 = 0x9;
const M_PDELAY_RESP_FOLLOW_UP: u8 = 0xA;
const M_ANNOUNCE: u8 = 0xB;
const M_SIGNALING: u8 = 0xC;
const M_MANAGEMENT: u8 = 0xD;

const PTP_MSG_TYPE: &[(u8, &str)] = &[
    (M_SYNC, "sync msg"),
    (M_DELAY_REQ, "delay req msg"),
    (M_PDELAY_REQ, "peer delay req msg"),
    (M_PDELAY_RESP, "peer delay resp msg"),
    (M_FOLLOW_UP, "follow up msg"),
    (M_DELAY_RESP, "delay resp msg"),
    (M_PDELAY_RESP_FOLLOW_UP, "pdelay resp fup msg"),
    (M_ANNOUNCE, "announce msg"),
    (M_SIGNALING, "signaling msg"),
    (M_MANAGEMENT, "management msg"),
];

const C_SYNC: u8 = 0x0;
const C_DELAY_REQ: u8 = 0x1;
const C_FOLLOW_UP: u8 = 0x2;
const C_DELAY_RESP: u8 = 0x3;
const C_MANAGEMENT: u8 = 0x4;
const C_OTHER: u8 = 0x5;

const PTP_CONTROL_FIELD: &[(u8, &str)] = &[
    (C_SYNC, "Sync"),
    (C_DELAY_REQ, "Delay_Req"),
    (C_FOLLOW_UP, "Follow_Up"),
    (C_DELAY_RESP, "Delay_Resp"),
    (C_MANAGEMENT, "Management"),
    (C_OTHER, "Other"),
];

const PTP_HDR_LEN: u32 = 0x22;

const PTP_MAJOR_VERS_MASK: u16 = 0x0F;
const PTP_MINOR_VERS_MASK: u16 = 0xF0;
const PTP_MAJOR_SDO_ID_MASK: u8 = 0xF0;
const PTP_MSG_TYPE_MASK: u8 = 0x0F;

const PTP_FLAG_VALUES: &[(u32, &str)] = &[
    (0x1, "l1 61"),
    (0x2, "l1 59"),
    (0x4, "utc reasonable"),
    (0x8, "timescale"),
    (0x10, "time tracable"),
    (0x20, "frequency tracable"),
    (0x100, "alternate master"),
    (0x200, "two step"),
    (0x400, "unicast"),
    (0x1000, "profile specific 1"),
    (0x2000, "profile specific 2"),
    (0x4000, "security mask"),
    (0x18C0, "unknown"),
];

const P_PORIGIN_TS: &str = "preciseOriginTimeStamp";
const P_ORIGIN_TS: &str = "originTimeStamp";
const P_RECV_TS: &str = "receiveTimeStamp";

const PTP_VER_1: u16 = 0x1;
const PTP_VER_2: u16 = 0x2;

/// print-ptp.c, ptp_print.
pub fn ptp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ptp";
    match nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, PTP_HDR_LEN) {
        Err(Invalid::Jump) => return nd_print_invalid(ndo),
        Err(Invalid::Stop(stop)) => return Err(stop),
        Ok(()) => {}
    }
    // The version is the low half of the second byte, and the minor
    // version of 1588-2019 the high half.
    let major_vers = get_be_u16(bp, 0)? & PTP_MAJOR_VERS_MASK;
    let minor_vers = (get_be_u16(bp, 0)? & PTP_MINOR_VERS_MASK) >> 4;
    if minor_vers != 0 {
        nd_print!(ndo, "PTPv{major_vers}.{minor_vers}")?;
    } else {
        nd_print!(ndo, "PTPv{major_vers}")?;
    }
    match major_vers {
        PTP_VER_1 => nd_print!(ndo, " (not implemented)"),
        PTP_VER_2 => ptp_print_2(ndo, bp),
        _ => Ok(()),
    }
}

/// The common header and the fields of the message type. The length is
/// only counted down in the original, so it is left out. print-ptp.c,
/// ptp_print_2.
fn ptp_print_2(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let foct = get_u8(bp, 0)?;
    let major_sdo_id = (foct & PTP_MAJOR_SDO_ID_MASK) >> 4;
    nd_print!(ndo, ", majorSdoId: 0x{major_sdo_id:x}")?;
    let msg_type = foct & PTP_MSG_TYPE_MASK;
    let name = tok2str(PTP_MSG_TYPE, msg_type).unwrap_or("Reserved");
    nd_print!(ndo, ", msg type: {name}")?;
    nd_print!(ndo, ", length: {}", get_be_u16(bp, 2)?)?;
    nd_print!(ndo, ", domain: {}", get_be_u16(bp, 4)? >> 8)?;
    nd_print!(ndo, ", reserved1: {}", get_be_u16(bp, 4)? & 0xff)?;
    let flags = u32::from(get_be_u16(bp, 6)?);
    let flags = bittok2str(PTP_FLAG_VALUES, flags).unwrap_or_else(|| "none".into());
    nd_print!(ndo, ", Flags [{flags}]")?;
    nd_print!(ndo, ", NS correction: {}", get_be_u48(bp, 8)?)?;
    nd_print!(ndo, ", sub NS correction: {}", get_be_u16(bp, 14)?)?;
    nd_print!(ndo, ", reserved2: {}", get_be_u32(bp, 16)?)?;
    nd_print!(ndo, ", clock identity: 0x{:x}", get_be_u64(bp, 20)?)?;
    nd_print!(ndo, ", port id: {}", get_be_u16(bp, 28)?)?;
    nd_print!(ndo, ", seq id: {}", get_be_u16(bp, 30)?)?;
    let control = get_u8(bp, 32)?;
    let name = tok2str(PTP_CONTROL_FIELD, control).unwrap_or("Reserved");
    nd_print!(ndo, ", control: {control} ({name})")?;
    nd_print!(
        ndo,
        ", log message interval: {}",
        get_be_u16(bp, 32)? & 0xff
    )?;
    let body = bp.get(PTP_HDR_LEN as usize..).unwrap_or_default();
    match msg_type {
        M_SYNC | M_DELAY_REQ => ptp_print_timestamp(ndo, body, P_ORIGIN_TS),
        M_PDELAY_REQ | M_PDELAY_RESP_FOLLOW_UP => {
            ptp_print_timestamp_identity(ndo, body, P_PORIGIN_TS)
        }
        M_PDELAY_RESP | M_DELAY_RESP => ptp_print_timestamp_identity(ndo, body, P_RECV_TS),
        M_FOLLOW_UP => ptp_print_timestamp(ndo, body, P_PORIGIN_TS),
        M_ANNOUNCE => ptp_print_announce_msg(ndo, body),
        M_SIGNALING => ptp_print_port_id(ndo, body),
        M_MANAGEMENT => ptp_print_mgmt_msg(ndo, body),
        _ => Ok(()),
    }
}

/// print-ptp.c, ptp_print_timestamp.
fn ptp_print_timestamp(ndo: &mut Netdissect, bp: &[u8], stype: &str) -> PrintResult {
    nd_print!(ndo, ", {stype}:")?;
    nd_print!(ndo, " {} seconds,", get_be_u48(bp, 0)?)?;
    nd_print!(ndo, " {} nanoseconds", get_be_u32(bp, 6)?)
}

/// print-ptp.c, ptp_print_timestamp_identity.
fn ptp_print_timestamp_identity(ndo: &mut Netdissect, bp: &[u8], ttype: &str) -> PrintResult {
    ptp_print_timestamp(ndo, bp, ttype)?;
    ptp_print_port_id(ndo, bp.get(10..).unwrap_or_default())
}

/// The announce message. Its time stamp has no comma after the seconds,
/// unlike the others. print-ptp.c, ptp_print_announce_msg.
fn ptp_print_announce_msg(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    nd_print!(ndo, ", {P_ORIGIN_TS}:")?;
    nd_print!(ndo, " {} seconds", get_be_u48(bp, 0)?)?;
    nd_print!(ndo, " {} nanoseconds", get_be_u32(bp, 6)?)?;
    nd_print!(ndo, ", origin cur utc:{}", get_be_u16(bp, 10)?)?;
    nd_print!(ndo, ", rsvd: {}", get_u8(bp, 12)?)?;
    nd_print!(ndo, ", gm priority_1: {}", get_u8(bp, 13)?)?;
    nd_print!(ndo, ", gm clock class: {}", get_u8(bp, 14)?)?;
    nd_print!(ndo, ", gm clock accuracy: {}", get_u8(bp, 15)?)?;
    nd_print!(ndo, ", gm clock variance: {}", get_be_u16(bp, 16)?)?;
    nd_print!(ndo, ", gm priority_2: {}", get_u8(bp, 18)?)?;
    nd_print!(ndo, ", gm clock id: 0x{:x}", get_be_u64(bp, 19)?)?;
    nd_print!(ndo, ", steps removed: {}", get_be_u16(bp, 27)?)?;
    nd_print!(ndo, ", time source: 0x{:x}", get_u8(bp, 29)?)
}

/// print-ptp.c, ptp_print_port_id.
fn ptp_print_port_id(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    nd_print!(ndo, ", port identity: 0x{:x}", get_be_u64(bp, 0)?)?;
    nd_print!(ndo, ", port id: {}", get_be_u16(bp, 8)?)
}

/// The management message, with the one-byte fields that print_field of
/// the original prints. print-ptp.c, ptp_print_mgmt_msg.
fn ptp_print_mgmt_msg(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    ptp_print_port_id(ndo, bp)?;
    nd_print!(ndo, ", start boundary hops: {}", get_u8(bp, 10)?)?;
    nd_print!(ndo, ", boundary hops: {}", get_u8(bp, 11)?)?;
    nd_print!(ndo, ", flags: 0x{:x}", get_u8(bp, 12)?)?;
    nd_print!(ndo, ", reserved: 0x{:x}", get_u8(bp, 13)?)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    fn run(data: &[u8], len: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        if let Err(Stop::Truncated) = ptp_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8]) -> String {
        run(data, data.len() as u32)
    }

    /// A version 2 header of `msg_type` with the control field `control`,
    /// followed by `body`.
    fn packet(msg_type: u8, control: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x10 | msg_type, 0x02, 0, 44, 7, 1, 0x02, 0x08];
        p.extend([0, 0, 0, 0, 1, 0, 0, 3, 0, 0, 0, 4]);
        p.extend([0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0, 5, 0, 6, control, 0xfd]);
        p.extend_from_slice(body);
        p
    }

    /// The header line of `packet` up to the log message interval.
    fn header(msg: &str, control: &str) -> String {
        format!(
            "PTPv2, majorSdoId: 0x1, msg type: {msg}, length: 44, domain: 7, reserved1: 1, \
             Flags [timescale, two step], NS correction: 256, sub NS correction: 3, \
             reserved2: 4, clock identity: 0xabcd, port id: 5, seq id: 6, control: {control}, \
             log message interval: 253"
        )
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-ptp.c");
        let defines = c_constants(&[&source]);
        assert_eq!(defines.get("PTP_HDR_LEN"), Some(&PTP_HDR_LEN.into()));
        assert_eq!(
            values(PTP_MSG_TYPE),
            c_table_values(&source, "ptp_msg_type", &defines)
        );
        assert_eq!(
            values(PTP_CONTROL_FIELD),
            c_table_values(&source, "ptp_control_field", &defines)
        );
        assert_eq!(
            values(PTP_FLAG_VALUES),
            c_table_values(&source, "ptp_flag_values", &defines)
        );
    }

    #[test]
    fn versions_and_lengths() {
        let mut p = packet(0, 0, &[]);
        p[1] = 0x01;
        assert_eq!(print(&p), "PTPv1 (not implemented)");
        p[1] = 0x13;
        assert_eq!(print(&p), "PTPv3.1");
        assert_eq!(run(&p, 33), " [length 33 < 34] (invalid)");
        p[1] = 0x12;
        assert!(print(&p).starts_with("PTPv2.1, majorSdoId: 0x1, msg type: sync msg"));
        assert_eq!(run(&p[..1], 34), " [|ptp]");
    }

    #[test]
    fn time_stamps_and_identities() {
        let stamp = [0, 0, 0, 0, 1, 0, 0, 0, 0, 9];
        let identity = [0, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 2];
        let both = [stamp, identity].concat();
        type Case<'a> = (u8, u8, &'a [u8], &'a str, &'a str, &'a str);
        let cases: [Case; 7] = [
            (0x0, 0, &stamp, "sync msg", "0 (Sync)", "originTimeStamp"),
            (
                0x1,
                1,
                &stamp,
                "delay req msg",
                "1 (Delay_Req)",
                "originTimeStamp",
            ),
            (
                0x8,
                2,
                &stamp,
                "follow up msg",
                "2 (Follow_Up)",
                "preciseOriginTimeStamp",
            ),
            (
                0x2,
                5,
                &both,
                "peer delay req msg",
                "5 (Other)",
                "preciseOriginTimeStamp",
            ),
            (
                0x3,
                5,
                &both,
                "peer delay resp msg",
                "5 (Other)",
                "receiveTimeStamp",
            ),
            (
                0x9,
                3,
                &both,
                "delay resp msg",
                "3 (Delay_Resp)",
                "receiveTimeStamp",
            ),
            (
                0xa,
                9,
                &both,
                "pdelay resp fup msg",
                "9 (Reserved)",
                "preciseOriginTimeStamp",
            ),
        ];
        for (msg_type, control, body, msg, control_name, stamp_name) in cases {
            let mut expected = format!(
                "{}, {stamp_name}: 256 seconds, 9 nanoseconds",
                header(msg, control_name)
            );
            if body.len() > 10 {
                expected.push_str(", port identity: 0x1234, port id: 2");
            }
            assert_eq!(print(&packet(msg_type, control, body)), expected);
        }
        assert_eq!(
            print(&packet(0xc, 5, &identity)),
            format!(
                "{}, port identity: 0x1234, port id: 2",
                header("signaling msg", "5 (Other)")
            )
        );
        assert_eq!(
            print(&packet(0x4, 5, &identity)),
            header("Reserved", "5 (Other)")
        );
        // A cut time stamp.
        assert_eq!(
            print(&packet(0, 0, &stamp[..9])),
            format!(
                "{}, originTimeStamp: 256 seconds, [|ptp]",
                header("sync msg", "0 (Sync)")
            )
        );
    }

    #[test]
    fn announce_and_management() {
        let announce = [
            0, 0, 0, 0, 0, 7, 0, 0, 0, 8, 0, 37, 0, 128, 6, 0x21, 0x4e, 0x5d, 129, 0, 0, 0, 0, 0,
            0, 0xbe, 0xef, 0, 1, 0xa0,
        ];
        assert_eq!(
            print(&packet(0xb, 5, &announce)),
            format!(
                "{}, originTimeStamp: 7 seconds 8 nanoseconds, origin cur utc:37, rsvd: 0, \
                 gm priority_1: 128, gm clock class: 6, gm clock accuracy: 33, \
                 gm clock variance: 20061, gm priority_2: 129, gm clock id: 0xbeef, \
                 steps removed: 1, time source: 0xa0",
                header("announce msg", "5 (Other)")
            )
        );
        let management = [0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 3, 4, 0x1f, 0xa0];
        assert_eq!(
            print(&packet(0xd, 4, &management)),
            format!(
                "{}, port identity: 0x1, port id: 2, start boundary hops: 3, \
                 boundary hops: 4, flags: 0x1f, reserved: 0xa0",
                header("management msg", "4 (Management)")
            )
        );
        assert!(print(&packet(0xd, 4, &management[..13])).ends_with("flags: 0x1f [|ptp]"));
    }
}
