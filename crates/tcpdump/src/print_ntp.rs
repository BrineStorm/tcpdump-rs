// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by the University of California,
// Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
// the University nor the names of its contributors may be used to endorse
// or promote products derived from this software without specific prior
// written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
//	By Jeffrey Mogul/DECWRL
//	loosely based on print-bootp.c
//
// specification:
//
// RFC 1119 - NTPv2
// RFC 1305 - NTPv3
// RFC 5905 - NTPv4

//! Network Time Protocol (NTP) printer, after print-ntp.c. See RFC 1119,
//! RFC 1305 and RFC 5905.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, tcheck, trunc_here};
use crate::ntp::{fraction_ppb, p_ntp_time};
use crate::util_print::nd_print_invalid;
use crate::util_print::{nd_printn, tok2str};

/// A time message without the key and the digest.
const NTP_TIMEMSG_MINLEN: u32 = 48;
/// A control message without data.
const NTP_CTRLMSG_MINLEN: u32 = 12;

// The offsets of the fields of a time message, struct ntp_time_data.
const STRATUM: usize = 1;
const PPOLL: usize = 2;
const PRECISION: usize = 3;
const ROOT_DELAY: usize = 4;
const ROOT_DISPERSION: usize = 8;
const REFID: usize = 12;
const REF_TIMESTAMP: usize = 16;
const ORG_TIMESTAMP: usize = 24;
const REC_TIMESTAMP: usize = 32;
const XMT_TIMESTAMP: usize = 40;
const KEY_ID: usize = 48;
const MESSAGE_DIGEST: usize = 52;

// The leap second codes in the high two bits of the status.
const NO_WARNING: u8 = 0x00;
const PLUS_SEC: u8 = 0x40;
const MINUS_SEC: u8 = 0x80;
const ALARM: u8 = 0xc0;

const VERSIONMASK: u8 = 0x38;
const VERSIONSHIFT: u8 = 3;
const LEAPMASK: u8 = 0xc0;
const MODEMASK: u8 = 0x07;

const MODE_UNSPEC: u8 = 0;
const MODE_SYM_ACT: u8 = 1;
const MODE_SYM_PAS: u8 = 2;
const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
const MODE_BROADCAST: u8 = 5;
const MODE_CONTROL: u8 = 6;
const MODE_RES2: u8 = 7;

const UNSPECIFIED: u8 = 0;
/// A radio clock.
const PRIM_REF: u8 = 1;
const INFO_QUERY: u8 = 62;
const INFO_REPLY: u8 = 63;

/// print-ntp.c, ntp_mode_values.
const NTP_MODE_VALUES: &[(u8, &str)] = &[
    (MODE_UNSPEC, "unspecified"),
    (MODE_SYM_ACT, "symmetric active"),
    (MODE_SYM_PAS, "symmetric passive"),
    (MODE_CLIENT, "Client"),
    (MODE_SERVER, "Server"),
    (MODE_BROADCAST, "Broadcast"),
    (MODE_CONTROL, "Control Message"),
    (MODE_RES2, "Reserved"),
];

/// print-ntp.c, ntp_leapind_values.
const NTP_LEAPIND_VALUES: &[(u8, &str)] = &[
    (NO_WARNING, ""),
    (PLUS_SEC, "+1s"),
    (MINUS_SEC, "-1s"),
    (ALARM, "clock unsynchronized"),
];

/// print-ntp.c, ntp_stratum_values.
const NTP_STRATUM_VALUES: &[(u8, &str)] = &[
    (UNSPECIFIED, "unspecified"),
    (PRIM_REF, "primary reference"),
];

/// Prints the NTP message of `length` bytes in `cp`. print-ntp.c,
/// ntp_print.
pub fn ntp_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "ntp";
    let status = get_u8(cp, 0)?;
    let version = (status & VERSIONMASK) >> VERSIONSHIFT;
    nd_print!(ndo, "NTPv{version}")?;
    let mode = status & MODEMASK;
    let mode_name = tok2str(NTP_MODE_VALUES, mode).unwrap_or("Unknown mode");
    if ndo.vflag == 0 {
        return Ok(nd_print!(ndo, ", {mode_name}, length {length}")?);
    }
    nd_print!(ndo, ", {mode_name}, length {length}\n")?;
    let leapind = status & LEAPMASK;
    nd_print!(
        ndo,
        "\tLeap indicator: {} ({leapind})",
        tok2str(NTP_LEAPIND_VALUES, leapind).unwrap_or("Unknown")
    )?;
    match mode {
        MODE_UNSPEC | MODE_SYM_ACT | MODE_SYM_PAS | MODE_CLIENT | MODE_SERVER | MODE_BROADCAST => {
            ntp_time_print(ndo, cp, length)
        }
        MODE_CONTROL => ntp_control_print(ndo, cp, length),
        // The original does not decode mode 7.
        _ => Ok(()),
    }
}

/// Prints a time request or response. print-ntp.c, ntp_time_print.
fn ntp_time_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| ntp_time_print_body(ndo, bp, length))
}

fn ntp_time_print_body(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<(), Goto> {
    if length < NTP_TIMEMSG_MINLEN {
        nd_print_invalid(ndo)?;
        return tcheck(bp, 0, length as usize);
    }
    let stratum = get_u8(bp, STRATUM)?;
    let stratum_name =
        tok2str(NTP_STRATUM_VALUES, stratum).unwrap_or(if (2..=15).contains(&stratum) {
            "secondary reference"
        } else {
            "reserved"
        });
    nd_print!(ndo, ", Stratum {stratum} ({stratum_name})")?;
    let ppoll = get_u8(bp, PPOLL)? as i8;
    nd_print!(ndo, ", poll {ppoll}")?;
    p_poll(ndo, ppoll)?;
    nd_print!(ndo, ", precision {}", get_u8(bp, PRECISION)? as i8)?;

    tcheck(bp, ROOT_DELAY, 4)?;
    nd_print!(ndo, "\n\tRoot Delay: ")?;
    p_sfix(ndo, bp, ROOT_DELAY)?;
    tcheck(bp, ROOT_DISPERSION, 4)?;
    nd_print!(ndo, ", Root dispersion: ")?;
    p_sfix(ndo, bp, ROOT_DISPERSION)?;

    tcheck(bp, REFID, 4)?;
    nd_print!(ndo, ", Reference-ID: ")?;
    // What the reference identifies depends on the stratum.
    match stratum {
        UNSPECIFIED => nd_print!(ndo, "(unspec)")?,
        PRIM_REF => {
            if !nd_printn(ndo, bp, REFID, 4)? {
                return Err(Goto::Trunc);
            }
        }
        INFO_QUERY | INFO_REPLY => {
            let refid = get_ipaddr_string(ndo, bp, REFID)?;
            let what = if stratum == INFO_QUERY {
                "INFO_QUERY"
            } else {
                "INFO_REPLY"
            };
            // The original prints nothing more of these.
            return Ok(nd_print!(ndo, "{refid} {what}")?);
        }
        // An IPv4 address, or the first 32 bits of the MD5 sum of an IPv6
        // address in NTPv4.
        _ => nd_print!(ndo, "0x{:08x}", get_be_u32(bp, REFID)?)?,
    }

    for (offset, label) in [
        (REF_TIMESTAMP, "\n\t  Reference Timestamp:  "),
        (ORG_TIMESTAMP, "\n\t  Origin Timestamp:     "),
        (REC_TIMESTAMP, "\n\t  Receive Timestamp:    "),
        (XMT_TIMESTAMP, "\n\t  Transmit Timestamp:   "),
    ] {
        tcheck(bp, offset, 8)?;
        nd_print!(ndo, "{label}")?;
        p_ntp_time(ndo, bp, offset)?;
    }
    nd_print!(ndo, "\n\t    Originator - Receive Timestamp:  ")?;
    p_ntp_delta(ndo, bp, ORG_TIMESTAMP, REC_TIMESTAMP)?;
    nd_print!(ndo, "\n\t    Originator - Transmit Timestamp: ")?;
    p_ntp_delta(ndo, bp, ORG_TIMESTAMP, XMT_TIMESTAMP)?;

    // The original knows no extension fields. A key identifier alone
    // makes a crypto-NAK, and a digest of 128 or 160 bits may follow it.
    let digest_words = match length - NTP_TIMEMSG_MINLEN {
        0 => return Ok(()),
        4 => 0,
        20 => 4,
        24 => 5,
        more => return Ok(nd_print!(ndo, "\n\t({more} more bytes after the header)")?),
    };
    nd_print!(ndo, "\n\tKey id: {}", get_be_u32(bp, KEY_ID)?)?;
    if digest_words != 0 {
        tcheck(bp, MESSAGE_DIGEST, 4 * digest_words)?;
        nd_print!(ndo, "\n\tAuthentication: ")?;
        for word in 0..digest_words {
            nd_print!(ndo, "{:08x}", get_be_u32(bp, MESSAGE_DIGEST + 4 * word)?)?;
        }
    }
    Ok(())
}

/// Prints a control message. print-ntp.c, ntp_control_print.
fn ntp_control_print(ndo: &mut Netdissect, cd: &[u8], length: u32) -> PrintResult {
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| ntp_control_print_body(ndo, cd, length))
}

fn ntp_control_print_body(ndo: &mut Netdissect, cd: &[u8], length: u32) -> Result<(), Goto> {
    if length < NTP_CTRLMSG_MINLEN {
        nd_print_invalid(ndo)?;
        return tcheck(cd, 0, length as usize);
    }
    let control = get_u8(cd, 1)?;
    nd_print!(
        ndo,
        ", {}, {}, {}, OpCode={}\n",
        if control & 0x80 != 0 {
            "Response"
        } else {
            "Request"
        },
        if control & 0x40 != 0 { "Error" } else { "OK" },
        if control & 0x20 != 0 { "More" } else { "Last" },
        control & 0x1f
    )?;
    nd_print!(ndo, "\tSequence={}", get_be_u16(cd, 2)?)?;
    let status = get_be_u16(cd, 4)?;
    // `%#hx` prints a zero without the prefix.
    if status == 0 {
        nd_print!(ndo, ", Status=0")?;
    } else {
        nd_print!(ndo, ", Status={status:#x}")?;
    }
    nd_print!(ndo, ", Assoc.={}", get_be_u16(cd, 6)?)?;
    nd_print!(ndo, ", Offset={}", get_be_u16(cd, 8)?)?;
    let count = get_be_u16(cd, 10)?;
    nd_print!(ndo, ", Count={count}")?;
    if NTP_CTRLMSG_MINLEN + u32::from(count) > length {
        nd_print_invalid(ndo)?;
        return tcheck(cd, 0, length as usize);
    }
    if count != 0 {
        tcheck(cd, NTP_CTRLMSG_MINLEN as usize, usize::from(count))?;
        nd_print!(ndo, "\n\tTO-BE-DONE: data not interpreted")?;
    }
    Ok(())
}

/// Prints a 32-bit fixed point value with six decimals. print-ntp.c,
/// p_sfix.
fn p_sfix(ndo: &mut Netdissect, bp: &[u8], offset: usize) -> PrintResult {
    let int_part = get_be_u16(bp, offset)?;
    let fraction = get_be_u16(bp, offset + 2)?;
    let micros = (f64::from(fraction) / 65536.0 * 1_000_000.0) as u32;
    nd_print!(ndo, "{int_part}.{micros:06}")
}

/// Prints the time stamp at `new` less the one at `old`, or the one at
/// `new` when the one at `old` is zero. print-ntp.c, p_ntp_delta.
fn p_ntp_delta(ndo: &mut Netdissect, bp: &[u8], old: usize, new: usize) -> PrintResult {
    let u = get_be_u32(bp, new)?;
    let ou = get_be_u32(bp, old)?;
    let uf = get_be_u32(bp, new + 4)?;
    let ouf = get_be_u32(bp, old + 4)?;
    if ou == 0 && ouf == 0 {
        return p_ntp_time(ndo, bp, new);
    }
    // Subtracts with a borrow from the seconds, like the original.
    let (negative, i, f) = if u > ou {
        (false, u - ou - u32::from(ouf > uf), uf.wrapping_sub(ouf))
    } else if u < ou {
        (true, ou - u - u32::from(uf > ouf), ouf.wrapping_sub(uf))
    } else if uf > ouf {
        (false, 0, uf - ouf)
    } else {
        (true, 0, ouf - uf)
    };
    let sign = if negative { "-" } else { "+" };
    nd_print!(ndo, "{sign}{i}.{:09}", fraction_ppb(f))
}

/// Prints a polling interval given as a power of two as seconds or a
/// fraction of a second. print-ntp.c, p_poll.
fn p_poll(ndo: &mut Netdissect, poll_interval: i8) -> PrintResult {
    if !(-31..=31).contains(&poll_interval) {
        return Ok(());
    }
    let shift = u32::from(poll_interval.unsigned_abs());
    if poll_interval >= 0 {
        nd_print!(ndo, " ({}s)", 1u32 << shift)
    } else {
        nd_print!(ndo, " (1/{}s)", 1u32 << shift)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-ntp.c");
        let defines = c_defines(&source);
        for (name, table) in [
            ("ntp_mode_values", NTP_MODE_VALUES),
            ("ntp_leapind_values", NTP_LEAPIND_VALUES),
            ("ntp_stratum_values", NTP_STRATUM_VALUES),
        ] {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
        for (name, value) in [
            ("VERSIONMASK", VERSIONMASK),
            ("VERSIONSHIFT", VERSIONSHIFT),
            ("LEAPMASK", LEAPMASK),
            ("MODEMASK", MODEMASK),
            ("INFO_QUERY", INFO_QUERY),
            ("INFO_REPLY", INFO_REPLY),
        ] {
            assert_eq!(defines[name], u64::from(value), "{name}");
        }
        assert!(source.contains("#define NTP_TIMEMSG_MINLEN 48U"));
        assert!(source.contains("#define NTP_CTRLMSG_MINLEN 12U"));
        assert_eq!((NTP_TIMEMSG_MINLEN, NTP_CTRLMSG_MINLEN), (48, 12));
        // The offsets follow struct ntp_time_data.
        assert_eq!(
            [
                ROOT_DELAY,
                REFID,
                REF_TIMESTAMP,
                XMT_TIMESTAMP,
                KEY_ID,
                MESSAGE_DIGEST
            ],
            [4, 12, 16, 40, 48, 52]
        );
    }

    /// The output of ntp_print for `data` of `len` bytes with `-n` and
    /// `vflag`, with the marker of the original for a cut packet.
    fn print_with(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = ntp_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_with(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A time message of NTPv4 from a server of `stratum` with the origin
    /// and transmit time stamps given in seconds.
    fn time_message(stratum: u8, origin: [u8; 8], transmit: [u8; 8]) -> Vec<u8> {
        let mut data = vec![0x24, stratum, 6, 0xec];
        data.extend([0, 1, 0x80, 0]); // root delay 1.5
        data.extend([0, 0, 0, 0x42]); // root dispersion
        data.extend(b"GPS\0");
        data.extend([0; 8]); // reference
        data.extend(origin);
        data.extend([0; 8]); // receive
        data.extend(transmit);
        data
    }

    const HEADER: &str = "NTPv4, Server, length";

    #[test]
    fn time_messages() {
        let origin = [0, 0, 0, 10, 0x80, 0, 0, 0];
        let transmit = [0, 0, 0, 12, 0x40, 0, 0, 0];
        let data = time_message(1, origin, transmit);
        assert_eq!(print(&data, 0), format!("{HEADER} 48"));
        assert_eq!(
            print(&data, 1),
            format!(
                "{HEADER} 48\n\tLeap indicator:  (0), Stratum 1 (primary reference), poll 6 (64s), \
                 precision -20\n\tRoot Delay: 1.500000, Root dispersion: 0.001007, \
                 Reference-ID: GPS^@\
                 \n\t  Reference Timestamp:  0.000000000\
                 \n\t  Origin Timestamp:     10.500000000 (2036-02-07T06:28:26Z)\
                 \n\t  Receive Timestamp:    0.000000000\
                 \n\t  Transmit Timestamp:   12.250000000 (2036-02-07T06:28:28Z)\
                 \n\t    Originator - Receive Timestamp:  -10.500000000\
                 \n\t    Originator - Transmit Timestamp: +1.750000000"
            )
        );
        let mut unspec = time_message(0, [0; 8], transmit);
        unspec[0] = 0xe3;
        unspec[2] = 0xfa;
        assert_eq!(
            print(&unspec, 1),
            "NTPv4, Client, length 48\n\tLeap indicator: clock unsynchronized (192), \
             Stratum 0 (unspecified), poll -6 (1/64s), precision -20\n\tRoot Delay: 1.500000, \
             Root dispersion: 0.001007, Reference-ID: (unspec)\
             \n\t  Reference Timestamp:  0.000000000\
             \n\t  Origin Timestamp:     0.000000000\
             \n\t  Receive Timestamp:    0.000000000\
             \n\t  Transmit Timestamp:   12.250000000 (2036-02-07T06:28:28Z)\
             \n\t    Originator - Receive Timestamp:  0.000000000\
             \n\t    Originator - Transmit Timestamp: 12.250000000 (2036-02-07T06:28:28Z)"
        );
    }

    /// The part of the verbose output from the reference on.
    fn reference_on(data: &[u8], len: u32) -> String {
        let text = print_with(data, len, 1);
        text.split_once("Reference-ID: ")
            .map_or(text.clone(), |(_, rest)| rest.to_owned())
    }

    #[test]
    fn references_by_stratum() {
        let origin = [0, 0, 0, 10, 0, 0, 0, 0];
        let mut data = time_message(3, origin, origin);
        assert!(print(&data, 1).contains("Stratum 3 (secondary reference), poll 6 (64s)"));
        assert!(reference_on(&data, 48).starts_with("0x47505300\n"));
        data[1] = 16;
        assert!(print(&data, 1).contains("Stratum 16 (reserved)"));
        data[1] = INFO_QUERY;
        data[12..16].copy_from_slice(&[10, 0, 0, 1]);
        assert_eq!(reference_on(&data, 48), "10.0.0.1 INFO_QUERY");
        data[1] = INFO_REPLY;
        assert_eq!(reference_on(&data, 48), "10.0.0.1 INFO_REPLY");
        // Deltas of equal seconds.
        let later = [0, 0, 0, 10, 0x40, 0, 0, 0];
        let text = print(&time_message(2, later, origin), 1);
        assert!(text.ends_with("Transmit Timestamp: -0.250000000"), "{text}");
        let text = print(&time_message(2, origin, later), 1);
        assert!(text.ends_with("Transmit Timestamp: +0.250000000"), "{text}");
        // A borrow from the seconds.
        let text = print(&time_message(2, [0, 0, 0, 12, 0x40, 0, 0, 0], later), 1);
        assert!(text.ends_with("Transmit Timestamp: -2.000000000"), "{text}");
        let text = print(&time_message(2, [0, 0, 0, 9, 0x80, 0, 0, 0], later), 1);
        assert!(text.ends_with("Transmit Timestamp: +0.750000000"), "{text}");
        let text = print(&time_message(2, [0, 0, 0, 11, 0x80, 0, 0, 0], later), 1);
        assert!(text.ends_with("Transmit Timestamp: -1.250000000"), "{text}");
    }

    #[test]
    fn keys_and_digests() {
        let origin = [0, 0, 0, 10, 0, 0, 0, 0];
        let base = time_message(2, origin, origin);
        let with = |extra: &[u8]| print(&[&base[..], extra].concat(), 1);
        assert!(with(&[0, 0, 0, 7]).ends_with("Transmit Timestamp: -0.000000000\n\tKey id: 7"));
        let mut digest = vec![0, 0, 0, 7];
        digest.extend((1..=20).collect::<Vec<u8>>());
        assert!(
            with(&digest[..20])
                .ends_with("\n\tKey id: 7\n\tAuthentication: 0102030405060708090a0b0c0d0e0f10")
        );
        assert!(with(&digest).ends_with(
            "\n\tKey id: 7\n\tAuthentication: 0102030405060708090a0b0c0d0e0f1011121314"
        ));
        assert!(with(&digest[..8]).ends_with("\n\t(8 more bytes after the header)"));
        // A digest that the length announces and the capture cuts.
        assert!(
            print_with(&[&base[..], &digest[..10]].concat(), 72, 1)
                .ends_with("\n\tKey id: 7 [|ntp]")
        );
    }

    #[test]
    fn control_messages() {
        let control = |byte: u8, status: [u8; 2], count: u8, data: &[u8]| {
            [
                &[0x16, byte, 0, 5][..],
                &status,
                &[0, 9, 0, 0, 0, count],
                data,
            ]
            .concat()
        };
        assert_eq!(
            print(&control(0x02, [0, 0], 0, &[]), 1),
            "NTPv2, Control Message, length 12\n\tLeap indicator:  (0), Request, OK, Last, \
             OpCode=2\n\tSequence=5, Status=0, Assoc.=9, Offset=0, Count=0"
        );
        assert_eq!(
            print(&control(0xe1, [0x06, 0x15], 2, &[1, 2]), 1),
            "NTPv2, Control Message, length 14\n\tLeap indicator:  (0), Response, Error, More, \
             OpCode=1\n\tSequence=5, Status=0x615, Assoc.=9, Offset=0, Count=2\
             \n\tTO-BE-DONE: data not interpreted"
        );
        assert_eq!(
            print(&control(0x81, [0, 1], 3, &[1, 2]), 1),
            "NTPv2, Control Message, length 14\n\tLeap indicator:  (0), Response, OK, Last, \
             OpCode=1\n\tSequence=5, Status=0x1, Assoc.=9, Offset=0, Count=3 (invalid)"
        );
        assert_eq!(
            print_with(&control(0x81, [0, 1], 2, &[1]), 14, 1),
            "NTPv2, Control Message, length 14\n\tLeap indicator:  (0), Response, OK, Last, \
             OpCode=1\n\tSequence=5, Status=0x1, Assoc.=9, Offset=0, Count=2 [|ntp]"
        );
        assert_eq!(
            print(&[0x16, 0x81], 1),
            "NTPv2, Control Message, length 2\n\tLeap indicator:  (0) (invalid)"
        );
    }

    #[test]
    fn other_modes_and_short_messages() {
        assert_eq!(
            print(&[0x17, 0, 0, 0], 1),
            "NTPv2, Reserved, length 4\n\tLeap indicator:  (0)"
        );
        assert_eq!(print(&[0x17], 0), "NTPv2, Reserved, length 1");
        assert_eq!(
            print(&[0x24, 2, 3], 1),
            "NTPv4, Server, length 3\n\tLeap indicator:  (0) (invalid)"
        );
        assert_eq!(
            print_with(&[0x24, 2, 3], 48, 1),
            "NTPv4, Server, length 48\n\tLeap indicator:  (0), Stratum 2 (secondary reference), \
             poll 3 (8s) [|ntp]"
        );
        assert_eq!(print(&[], 0), " [|ntp]");
    }

    #[test]
    fn polls_out_of_range_print_no_interval() {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            for poll in [-128, -32, -31, 31, 32, 127] {
                p_poll(&mut ndo, poll).expect("printed");
            }
        }
        assert_eq!(out, b" (1/2147483648s) (2147483648s)");
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let origin = [0xff; 8];
        let mut messages = vec![time_message(1, origin, [0; 8])];
        for status in [0x16, 0x21, 0x0f] {
            let mut data = time_message(62, [0, 0, 0, 1, 0, 0, 0, 0], origin);
            data[0] = status;
            data.extend([0xff; 24]);
            messages.push(data);
        }
        for data in messages {
            for cut in 0..=data.len() {
                for len in [0, 1, 12, 48, 52, 68, 72, 100, u32::MAX] {
                    for vflag in 0..2 {
                        print_with(&data[..cut], len, vflag);
                    }
                }
            }
        }
    }
}
