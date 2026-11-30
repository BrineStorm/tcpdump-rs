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
// Original code by Hannes Gredler (hannes@gredler.at)

//! Bidirectional Forwarding Detection (BFD) printer, after print-bfd.c.
//! Version 0 follows draft-ietf-bfd-base-01, version 1 RFC 5880 and
//! RFC 5881.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::udp::{BFD_CONTROL_PORT, BFD_ECHO_PORT, BFD_LAG_PORT, BFD_MULTIHOP_PORT};
use crate::util_print::{bittok2str, nd_printn_get, print_unknown_data, tok2str};

/// The size of the control packet header, struct bfd_header_t.
const BFD_HEADER_LEN: usize = 24;
/// The size of struct bfd_auth_header_t.
const BFD_AUTH_HEADER_LEN: usize = 4;

const AUTH_PASSWORD: u8 = 1;
const AUTH_MD5: u8 = 2;
const AUTH_MET_MD5: u8 = 3;
const AUTH_SHA1: u8 = 4;
const AUTH_MET_SHA1: u8 = 5;

const BFD_V1_AUTHENTICATION_VALUES: &[(u8, &str)] = &[
    (AUTH_PASSWORD, "Simple Password"),
    (AUTH_MD5, "Keyed MD5"),
    (AUTH_MET_MD5, "Meticulous Keyed MD5"),
    (AUTH_SHA1, "Keyed SHA1"),
    (AUTH_MET_SHA1, "Meticulous Keyed SHA1"),
];

/// Header and password, 3 + 1 bytes.
const AUTH_PASSWORD_FIELD_MIN_LEN: u8 = 4;
/// Header and password, 3 + 16 bytes.
const AUTH_PASSWORD_FIELD_MAX_LEN: u8 = 19;
const AUTH_MD5_FIELD_LEN: u8 = 24;
const AUTH_MD5_HASH_LEN: usize = 16;
const AUTH_SHA1_FIELD_LEN: u8 = 28;
const AUTH_SHA1_HASH_LEN: usize = 20;

const BFD_DIAG_VALUES: &[(u8, &str)] = &[
    (0, "No Diagnostic"),
    (1, "Control Detection Time Expired"),
    (2, "Echo Function Failed"),
    (3, "Neighbor Signaled Session Down"),
    (4, "Forwarding Plane Reset"),
    (5, "Path Down"),
    (6, "Concatenated Path Down"),
    (7, "Administratively Down"),
    (8, "Reverse Concatenated Path Down"),
];

const BFD_PORT_VALUES: &[(u16, &str)] = &[
    (BFD_CONTROL_PORT, "Control"),
    (BFD_MULTIHOP_PORT, "Multihop"),
    (BFD_LAG_PORT, "Lag"),
];

const BFD_FLAG_AUTH: u8 = 0x04;

const BFD_V0_FLAG_VALUES: &[(u8, &str)] = &[
    (0x80, "I Hear You"),
    (0x40, "Demand"),
    (0x20, "Poll"),
    (0x10, "Final"),
    (0x08, "Control Plane Independent"),
    (BFD_FLAG_AUTH, "Authentication Present"),
    (0x02, "Reserved"),
    (0x01, "Reserved"),
];

const BFD_V1_FLAG_VALUES: &[(u8, &str)] = &[
    (0x20, "Poll"),
    (0x10, "Final"),
    (0x08, "Control Plane Independent"),
    (BFD_FLAG_AUTH, "Authentication Present"),
    (0x02, "Demand"),
    (0x01, "Multipoint"),
];

const BFD_V1_STATE_VALUES: &[(u8, &str)] = &[(0, "AdminDown"), (1, "Down"), (2, "Init"), (3, "Up")];

/// Prints the authentication section after the header of a control
/// packet. print-bfd.c, auth_print.
fn auth_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let auth = BFD_HEADER_LEN;
    tcheck_len_longjmp(bp, auth, BFD_AUTH_HEADER_LEN)?;
    let auth_type = get_u8(bp, auth)?;
    let auth_len = get_u8(bp, auth + 1)?;
    nd_print!(
        ndo,
        "\n\tAuthentication: {} ({auth_type}), length: {auth_len}",
        tok2str(BFD_V1_AUTHENTICATION_VALUES, auth_type).unwrap_or("Unknown")
    )?;
    nd_print!(ndo, "\n\t  Auth Key ID: {}", get_u8(bp, auth + 2)?)?;

    let (field_len, hash_len, hash_name) = match auth_type {
        AUTH_PASSWORD => {
            if !(AUTH_PASSWORD_FIELD_MIN_LEN..=AUTH_PASSWORD_FIELD_MAX_LEN).contains(&auth_len) {
                return nd_print!(ndo, "[invalid length {auth_len}]");
            }
            nd_print!(ndo, ", Password: ")?;
            // The field has the password and three bytes before it.
            nd_printn_get(ndo, bp, auth + 3, u32::from(auth_len - 3))?;
            return Ok(());
        }
        AUTH_MD5 | AUTH_MET_MD5 => (AUTH_MD5_FIELD_LEN, AUTH_MD5_HASH_LEN, "Digest"),
        AUTH_SHA1 | AUTH_MET_SHA1 => (AUTH_SHA1_FIELD_LEN, AUTH_SHA1_HASH_LEN, "Hash"),
        _ => return Ok(()),
    };
    if auth_len != field_len {
        return nd_print!(ndo, "[invalid length {auth_len}]");
    }
    // The key ID and a reserved byte come before the sequence number.
    nd_print!(
        ndo,
        ", Sequence Number: 0x{:08x}",
        get_be_u32(bp, auth + 4)?
    )?;
    // The whole digest must be in the capture before its label prints.
    let digest = auth + 8;
    tcheck_len_longjmp(bp, digest, hash_len)?;
    nd_print!(ndo, "\n\t  {hash_name}: ")?;
    for i in 0..hash_len {
        nd_print!(ndo, "{:02x}", get_u8(bp, digest + i)?)?;
    }
    Ok(())
}

/// Prints the fields of a control packet with -v, after the line with the
/// flags. print-bfd.c, bfd_print, the same for both versions.
fn header_print(ndo: &mut Netdissect, bp: &[u8], flags: u8) -> PrintResult {
    let multiplier = get_u8(bp, 2)?;
    let desired_min_tx = get_be_u32(bp, 12)?;
    nd_print!(
        ndo,
        "\n\tDetection Timer Multiplier: {multiplier} ({} ms Detection time), BFD Length: {}",
        // The product wraps in the unsigned arithmetic of the original.
        u32::from(multiplier).wrapping_mul(desired_min_tx) / 1000,
        get_u8(bp, 3)?
    )?;
    nd_print!(ndo, "\n\tMy Discriminator: 0x{:08x}", get_be_u32(bp, 4)?)?;
    nd_print!(ndo, ", Your Discriminator: 0x{:08x}", get_be_u32(bp, 8)?)?;
    nd_print!(
        ndo,
        "\n\t  Desired min Tx Interval:    {:4} ms",
        desired_min_tx / 1000
    )?;
    nd_print!(
        ndo,
        "\n\t  Required min Rx Interval:   {:4} ms",
        get_be_u32(bp, 16)? / 1000
    )?;
    nd_print!(
        ndo,
        "\n\t  Required min Echo Interval: {:4} ms",
        get_be_u32(bp, 20)? / 1000
    )?;
    if flags & BFD_FLAG_AUTH != 0 {
        auth_print(ndo, bp)?;
    }
    Ok(())
}

/// The name of a diagnostic code and the code.
fn diag(version_diag: u8) -> (&'static str, u8) {
    let diag = version_diag & 0x1f;
    (tok2str(BFD_DIAG_VALUES, diag).unwrap_or("unknown"), diag)
}

/// Prints the packet in hexadecimal with -v.
fn unknown_data_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    if ndo.vflag >= 1 {
        print_unknown_data(ndo, bp, 0, "\n\t", len)?;
    }
    Ok(())
}

/// Prints a BFD packet of `len` bytes sent to the UDP port `port`.
/// print-bfd.c, bfd_print.
pub fn bfd_print(ndo: &mut Netdissect, bp: &[u8], len: u32, port: u16) -> PrintResult {
    ndo.protocol = "bfd";
    if port == BFD_ECHO_PORT {
        nd_print!(ndo, "BFD, Echo, length: {len}")?;
        return unknown_data_print(ndo, bp, len);
    }
    let Some(port_name) = tok2str(BFD_PORT_VALUES, port) else {
        nd_print!(ndo, "BFD, unknown ({port}), length: {len}")?;
        return unknown_data_print(ndo, bp, len);
    };

    tcheck_len_longjmp(bp, 0, BFD_HEADER_LEN)?;
    let version_diag = get_u8(bp, 0)?;
    let version = version_diag >> 5;
    let flags = get_u8(bp, 1)?;
    match version {
        0 => {
            let flag_names = bittok2str(BFD_V0_FLAG_VALUES, flags.into());
            let flag_names = flag_names.as_deref().unwrap_or("none");
            if ndo.vflag < 1 {
                return nd_print!(ndo, "BFDv0, Control, Flags: [{flag_names}], length: {len}");
            }
            let (diag_name, diag) = diag(version_diag);
            nd_print!(
                ndo,
                "BFDv0, length: {len}\n\tControl, Flags: [{flag_names}], \
                 Diagnostic: {diag_name} (0x{diag:02x})"
            )?;
            header_print(ndo, bp, flags)
        }
        1 => {
            let state = flags >> 6;
            let state = match tok2str(BFD_V1_STATE_VALUES, state) {
                Some(name) => name.to_string(),
                None => format!("unknown ({state})"),
            };
            let flag_names = bittok2str(BFD_V1_FLAG_VALUES, (flags & 0x3f).into());
            let flag_names = flag_names.as_deref().unwrap_or("none");
            if ndo.vflag < 1 {
                return nd_print!(
                    ndo,
                    "BFDv1, {port_name}, State {state}, Flags: [{flag_names}], length: {len}"
                );
            }
            let (diag_name, diag) = diag(version_diag);
            nd_print!(
                ndo,
                "BFDv1, length: {len}\n\t{port_name}, State {state}, Flags: [{flag_names}], \
                 Diagnostic: {diag_name} (0x{diag:02x})"
            )?;
            header_print(ndo, bp, flags)
        }
        _ => {
            nd_print!(ndo, "BFDv{version}, Control, length: {len}")?;
            unknown_data_print(ndo, bp, len)
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_enums, c_table_values, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-bfd.c");
        let udp = read("udp.h");
        let mut defines = c_defines(&source);
        defines.extend(c_enums(&source));
        defines.extend(c_defines(&udp));
        for (name, value) in [
            (
                "AUTH_PASSWORD_FIELD_MIN_LEN",
                AUTH_PASSWORD_FIELD_MIN_LEN.into(),
            ),
            (
                "AUTH_PASSWORD_FIELD_MAX_LEN",
                AUTH_PASSWORD_FIELD_MAX_LEN.into(),
            ),
            ("AUTH_MD5_FIELD_LEN", AUTH_MD5_FIELD_LEN.into()),
            ("AUTH_MD5_HASH_LEN", AUTH_MD5_HASH_LEN as u64),
            ("AUTH_SHA1_FIELD_LEN", AUTH_SHA1_FIELD_LEN.into()),
            ("AUTH_SHA1_HASH_LEN", AUTH_SHA1_HASH_LEN as u64),
            ("BFD_FLAG_AUTH", BFD_FLAG_AUTH.into()),
        ] {
            assert_eq!(defines[name], value, "{name}");
        }
        let tables: [(&str, Vec<(u64, &str)>); 6] = [
            (
                "bfd_v1_authentication_values",
                values(BFD_V1_AUTHENTICATION_VALUES),
            ),
            ("bfd_diag_values", values(BFD_DIAG_VALUES)),
            ("bfd_port_values", values(BFD_PORT_VALUES)),
            ("bfd_v0_flag_values", values(BFD_V0_FLAG_VALUES)),
            ("bfd_v1_flag_values", values(BFD_V1_FLAG_VALUES)),
            ("bfd_v1_state_values", values(BFD_V1_STATE_VALUES)),
        ];
        for (name, table) in tables {
            assert_eq!(c_table_values(&source, name, &defines), table, "{name}");
        }
    }

    /// The output of bfd_print with `vflag` for `data` of `len` bytes.
    fn print_len(data: &[u8], len: u32, port: u16, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            if let Err(stop) = bfd_print(&mut ndo, data, len, port) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], port: u16, vflag: u32) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), port, vflag)
    }

    /// A control packet header with the version and diagnostic byte, the
    /// flags, a multiplier of 3 and intervals in microseconds.
    fn header(version_diag: u8, flags: u8) -> Vec<u8> {
        let mut data = vec![version_diag, flags, 3, 24];
        for value in [0x0102_0304_u32, 0xa0b0_c0d0, 300_000, 1_000_999, 0] {
            data.extend_from_slice(&value.to_be_bytes());
        }
        data
    }

    const V1_FIELDS: &str = "\n\tDetection Timer Multiplier: 3 (900 ms Detection time), BFD Length: 24\
         \n\tMy Discriminator: 0x01020304, Your Discriminator: 0xa0b0c0d0\
         \n\t  Desired min Tx Interval:     300 ms\
         \n\t  Required min Rx Interval:   1000 ms\
         \n\t  Required min Echo Interval:    0 ms";

    #[test]
    fn version_1() {
        // Up with Poll and Final, diagnostic 3.
        let data = header(0x23, 0xf0);
        assert_eq!(
            print(&data, BFD_CONTROL_PORT, 0),
            "BFDv1, Control, State Up, Flags: [Poll, Final], length: 24"
        );
        assert_eq!(
            print(&data, BFD_LAG_PORT, 1),
            format!(
                "BFDv1, length: 24\n\tLag, State Up, Flags: [Poll, Final], \
                 Diagnostic: Neighbor Signaled Session Down (0x03){V1_FIELDS}"
            )
        );
        // AdminDown without flags, a diagnostic without a name.
        assert_eq!(
            print(&header(0x3f, 0), BFD_MULTIHOP_PORT, 1),
            format!(
                "BFDv1, length: 24\n\tMultihop, State AdminDown, Flags: [none], \
                 Diagnostic: unknown (0x1f){V1_FIELDS}"
            )
        );
        // The detection time wraps like in the original.
        let mut data = header(0x20, 0);
        data[2] = 255;
        data[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            print(&data, BFD_CONTROL_PORT, 1)
                .contains("Multiplier: 255 (4294967 ms Detection time)")
        );
    }

    #[test]
    fn version_0_and_others() {
        let data = header(0x01, 0xff);
        assert_eq!(
            print(&data, BFD_CONTROL_PORT, 0),
            "BFDv0, Control, Flags: [I Hear You, Demand, Poll, Final, \
             Control Plane Independent, Authentication Present, Reserved, Reserved], \
             length: 24"
        );
        // The authentication section is missing.
        assert_eq!(
            print(&header(0x01, 0), BFD_CONTROL_PORT, 1),
            format!(
                "BFDv0, length: 24\n\tControl, Flags: [none], \
                 Diagnostic: Control Detection Time Expired (0x01){V1_FIELDS}"
            )
        );
        assert!(print(&data, BFD_CONTROL_PORT, 1).ends_with("Echo Interval:    0 ms [Truncated]"));
        assert_eq!(
            print(&header(0x40, 0), BFD_CONTROL_PORT, 0),
            "BFDv2, Control, length: 24"
        );
        assert!(
            print(&header(0xe0, 0), BFD_CONTROL_PORT, 1)
                .starts_with("BFDv7, Control, length: 24\n\t0x0000:  e000 0318")
        );
        assert_eq!(print(&[0x20; 23], BFD_CONTROL_PORT, 0), " [Truncated]");
    }

    #[test]
    fn echo_and_unknown_ports() {
        assert_eq!(print(&[1, 2], BFD_ECHO_PORT, 0), "BFD, Echo, length: 2");
        assert_eq!(
            print(&[1, 2], BFD_ECHO_PORT, 1),
            "BFD, Echo, length: 2\n\t0x0000:  0102"
        );
        assert_eq!(print(&[], 49152, 0), "BFD, unknown (49152), length: 0");
        assert_eq!(
            print_len(&[1], 4, 9, 1),
            "BFD, unknown (9), length: 4\n\t0x0000:  01"
        );
    }

    /// The output of a version 1 packet with the authentication section
    /// `auth`, from its line on.
    fn auth(auth: &[u8]) -> String {
        let mut data = header(0x20, BFD_FLAG_AUTH);
        data.extend_from_slice(auth);
        let out = print(&data, BFD_CONTROL_PORT, 1);
        out.split_once(" 0 ms").expect("the fields").1.to_string()
    }

    #[test]
    fn authentication() {
        assert_eq!(
            auth(&[1, 7, 9, b'a', b'b', b'c', b'd']),
            "\n\tAuthentication: Simple Password (1), length: 7\n\t  Auth Key ID: 9, Password: abcd"
        );
        // A password longer than the capture prints what is there and
        // stops at the cut, since the original reads it with GET_U_1.
        assert_eq!(
            auth(&[1, 19, 9, b'a', b'b']),
            "\n\tAuthentication: Simple Password (1), length: 19\
             \n\t  Auth Key ID: 9, Password: ab [Truncated]"
        );
        for bad in [3, 20] {
            assert_eq!(
                auth(&[1, bad, 9, b'a']),
                format!(
                    "\n\tAuthentication: Simple Password (1), length: {bad}\
                     \n\t  Auth Key ID: 9[invalid length {bad}]"
                )
            );
        }

        let mut md5 = vec![3, 24, 1, 0, 0, 0, 1, 0];
        md5.extend(0..16);
        assert_eq!(
            auth(&md5),
            "\n\tAuthentication: Meticulous Keyed MD5 (3), length: 24\n\t  Auth Key ID: 1, \
             Sequence Number: 0x00000100\n\t  Digest: 000102030405060708090a0b0c0d0e0f"
        );
        md5.pop();
        assert!(auth(&md5).ends_with("0x00000100 [Truncated]"));
        assert!(auth(&[2, 28, 1, 0]).ends_with("Auth Key ID: 1[invalid length 28]"));

        let mut sha1 = vec![4, 28, 2, 0, 0xff, 0xff, 0xff, 0xff];
        sha1.extend([0xab; 20]);
        assert_eq!(
            auth(&sha1),
            format!(
                "\n\tAuthentication: Keyed SHA1 (4), length: 28\n\t  Auth Key ID: 2, \
                 Sequence Number: 0xffffffff\n\t  Hash: {}",
                "ab".repeat(20)
            )
        );
        assert!(auth(&[5, 24, 2, 0]).ends_with("Auth Key ID: 2[invalid length 24]"));

        assert_eq!(
            auth(&[6, 4, 5, 0]),
            "\n\tAuthentication: Unknown (6), length: 4\n\t  Auth Key ID: 5"
        );
        assert_eq!(auth(&[6, 4, 5]), " [Truncated]");
    }

    #[test]
    fn damaged_packets_do_not_panic() {
        let mut data = header(0x20, BFD_FLAG_AUTH);
        data.extend_from_slice(&[4, 28, 2, 0, 0, 0, 0, 1]);
        data.extend([0xab; 20]);
        for cut in 0..=data.len() {
            for version in [0x00, 0x20, 0x40] {
                let mut data = data[..cut].to_vec();
                if let Some(first) = data.first_mut() {
                    *first = version;
                }
                for port in [BFD_CONTROL_PORT, BFD_ECHO_PORT, BFD_LAG_PORT, 0] {
                    for vflag in 0..2 {
                        for len in [0, 24, u32::MAX] {
                            print_len(&data, len, port, vflag);
                        }
                    }
                }
            }
        }
    }
}
