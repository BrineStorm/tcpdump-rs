// Copyright (c) 2004 - Michael Richardson <mcr@xelerance.com>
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

//! Extensible Authentication Protocol (EAP) and EAP over LAN printer,
//! after print-eap.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{bittok2str, nd_print_trunc, nd_printjnp, tok2str};

const EAP_FRAME_TYPE_PACKET: u8 = 0;
const EAP_FRAME_TYPE_START: u8 = 1;
const EAP_FRAME_TYPE_LOGOFF: u8 = 2;
const EAP_FRAME_TYPE_KEY: u8 = 3;
const EAP_FRAME_TYPE_ENCAP_ASF_ALERT: u8 = 4;

/// print-eap.c, eap_frame_type_values.
const EAP_FRAME_TYPE_VALUES: &[(u8, &str)] = &[
    (EAP_FRAME_TYPE_PACKET, "EAP packet"),
    (EAP_FRAME_TYPE_START, "EAPOL start"),
    (EAP_FRAME_TYPE_LOGOFF, "EAPOL logoff"),
    (EAP_FRAME_TYPE_KEY, "EAPOL key"),
    (EAP_FRAME_TYPE_ENCAP_ASF_ALERT, "Encapsulated ASF alert"),
];

/// The size of struct eap_frame_t.
const EAP_FRAME_LEN: usize = 4;

const EAP_REQUEST: u8 = 1;
const EAP_RESPONSE: u8 = 2;
const EAP_SUCCESS: u8 = 3;
const EAP_FAILURE: u8 = 4;

/// print-eap.c, eap_code_values.
const EAP_CODE_VALUES: &[(u8, &str)] = &[
    (EAP_REQUEST, "Request"),
    (EAP_RESPONSE, "Response"),
    (EAP_SUCCESS, "Success"),
    (EAP_FAILURE, "Failure"),
];

const EAP_TYPE_NO_PROPOSED: u8 = 0;
const EAP_TYPE_IDENTITY: u8 = 1;
const EAP_TYPE_NOTIFICATION: u8 = 2;
const EAP_TYPE_NAK: u8 = 3;
const EAP_TYPE_MD5_CHALLENGE: u8 = 4;
const EAP_TYPE_OTP: u8 = 5;
const EAP_TYPE_GTC: u8 = 6;
const EAP_TYPE_TLS: u8 = 13;
const EAP_TYPE_SIM: u8 = 18;
const EAP_TYPE_TTLS: u8 = 21;
const EAP_TYPE_AKA: u8 = 23;
const EAP_TYPE_FAST: u8 = 43;
const EAP_TYPE_EXPANDED_TYPES: u8 = 254;
const EAP_TYPE_EXPERIMENTAL: u8 = 255;

/// print-eap.c, eap_type_values.
const EAP_TYPE_VALUES: &[(u8, &str)] = &[
    (EAP_TYPE_NO_PROPOSED, "No proposed"),
    (EAP_TYPE_IDENTITY, "Identity"),
    (EAP_TYPE_NOTIFICATION, "Notification"),
    (EAP_TYPE_NAK, "Nak"),
    (EAP_TYPE_MD5_CHALLENGE, "MD5-challenge"),
    (EAP_TYPE_OTP, "OTP"),
    (EAP_TYPE_GTC, "GTC"),
    (EAP_TYPE_TLS, "TLS"),
    (EAP_TYPE_SIM, "SIM"),
    (EAP_TYPE_TTLS, "TTLS"),
    (EAP_TYPE_AKA, "AKA"),
    (EAP_TYPE_FAST, "FAST"),
    (EAP_TYPE_EXPANDED_TYPES, "Expanded types"),
    (EAP_TYPE_EXPERIMENTAL, "Experimental"),
];

const EAP_TLS_FLAGS_LEN_INCLUDED: u8 = 1 << 7;
const EAP_TLS_FLAGS_MORE_FRAGMENTS: u8 = 1 << 6;
const EAP_TLS_FLAGS_START: u8 = 1 << 5;

/// print-eap.c, eap_tls_flags_values.
const EAP_TLS_FLAGS_VALUES: &[(u8, &str)] = &[
    (EAP_TLS_FLAGS_LEN_INCLUDED, "L bit"),
    (EAP_TLS_FLAGS_MORE_FRAGMENTS, "More fragments bit"),
    (EAP_TLS_FLAGS_START, "Start bit"),
];

const EAP_AKA_CHALLENGE: u8 = 1;
const EAP_AKA_AUTH_REJECT: u8 = 2;
const EAP_AKA_SYNC_FAILURE: u8 = 4;
const EAP_AKA_IDENTITY: u8 = 5;
const EAP_SIM_START: u8 = 10;
const EAP_SIM_CHALLENGE: u8 = 11;
const EAP_AKA_NOTIFICATION: u8 = 12;
const EAP_AKA_REAUTH: u8 = 13;
const EAP_AKA_CLIENT_ERROR: u8 = 14;

/// print-eap.c, eap_aka_subtype_values.
const EAP_AKA_SUBTYPE_VALUES: &[(u8, &str)] = &[
    (EAP_AKA_CHALLENGE, "Challenge"),
    (EAP_AKA_AUTH_REJECT, "Auth reject"),
    (EAP_AKA_SYNC_FAILURE, "Sync failure"),
    (EAP_AKA_IDENTITY, "Identity"),
    (EAP_SIM_START, "Start"),
    (EAP_SIM_CHALLENGE, "Challenge"),
    (EAP_AKA_NOTIFICATION, "Notification"),
    (EAP_AKA_REAUTH, "Reauth"),
    (EAP_AKA_CLIENT_ERROR, "Client error"),
];

/// The L bit, which tells that a length of 32 bits follows the flags.
/// print-eap.c, EAP_TLS_EXTRACT_BIT_L.
fn eap_tls_extract_bit_l(flags: u8) -> bool {
    flags & 0x80 != 0
}

/// The version in the flags of TTLS and FAST. print-eap.c,
/// EAP_TTLS_VERSION.
fn eap_ttls_version(flags: u8) -> u8 {
    flags & 0x07
}

/// Prints the EAP packet in `cp` that the encapsulation says has `length`
/// bytes. print-eap.c, eap_print.
pub fn eap_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "eap";
    let code = get_u8(cp, 0)?;
    let len16 = get_be_u16(cp, 2)?;
    let len = u32::from(len16);
    if len != length {
        // Probably a fragment. RADIUS, for one, may split a message over
        // several attributes with the header in the first only.
        return nd_print!(ndo, "EAP fragment?");
    }
    nd_print!(
        ndo,
        "{} ({code}), id {}, len {len}",
        tok2str(EAP_CODE_VALUES, code).unwrap_or("unknown"),
        get_u8(cp, 1)?
    )?;
    if len < 4 {
        return nd_print!(ndo, " (too short for EAP header)");
    }
    if tcheck_len(cp, 0, usize::from(len16)).is_err() {
        return nd_print_trunc(ndo);
    }
    if code != EAP_REQUEST && code != EAP_RESPONSE {
        return Ok(());
    }
    // RFC 3748, section 4.1.
    if len < 5 {
        return nd_print!(ndo, " (too short for EAP request/response)");
    }
    let subtype = get_u8(cp, 4)?;
    nd_print!(
        ndo,
        "\n\t\t Type {} ({subtype})",
        tok2str(EAP_TYPE_VALUES, subtype).unwrap_or("unknown")
    )?;
    match subtype {
        EAP_TYPE_IDENTITY => {
            // RFC 3748 makes the message optional.
            if len > 5 {
                nd_print!(ndo, ", Identity: ")?;
                nd_printjnp(ndo, cp, 5, len - 5)?;
            }
        }
        EAP_TYPE_NOTIFICATION => {
            // RFC 3748 asks for a message of one byte at least.
            if len < 6 {
                return nd_print!(ndo, " (too short for EAP Notification request/response)");
            }
            nd_print!(ndo, ", Notification: ")?;
            nd_printjnp(ndo, cp, 5, len - 5)?;
        }
        EAP_TYPE_NAK => {
            // One byte for each authentication type that the peer wants.
            if len < 6 {
                return nd_print!(ndo, " (too short for EAP Legacy NAK request/response)");
            }
            let mut sep = "";
            for count in 5..usize::from(len16) {
                let wanted = get_u8(cp, count)?;
                nd_print!(
                    ndo,
                    "{sep} {} ({wanted})",
                    tok2str(EAP_TYPE_VALUES, wanted).unwrap_or("unknown")
                )?;
                sep = ",";
            }
        }
        EAP_TYPE_TTLS | EAP_TYPE_TLS => {
            if len < 6 {
                return nd_print!(ndo, " (too short for EAP TLS/TTLS request/response)");
            }
            let flags = get_u8(cp, 5)?;
            if subtype == EAP_TYPE_TTLS {
                nd_print!(ndo, " TTLSv{}", eap_ttls_version(flags))?;
            }
            print_tls_flags(ndo, flags)?;
            if eap_tls_extract_bit_l(flags) {
                if len < 10 {
                    return nd_print!(
                        ndo,
                        " (too short for EAP TLS/TTLS request/response with length)"
                    );
                }
                nd_print!(ndo, ", len {}", get_be_u32(cp, 6)?)?;
            }
        }
        EAP_TYPE_FAST => {
            if len < 6 {
                return nd_print!(ndo, " (too short for EAP FAST request/response)");
            }
            let flags = get_u8(cp, 5)?;
            nd_print!(ndo, " FASTv{}", eap_ttls_version(flags))?;
            print_tls_flags(ndo, flags)?;
            if eap_tls_extract_bit_l(flags) {
                if len < 10 {
                    return nd_print!(
                        ndo,
                        " (too short for EAP FAST request/response with length)"
                    );
                }
                nd_print!(ndo, ", len {}", get_be_u32(cp, 6)?)?;
            }
            // The original leaves the TLV attributes that follow unprinted.
        }
        EAP_TYPE_AKA | EAP_TYPE_SIM => {
            if len < 6 {
                return nd_print!(ndo, " (too short for EAP SIM/AKA request/response)");
            }
            let sub = get_u8(cp, 5)?;
            nd_print!(
                ndo,
                " subtype [{}] 0x{sub:02x}",
                tok2str(EAP_AKA_SUBTYPE_VALUES, sub).unwrap_or("unknown")
            )?;
            // The original leaves the TLV attributes that follow unprinted.
        }
        _ => {}
    }
    Ok(())
}

/// Prints the flags of TLS, TTLS and FAST.
fn print_tls_flags(ndo: &mut Netdissect, flags: u8) -> PrintResult {
    let names = bittok2str(EAP_TLS_FLAGS_VALUES, u32::from(flags));
    nd_print!(
        ndo,
        " flags [{}] 0x{flags:02x}",
        names.as_deref().unwrap_or("none")
    )
}

/// Prints the EAP over LAN frame in `cp`. print-eap.c, eapol_print.
pub fn eapol_print(ndo: &mut Netdissect, cp: &[u8]) -> PrintResult {
    ndo.protocol = "eap";
    if tcheck_len(cp, 0, EAP_FRAME_LEN).is_err() {
        return nd_print_trunc(ndo);
    }
    let frame_type = get_u8(cp, 1)?;
    let eap_len = get_be_u16(cp, 2)?;
    nd_print!(
        ndo,
        "{} ({frame_type}) v{}, len {eap_len}",
        tok2str(EAP_FRAME_TYPE_VALUES, frame_type).unwrap_or("unknown"),
        get_u8(cp, 0)?
    )?;
    if ndo.vflag < 1 {
        return Ok(());
    }
    if frame_type == EAP_FRAME_TYPE_PACKET {
        if eap_len == 0 {
            return nd_print_trunc(ndo);
        }
        nd_print!(ndo, ", ")?;
        eap_print(ndo, after(cp, EAP_FRAME_LEN), u32::from(eap_len))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    #[test]
    fn tables_match_the_original() {
        let source = read("print-eap.c");
        let defines = c_defines(&source);
        for (name, table) in [
            ("eap_frame_type_values", EAP_FRAME_TYPE_VALUES),
            ("eap_code_values", EAP_CODE_VALUES),
            ("eap_type_values", EAP_TYPE_VALUES),
            ("eap_tls_flags_values", EAP_TLS_FLAGS_VALUES),
            ("eap_aka_subtype_values", EAP_AKA_SUBTYPE_VALUES),
        ] {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
        assert!(source.contains("#define EAP_TLS_EXTRACT_BIT_L(x)\t(((x)&0x80)>>7)"));
        assert!(source.contains("#define EAP_TTLS_VERSION(x)\t\t((x)&0x07)"));
    }

    /// The output of eapol_print for `data` with `vflag`, with the marker
    /// of the original for a cut packet.
    fn eapol(data: &[u8], vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = eapol_print(&mut ndo, data) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// The verbose output for the EAP packet `eap` inside a frame of EAP
    /// over LAN, from the EAP header on.
    fn eap(eap: &[u8]) -> String {
        let len = u8::try_from(eap.len()).expect("small");
        let text = eapol(&[&[1, 0, 0, len][..], eap].concat(), 1);
        let prefix = format!("EAP packet (0) v1, len {len}, ");
        text.strip_prefix(&prefix).expect("frame").to_owned()
    }

    #[test]
    fn frames() {
        assert_eq!(eapol(&[1, 0, 0, 5, 2], 0), "EAP packet (0) v1, len 5");
        assert_eq!(eapol(&[1, 1, 0, 0], 1), "EAPOL start (1) v1, len 0");
        assert_eq!(eapol(&[2, 9, 0, 0], 1), "unknown (9) v2, len 0");
        // eap_extract_read2_asan.out.
        assert_eq!(
            eapol(&[155, 0, 0, 0], 1),
            "EAP packet (0) v155, len 0 [|eap]"
        );
        assert_eq!(eapol(&[1, 0, 0], 1), " [|eap]");
        // The EAP length differs from the frame length.
        assert_eq!(
            eapol(&[1, 0, 0, 5, 2, 1, 0, 6, 1, 0], 1),
            "EAP packet (0) v1, len 5, EAP fragment?"
        );
    }

    #[test]
    fn requests_and_responses() {
        assert_eq!(
            eap(&[2, 7, 0, 9, 1, b'u', b's', b'e', b'r']),
            "Response (2), id 7, len 9\n\t\t Type Identity (1), Identity: user"
        );
        assert_eq!(
            eap(&[1, 7, 0, 5, 1]),
            "Request (1), id 7, len 5\n\t\t Type Identity (1)"
        );
        assert_eq!(
            eap(&[1, 2, 0, 7, 2, b'h', b'i']),
            "Request (1), id 2, len 7\n\t\t Type Notification (2), Notification: hi"
        );
        assert_eq!(
            eap(&[1, 2, 0, 5, 2]),
            "Request (1), id 2, len 5\n\t\t Type Notification (2) \
             (too short for EAP Notification request/response)"
        );
        assert_eq!(
            eap(&[2, 1, 0, 7, 3, 4, 13]),
            "Response (2), id 1, len 7\n\t\t Type Nak (3) MD5-challenge (4), TLS (13)"
        );
        assert_eq!(
            eap(&[2, 1, 0, 6, 3, 99]),
            "Response (2), id 1, len 6\n\t\t Type Nak (3) unknown (99)"
        );
        assert_eq!(
            eap(&[1, 1, 0, 10, 21, 0x81, 0, 0, 1, 0]),
            "Request (1), id 1, len 10\n\t\t Type TTLS (21) TTLSv1 flags [L bit] 0x81, len 256"
        );
        assert_eq!(
            eap(&[1, 1, 0, 9, 13, 0x80, 0, 0, 1]),
            "Request (1), id 1, len 9\n\t\t Type TLS (13) flags [L bit] 0x80 \
             (too short for EAP TLS/TTLS request/response with length)"
        );
        assert_eq!(
            eap(&[1, 1, 0, 6, 13, 0]),
            "Request (1), id 1, len 6\n\t\t Type TLS (13) flags [none] 0x00"
        );
        assert_eq!(
            eap(&[1, 1, 0, 6, 43, 0x61]),
            "Request (1), id 1, len 6\n\t\t Type FAST (43) FASTv1 flags \
             [More fragments bit, Start bit] 0x61"
        );
        assert_eq!(
            eap(&[1, 1, 0, 6, 18, 11]),
            "Request (1), id 1, len 6\n\t\t Type SIM (18) subtype [Challenge] 0x0b"
        );
        assert_eq!(
            eap(&[1, 1, 0, 6, 23, 3]),
            "Request (1), id 1, len 6\n\t\t Type AKA (23) subtype [unknown] 0x03"
        );
        assert_eq!(
            eap(&[1, 1, 0, 6, 4, 0]),
            "Request (1), id 1, len 6\n\t\t Type MD5-challenge (4)"
        );
        for (subtype, name) in [
            (3, "Legacy NAK"),
            (13, "TLS/TTLS"),
            (43, "FAST"),
            (18, "SIM/AKA"),
        ] {
            assert!(
                eap(&[1, 1, 0, 5, subtype])
                    .ends_with(&format!(" (too short for EAP {name} request/response)"))
            );
        }
    }

    #[test]
    fn short_and_cut_packets() {
        assert_eq!(eap(&[3, 1, 0, 4]), "Success (3), id 1, len 4");
        assert_eq!(eap(&[9, 1, 0, 4]), "unknown (9), id 1, len 4");
        assert_eq!(
            eapol(&[1, 0, 0, 3, 3, 1, 0, 3], 1),
            "EAP packet (0) v1, len 3, Success (3), id 1, len 3 (too short for EAP header)"
        );
        assert_eq!(
            eap(&[1, 1, 0, 4]),
            "Request (1), id 1, len 4 (too short for EAP request/response)"
        );
        // The frame announces more than the capture has.
        assert_eq!(
            eapol(&[1, 0, 0, 8, 1, 1, 0, 8, 1, b'a'], 1),
            "EAP packet (0) v1, len 8, Request (1), id 1, len 8 [|eap]"
        );
    }

    #[test]
    fn damaged_frames_do_not_panic() {
        let mut frames = Vec::new();
        for subtype in [1, 2, 3, 13, 18, 21, 23, 43, 255] {
            let mut data = vec![1, 0, 0, 14, 1, 1, 0, 14, subtype, 0xff];
            data.extend([0xff; 8]);
            frames.push(data);
        }
        for data in frames {
            for cut in 0..=data.len() {
                for len in [0, 4, 5, 6, 9, 10, 14, 0xff] {
                    let mut data = data[..cut].to_vec();
                    for at in [3, 7] {
                        if let Some(byte) = data.get_mut(at) {
                            *byte = len;
                        }
                    }
                    for vflag in 0..2 {
                        eapol(&data, vflag);
                    }
                }
            }
        }
    }
}
