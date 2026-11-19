// Copyright (c) 2013, The TCPDUMP project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
// ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
// ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// RFC 4666
//! The SS7 MTP3 User Adaptation layer, RFC 4666. print-m3ua.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, tok2str_or_else};

const M3UA_REL_1_0: u8 = 1;

const M3UA_MSGC_MGMT: u8 = 0;
const M3UA_MSGC_TRANSFER: u8 = 1;
const M3UA_MSGC_SSNM: u8 = 2;
const M3UA_MSGC_ASPSM: u8 = 3;
const M3UA_MSGC_ASPTM: u8 = 4;
const M3UA_MSGC_RKM: u8 = 9;

const MESSAGE_CLASSES: &[(u8, &str)] = &[
    (M3UA_MSGC_MGMT, "Management"),
    (M3UA_MSGC_TRANSFER, "Transfer"),
    (M3UA_MSGC_SSNM, "SS7"),
    (M3UA_MSGC_ASPSM, "ASP"),
    (M3UA_MSGC_ASPTM, "ASP"),
    (M3UA_MSGC_RKM, "Routing Key Management"),
];

const M3UA_MGMT_ERROR: u8 = 0;
const M3UA_MGMT_NOTIFY: u8 = 1;

const MGMT_MESSAGES: &[(u8, &str)] = &[(M3UA_MGMT_ERROR, "Error"), (M3UA_MGMT_NOTIFY, "Notify")];

const M3UA_TRANSFER_DATA: u8 = 1;

const TRANSFER_MESSAGES: &[(u8, &str)] = &[(M3UA_TRANSFER_DATA, "Data")];

const M3UA_SSNM_DUNA: u8 = 1;
const M3UA_SSNM_DAVA: u8 = 2;
const M3UA_SSNM_DAUD: u8 = 3;
const M3UA_SSNM_SCON: u8 = 4;
const M3UA_SSNM_DUPU: u8 = 5;
const M3UA_SSNM_DRST: u8 = 6;

const SS7_MESSAGES: &[(u8, &str)] = &[
    (M3UA_SSNM_DUNA, "Destination Unavailable"),
    (M3UA_SSNM_DAVA, "Destination Available"),
    (M3UA_SSNM_DAUD, "Destination State Audit"),
    (M3UA_SSNM_SCON, "Signalling Congestion"),
    (M3UA_SSNM_DUPU, "Destination User Part Unavailable"),
    (M3UA_SSNM_DRST, "Destination Restricted"),
];

const M3UA_ASP_UP: u8 = 1;
const M3UA_ASP_DN: u8 = 2;
const M3UA_ASP_BEAT: u8 = 3;
const M3UA_ASP_UP_ACK: u8 = 4;
const M3UA_ASP_DN_ACK: u8 = 5;
const M3UA_ASP_BEAT_ACK: u8 = 6;

const ASP_STATE_MESSAGES: &[(u8, &str)] = &[
    (M3UA_ASP_UP, "Up"),
    (M3UA_ASP_DN, "Down"),
    (M3UA_ASP_BEAT, "Heartbeat"),
    (M3UA_ASP_UP_ACK, "Up Acknowledgement"),
    (M3UA_ASP_DN_ACK, "Down Acknowledgement"),
    (M3UA_ASP_BEAT_ACK, "Heartbeat Acknowledgement"),
];

const M3UA_ASP_AC: u8 = 1;
const M3UA_ASP_IA: u8 = 2;
const M3UA_ASP_AC_ACK: u8 = 3;
const M3UA_ASP_IA_ACK: u8 = 4;

const ASP_TRAFFIC_MESSAGES: &[(u8, &str)] = &[
    (M3UA_ASP_AC, "Active"),
    (M3UA_ASP_IA, "Inactive"),
    (M3UA_ASP_AC_ACK, "Active Acknowledgement"),
    (M3UA_ASP_IA_ACK, "Inactive Acknowledgement"),
];

const M3UA_RKM_REQ: u8 = 1;
const M3UA_RKM_RSP: u8 = 2;
const M3UA_RKM_DEREQ: u8 = 3;
const M3UA_RKM_DERSP: u8 = 4;

const ROUTING_KEY_MGMT_MESSAGES: &[(u8, &str)] = &[
    (M3UA_RKM_REQ, "Registration Request"),
    (M3UA_RKM_RSP, "Registration Response"),
    (M3UA_RKM_DEREQ, "Deregistration Request"),
    (M3UA_RKM_DERSP, "Deregistration Response"),
];

/// The message names of a message class. print-m3ua.c, m3ua_msgc2tokary.
fn class_messages(msg_class: u8) -> Option<&'static [(u8, &'static str)]> {
    match msg_class {
        M3UA_MSGC_MGMT => Some(MGMT_MESSAGES),
        M3UA_MSGC_TRANSFER => Some(TRANSFER_MESSAGES),
        M3UA_MSGC_SSNM => Some(SS7_MESSAGES),
        M3UA_MSGC_ASPSM => Some(ASP_STATE_MESSAGES),
        M3UA_MSGC_ASPTM => Some(ASP_TRAFFIC_MESSAGES),
        M3UA_MSGC_RKM => Some(ROUTING_KEY_MGMT_MESSAGES),
        _ => None,
    }
}

const M3UA_PARAM_INFO: u16 = 0x0004;
const M3UA_PARAM_ROUTING_CTX: u16 = 0x0006;
const M3UA_PARAM_DIAGNOSTIC: u16 = 0x0007;
const M3UA_PARAM_HB_DATA: u16 = 0x0009;
const M3UA_PARAM_TRAFFIC_MODE_TYPE: u16 = 0x000b;
const M3UA_PARAM_ERROR_CODE: u16 = 0x000c;
const M3UA_PARAM_STATUS: u16 = 0x000d;
const M3UA_PARAM_ASP_ID: u16 = 0x0011;
const M3UA_PARAM_AFFECTED_POINT_CODE: u16 = 0x0012;
const M3UA_PARAM_CORR_ID: u16 = 0x0013;
const M3UA_PARAM_NETWORK_APPEARANCE: u16 = 0x0200;
const M3UA_PARAM_USER: u16 = 0x0204;
const M3UA_PARAM_CONGESTION_INDICATION: u16 = 0x0205;
const M3UA_PARAM_CONCERNED_DST: u16 = 0x0206;
const M3UA_PARAM_ROUTING_KEY: u16 = 0x0207;
const M3UA_PARAM_REG_RESULT: u16 = 0x0208;
const M3UA_PARAM_DEREG_RESULT: u16 = 0x0209;
const M3UA_PARAM_LOCAL_ROUTING_KEY_ID: u16 = 0x020a;
const M3UA_PARAM_DST_POINT_CODE: u16 = 0x020b;
const M3UA_PARAM_SI: u16 = 0x020c;
const M3UA_PARAM_ORIGIN_POINT_CODE_LIST: u16 = 0x020e;
const M3UA_PARAM_PROTO_DATA: u16 = 0x0210;
const M3UA_PARAM_REG_STATUS: u16 = 0x0212;
const M3UA_PARAM_DEREG_STATUS: u16 = 0x0213;

const PARAM_NAME: &[(u16, &str)] = &[
    (M3UA_PARAM_INFO, "INFO String"),
    (M3UA_PARAM_ROUTING_CTX, "Routing Context"),
    (M3UA_PARAM_DIAGNOSTIC, "Diagnostic Info"),
    (M3UA_PARAM_HB_DATA, "Heartbeat Data"),
    (M3UA_PARAM_TRAFFIC_MODE_TYPE, "Traffic Mode Type"),
    (M3UA_PARAM_ERROR_CODE, "Error Code"),
    (M3UA_PARAM_STATUS, "Status"),
    (M3UA_PARAM_ASP_ID, "ASP Identifier"),
    (M3UA_PARAM_AFFECTED_POINT_CODE, "Affected Point Code"),
    (M3UA_PARAM_CORR_ID, "Correlation ID"),
    (M3UA_PARAM_NETWORK_APPEARANCE, "Network Appearance"),
    (M3UA_PARAM_USER, "User/Cause"),
    (M3UA_PARAM_CONGESTION_INDICATION, "Congestion Indications"),
    (M3UA_PARAM_CONCERNED_DST, "Concerned Destination"),
    (M3UA_PARAM_ROUTING_KEY, "Routing Key"),
    (M3UA_PARAM_REG_RESULT, "Registration Result"),
    (M3UA_PARAM_DEREG_RESULT, "Deregistration Result"),
    (
        M3UA_PARAM_LOCAL_ROUTING_KEY_ID,
        "Local Routing Key Identifier",
    ),
    (M3UA_PARAM_DST_POINT_CODE, "Destination Point Code"),
    (M3UA_PARAM_SI, "Service Indicators"),
    (
        M3UA_PARAM_ORIGIN_POINT_CODE_LIST,
        "Originating Point Code List",
    ),
    (M3UA_PARAM_PROTO_DATA, "Protocol Data"),
    (M3UA_PARAM_REG_STATUS, "Registration Status"),
    (M3UA_PARAM_DEREG_STATUS, "Deregistration Status"),
];

/// The sizes of the structures of the original.
struct Size;

impl Size {
    const COMMON_HEADER: u32 = 8;
    const PARAM_HEADER: u32 = 4;
}

/// Prints the value of the parameter at `p` in `buf`, `size` bytes after
/// its header. print-m3ua.c, tag_value_print.
fn tag_value_print(ndo: &mut Netdissect, buf: &[u8], p: usize, tag: u16, size: u32) -> PrintResult {
    match tag {
        M3UA_PARAM_NETWORK_APPEARANCE | M3UA_PARAM_ROUTING_CTX | M3UA_PARAM_CORR_ID => {
            if size < 4 {
                nd_print_invalid(ndo)?;
            } else {
                // The original reads the word at the parameter header.
                nd_print!(ndo, "0x{:08x}", get_be_u32(buf, p)?)?;
            }
        }
        _ => nd_print!(ndo, "(length {})", size + Size::PARAM_HEADER)?,
    }
    tcheck_len(buf, p, size as usize)?;
    Ok(())
}

/// Prints the parameters in the first `size` bytes of `buf`.
/// print-m3ua.c, m3ua_tags_print.
fn m3ua_tags_print(ndo: &mut Netdissect, buf: &[u8], size: u32) -> PrintResult {
    let size = size as usize;
    let mut p = 0;
    while p < size {
        if p + Size::PARAM_HEADER as usize > size {
            return invalid(ndo, buf, size);
        }
        let tag = get_be_u16(buf, p)?;
        nd_print!(
            ndo,
            "\n\t\t\t{}: ",
            tok2str_or_else(PARAM_NAME, tag, |v| format!(
                "Unknown Parameter (0x{v:04x})"
            ))
        )?;
        let hdr_len = get_be_u16(buf, p + 2)?;
        if u32::from(hdr_len) < Size::PARAM_HEADER {
            return invalid(ndo, buf, size);
        }
        let align = match (p + usize::from(hdr_len)) % 4 {
            0 => 0,
            rest => 4 - rest,
        };
        tcheck_len(buf, p, usize::from(hdr_len) + align)?;
        tag_value_print(ndo, buf, p, tag, u32::from(hdr_len) - Size::PARAM_HEADER)?;
        p += usize::from(hdr_len) + align;
    }
    Ok(())
}

/// The end of the original for a bad length.
fn invalid(ndo: &mut Netdissect, buf: &[u8], size: usize) -> PrintResult {
    nd_print_invalid(ndo)?;
    tcheck_len(buf, 0, size)?;
    Ok(())
}

/// Prints an M3UA message of `size` bytes, header included.
/// print-m3ua.c, m3ua_print.
pub fn m3ua_print(ndo: &mut Netdissect, buf: &[u8], size: u32) -> PrintResult {
    ndo.protocol = "m3ua";
    if size < Size::COMMON_HEADER {
        return invalid(ndo, buf, size as usize);
    }
    tcheck_len(buf, 0, Size::COMMON_HEADER as usize)?;
    if get_u8(buf, 0)? != M3UA_REL_1_0 {
        return Ok(());
    }
    let msg_class = get_u8(buf, 2)?;
    nd_print!(
        ndo,
        "\n\t\t{}",
        tok2str_or_else(MESSAGE_CLASSES, msg_class, |v| format!(
            "Unknown message class {v}"
        ))
    )?;
    if let Some(messages) = class_messages(msg_class) {
        nd_print!(
            ndo,
            " {} Message",
            tok2str_or_else(messages, get_u8(buf, 3)?, |v| format!(
                "Unknown (0x{v:02x})"
            ))
        )?;
    }
    let len = get_be_u32(buf, 4)?;
    if size != len {
        nd_print!(
            ndo,
            "\n\t\t\t@@@@@@ Corrupted length {len} of message @@@@@@"
        )
    } else {
        m3ua_tags_print(
            ndo,
            after(buf, Size::COMMON_HEADER as usize),
            len - Size::COMMON_HEADER,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(buf: &[u8], size: u32) -> (String, Result<(), Stop>) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = m3ua_print(&mut ndo, buf, size);
            assert_eq!(ndo.protocol, "m3ua");
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn message(class: u8, kind: u8, params: &[u8]) -> Vec<u8> {
        let mut data = vec![M3UA_REL_1_0, 0, class, kind];
        data.extend((8 + params.len() as u32).to_be_bytes());
        data.extend(params);
        data
    }

    fn len(data: &[u8]) -> u32 {
        data.len() as u32
    }

    #[test]
    fn prints_a_transfer_message() {
        // The shape of isupvv.out, a parameter of 13 bytes padded to 16,
        // then a network appearance, which shows its own header.
        let mut params = vec![0, 2, 0, 13];
        params.extend([0; 12]);
        params.extend([0x02, 0x00, 0, 8, 1, 2, 3, 4]);
        let m = message(M3UA_MSGC_TRANSFER, M3UA_TRANSFER_DATA, &params);
        let (out, result) = print(&m, len(&m));
        assert!(result.is_ok());
        assert_eq!(
            out,
            "\n\t\tTransfer Data Message\
            \n\t\t\tUnknown Parameter (0x0002): (length 13)\
            \n\t\t\tNetwork Appearance: 0x02000008"
        );
    }

    #[test]
    fn prints_the_class_and_the_type() {
        let m = message(M3UA_MSGC_ASPTM, M3UA_ASP_IA_ACK, &[]);
        assert_eq!(print(&m, 8).0, "\n\t\tASP Inactive Acknowledgement Message");
        let m = message(M3UA_MSGC_RKM, 9, &[]);
        assert_eq!(
            print(&m, 8).0,
            "\n\t\tRouting Key Management Unknown (0x09) Message"
        );
        let m = message(200, 1, &[]);
        assert_eq!(print(&m, 8).0, "\n\t\tUnknown message class 200");
        // Other versions print nothing.
        let mut m = message(M3UA_MSGC_MGMT, 0, &[]);
        *m.first_mut().expect("version") = 2;
        assert_eq!(print(&m, 8).0, "");
    }

    #[test]
    fn checks_the_lengths() {
        let m = message(M3UA_MSGC_MGMT, M3UA_MGMT_NOTIFY, &[]);
        assert_eq!(
            print(&m, 12).0,
            "\n\t\tManagement Notify Message\n\t\t\t@@@@@@ Corrupted length 8 of message @@@@@@"
        );
        let (out, result) = print(&m, 7);
        assert_eq!(out, " (invalid)");
        assert!(result.is_ok());
        // A size past the capture stops after the marker.
        let (out, result) = print(m.get(..4).expect("bytes"), 7);
        assert_eq!(out, " (invalid)");
        assert!(result.is_err());
        // A parameter header cut by the end of the message.
        let m = message(M3UA_MSGC_MGMT, M3UA_MGMT_ERROR, &[0, 4]);
        assert!(print(&m, 10).0.ends_with("Error Message (invalid)"));
        // A parameter length below the size of the header.
        let m = message(M3UA_MSGC_MGMT, M3UA_MGMT_ERROR, &[0, 4, 0, 3]);
        assert!(
            print(&m, 12)
                .0
                .ends_with("Error Message\n\t\t\tINFO String:  (invalid)")
        );
        // A routing context too short for its value.
        let m = message(M3UA_MSGC_MGMT, M3UA_MGMT_ERROR, &[0, 6, 0, 6, 0, 0, 0, 0]);
        assert!(
            print(&m, 16)
                .0
                .ends_with("\n\t\t\tRouting Context:  (invalid)")
        );
        // The padding of a parameter has to be in the capture.
        let m = message(M3UA_MSGC_MGMT, M3UA_MGMT_ERROR, &[0, 4, 0, 5, 0]);
        let (out, result) = print(&m, 16);
        assert!(
            out.ends_with("Corrupted length 13 of message @@@@@@"),
            "{out}"
        );
        assert!(result.is_ok());
        let mut m = message(M3UA_MSGC_MGMT, M3UA_MGMT_ERROR, &[0, 4, 0, 5, 0]);
        *m.get_mut(7).expect("length") = 16;
        let (out, result) = print(&m, 16);
        assert!(out.ends_with("\n\t\t\tINFO String: "), "{out}");
        assert!(result.is_err());
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-m3ua.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_m3ua.rs"));
        assert_eq!(constants.len(), 54);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (MESSAGE_CLASSES, "MessageClasses"),
            (MGMT_MESSAGES, "MgmtMessages"),
            (TRANSFER_MESSAGES, "TransferMessages"),
            (SS7_MESSAGES, "SS7Messages"),
            (ASP_STATE_MESSAGES, "ASPStateMessages"),
            (ASP_TRAFFIC_MESSAGES, "ASPTrafficMessages"),
            (ROUTING_KEY_MGMT_MESSAGES, "RoutingKeyMgmtMessages"),
        ] {
            assert_eq!(
                values(table),
                c_table_values(&source, name, &defines),
                "{name}"
            );
        }
        assert_eq!(
            values(PARAM_NAME),
            c_table_values(&source, "ParamName", &defines)
        );
        // The class of each table in m3ua_msgc2tokary.
        let start = source.find("m3ua_msgc2tokary[] = {").expect("table");
        let body = source.get(start..).expect("table");
        let body = body.get(..body.find("};").expect("end")).expect("end");
        let mut classes = 0;
        for line in body.lines().filter(|line| line.contains("{ M3UA_MSGC_")) {
            let mut words = line.split(|c: char| !c.is_alphanumeric() && c != '_');
            let class = words.find(|w| w.starts_with("M3UA_MSGC_")).expect("class");
            let table = words.find(|w| !w.is_empty()).expect("table");
            let value = u8::try_from(*defines.get(class).expect("define")).expect("u8");
            let expected = match table {
                "MgmtMessages" => MGMT_MESSAGES,
                "TransferMessages" => TRANSFER_MESSAGES,
                "SS7Messages" => SS7_MESSAGES,
                "ASPStateMessages" => ASP_STATE_MESSAGES,
                "ASPTrafficMessages" => ASP_TRAFFIC_MESSAGES,
                "RoutingKeyMgmtMessages" => ROUTING_KEY_MGMT_MESSAGES,
                other => panic!("{other}"),
            };
            assert_eq!(class_messages(value), Some(expected), "{class}");
            classes += 1;
        }
        assert_eq!(classes, 6);
    }
}
