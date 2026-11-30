// Copyright (c) 1998-2006 The TCPDUMP project
//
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
// Original code by Carles Kishimoto <Carles.Kishimoto@bsc.es>

//! The VLAN Query Protocol of Cisco. print-vqp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_etheraddr_string, get_ipaddr_string};
use crate::extract::{get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, PrintResult, nd_print};
use crate::util_print::{nd_print_invalid, nd_printjnp, print_unknown_data, tok2str};

const VQP_VERSION: u8 = 1;

const VQP_OBJ_REQ_JOIN_PORT: u8 = 0x01;
const VQP_OBJ_RESP_VLAN: u8 = 0x02;
const VQP_OBJ_REQ_RECONFIRM: u8 = 0x03;
const VQP_OBJ_RESP_RECONFIRM: u8 = 0x04;

const VQP_MSG_TYPE_VALUES: &[(u8, &str)] = &[
    (VQP_OBJ_REQ_JOIN_PORT, "Request, Join Port"),
    (VQP_OBJ_RESP_VLAN, "Response, VLAN"),
    (VQP_OBJ_REQ_RECONFIRM, "Request, Reconfirm"),
    (VQP_OBJ_RESP_RECONFIRM, "Response, Reconfirm"),
];

const VQP_ERROR_CODE_VALUES: &[(u8, &str)] = &[
    (0x00, "No error"),
    (0x03, "Access denied"),
    (0x04, "Shutdown port"),
    (0x05, "Wrong VTP domain"),
];

const VQP_OBJ_IP_ADDRESS: u32 = 0x0c01;
const VQP_OBJ_PORT_NAME: u32 = 0x0c02;
const VQP_OBJ_VLAN_NAME: u32 = 0x0c03;
const VQP_OBJ_VTP_DOMAIN: u32 = 0x0c04;
const VQP_OBJ_ETHERNET_PKT: u32 = 0x0c05;
const VQP_OBJ_MAC_NULL: u32 = 0x0c06;
const VQP_OBJ_MAC_ADDRESS: u32 = 0x0c08;

const VQP_OBJ_VALUES: &[(u32, &str)] = &[
    (VQP_OBJ_IP_ADDRESS, "Client IP Address"),
    (VQP_OBJ_PORT_NAME, "Port Name"),
    (VQP_OBJ_VLAN_NAME, "VLAN Name"),
    (VQP_OBJ_VTP_DOMAIN, "VTP Domain"),
    (VQP_OBJ_ETHERNET_PKT, "Ethernet Packet"),
    (VQP_OBJ_MAC_NULL, "MAC Null"),
    (VQP_OBJ_MAC_ADDRESS, "MAC Address"),
];

/// struct vqp_common_header_t.
struct Header;

impl Header {
    const VERSION: usize = 0;
    const MSG_TYPE: usize = 1;
    const ERROR_CODE: usize = 2;
    const NITEMS: usize = 3;
    const SEQUENCE: usize = 4;
    const SIZE: u32 = 8;
}

/// struct vqp_obj_tlv_t.
struct Tlv;

impl Tlv {
    const OBJ_TYPE: usize = 0;
    const OBJ_LENGTH: usize = 4;
    const SIZE: u32 = 6;
}

/// Prints a VQP message of `len` bytes. print-vqp.c, vqp_print.
pub fn vqp_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "vqp";
    tcheck_len_longjmp(pptr, 0, Header::SIZE as usize)?;
    if Header::SIZE > len {
        return nd_print_invalid(ndo);
    }
    let version = get_u8(pptr, Header::VERSION)?;
    if version != VQP_VERSION {
        return nd_print!(ndo, "VQP version {version} packet not supported");
    }
    let msg_type = get_u8(pptr, Header::MSG_TYPE)?;
    let msg_type = match tok2str(VQP_MSG_TYPE_VALUES, msg_type) {
        Some(name) => name.to_owned(),
        None => format!("unknown ({msg_type})"),
    };
    let error_code = get_u8(pptr, Header::ERROR_CODE)?;
    let error_name = tok2str(VQP_ERROR_CODE_VALUES, error_code).unwrap_or("unknown");
    if ndo.vflag < 1 {
        return nd_print!(
            ndo,
            "VQPv{version} {msg_type} Message, error-code {error_name} ({error_code}), length {len}"
        );
    }
    let mut nitems = get_u8(pptr, Header::NITEMS)?;
    let sequence = get_be_u32(pptr, Header::SEQUENCE)?;
    nd_print!(
        ndo,
        "\n\tVQPv{version}, {msg_type} Message, error-code {error_name} ({error_code}), seq 0x{sequence:08x}, items {nitems}, length {len}"
    )?;
    let mut tptr = Header::SIZE as usize;
    let mut tlen = len - Header::SIZE;
    while nitems != 0 && tlen != 0 {
        tcheck_len_longjmp(pptr, tptr, Tlv::SIZE as usize)?;
        if Tlv::SIZE > tlen {
            return nd_print_invalid(ndo);
        }
        let obj_type = get_be_u32(pptr, tptr + Tlv::OBJ_TYPE)?;
        let obj_len = get_be_u16(pptr, tptr + Tlv::OBJ_LENGTH)?;
        tptr += Tlv::SIZE as usize;
        tlen -= Tlv::SIZE;
        nd_print!(
            ndo,
            "\n\t  {} Object (0x{obj_type:08x}), length {obj_len}, value: ",
            tok2str(VQP_OBJ_VALUES, obj_type).unwrap_or("Unknown")
        )?;
        if obj_type == 0 || obj_len == 0 {
            return Ok(());
        }
        tcheck_len_longjmp(pptr, tptr, usize::from(obj_len))?;
        let obj_len = u32::from(obj_len);
        if obj_len > tlen {
            return nd_print_invalid(ndo);
        }
        match obj_type {
            VQP_OBJ_IP_ADDRESS => {
                if obj_len != 4 {
                    return nd_print_invalid(ndo);
                }
                let addr = get_ipaddr_string(ndo, pptr, tptr)?;
                let value = get_be_u32(pptr, tptr)?;
                nd_print!(ndo, "{addr} (0x{value:08x})")?;
            }
            VQP_OBJ_PORT_NAME | VQP_OBJ_VLAN_NAME | VQP_OBJ_VTP_DOMAIN | VQP_OBJ_ETHERNET_PKT => {
                nd_printjnp(ndo, pptr, tptr, obj_len)?;
            }
            VQP_OBJ_MAC_ADDRESS | VQP_OBJ_MAC_NULL => {
                if obj_len as usize != MAC_ADDR_LEN {
                    return nd_print_invalid(ndo);
                }
                let addr = get_etheraddr_string(ndo, pptr, tptr)?;
                nd_print!(ndo, "{addr}")?;
            }
            _ => {
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, pptr, tptr, "\n\t    ", obj_len)?;
                }
            }
        }
        tptr += obj_len as usize;
        tlen -= obj_len;
        nitems -= 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], len: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            result = vqp_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8], vflag: u32) -> String {
        let len = u32::try_from(data.len()).expect("length");
        let (out, result) = print(data, len, vflag);
        assert!(result.is_ok(), "{out}");
        out
    }

    #[test]
    fn constants_tables_and_sizes_match_the_original() {
        let source = read("print-vqp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_vqp.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 12);
        assert_eq!(
            c_table_values(&source, "vqp_msg_type_values", &defines),
            values(VQP_MSG_TYPE_VALUES)
        );
        assert_eq!(
            c_table_values(&source, "vqp_error_code_values", &defines),
            values(VQP_ERROR_CODE_VALUES)
        );
        assert_eq!(
            c_table_values(&source, "vqp_obj_values", &defines),
            values(VQP_OBJ_VALUES)
        );
        assert_eq!(c_struct_size(&source, "vqp_common_header_t"), Header::SIZE);
        assert_eq!(c_struct_size(&source, "vqp_obj_tlv_t"), Tlv::SIZE);
    }

    #[test]
    fn the_header_alone_without_v() {
        assert_eq!(
            whole(&[1, 2, 3, 0, 0, 0, 0, 1], 0),
            "VQPv1 Response, VLAN Message, error-code Access denied (3), length 8"
        );
        assert_eq!(
            whole(&[1, 9, 7, 0, 0, 0, 0, 1], 0),
            "VQPv1 unknown (9) Message, error-code unknown (7), length 8"
        );
        assert_eq!(
            whole(&[2, 1, 0, 0, 0, 0, 0, 1], 0),
            "VQP version 2 packet not supported"
        );
        assert_eq!(print(&[1; 8], 7, 0).0, " (invalid)");
    }

    #[test]
    fn objects_with_v() {
        let mut data = vec![1, 1, 0, 4, 0x12, 0x34, 0x56, 0x78];
        data.extend_from_slice(&[0, 0, 0x0c, 0x01, 0, 4, 10, 0, 0, 1]);
        data.extend_from_slice(&[0, 0, 0x0c, 0x02, 0, 3, b'F', b'a', b'0']);
        data.extend_from_slice(&[0, 0, 0x0c, 0x08, 0, 6, 0, 1, 2, 3, 4, 5]);
        data.extend_from_slice(&[0, 0, 0x0d, 0x00, 0, 2, 0xab, 0xcd]);
        assert_eq!(
            whole(&data, 1),
            "\n\tVQPv1, Request, Join Port Message, error-code No error (0), seq 0x12345678, items 4, length 47\
             \n\t  Client IP Address Object (0x00000c01), length 4, value: 10.0.0.1 (0x0a000001)\
             \n\t  Port Name Object (0x00000c02), length 3, value: Fa0\
             \n\t  MAC Address Object (0x00000c08), length 6, value: 00:01:02:03:04:05\
             \n\t  Unknown Object (0x00000d00), length 2, value: \n\t    0x0000:  abcd"
        );
    }

    #[test]
    fn bad_objects() {
        let mut data = vec![1, 1, 0, 1, 0, 0, 0, 0];
        data.extend_from_slice(&[0, 0, 0x0c, 0x01, 0, 3, 10, 0, 0]);
        assert!(whole(&data, 1).ends_with("length 3, value:  (invalid)"));
        // A zero type ends the message.
        let mut data = vec![1, 1, 0, 2, 0, 0, 0, 0];
        data.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0]);
        assert!(whole(&data, 1).ends_with("length 1, value: "));
        // A length past the message.
        let mut data = vec![1, 1, 0, 1, 0, 0, 0, 0];
        data.extend_from_slice(&[0, 0, 0x0c, 0x02, 0, 2, b'a', b'b']);
        let (out, result) = print(&data, 15, 1);
        assert!(result.is_ok());
        assert!(out.ends_with("length 2, value:  (invalid)"), "{out}");
        // vqp-oobr.out ends in the middle of the first object.
        let data = [1, 0x7f, 0x1f, 27, 0x80, 0xf9, 0, 0, 0, 0];
        let (out, result) = print(&data, 18, 1);
        assert_eq!(
            out,
            "\n\tVQPv1, unknown (127) Message, error-code unknown (31), seq 0x80f90000, items 27, length 18"
        );
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
