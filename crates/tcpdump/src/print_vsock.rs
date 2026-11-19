// Copyright (c) 2016 Gerard Garcia <nouboh@gmail.com>
// Copyright (c) 2017 Red Hat, Inc.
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

//! Linux vsock monitor headers. print-vsock.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_le_u16, get_le_u32, get_le_u64};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::util_print::{nd_print_trunc, print_unknown_data, tok2str};

const AF_VSOCK_TRANSPORT_UNKNOWN: u16 = 0;
const AF_VSOCK_TRANSPORT_NO_INFO: u16 = 1;
const AF_VSOCK_TRANSPORT_VIRTIO: u16 = 2;

const VSOCK_TRANSPORT: &[(u16, &str)] = &[
    (AF_VSOCK_TRANSPORT_UNKNOWN, "UNKNOWN"),
    (AF_VSOCK_TRANSPORT_NO_INFO, "NO_INFO"),
    (AF_VSOCK_TRANSPORT_VIRTIO, "VIRTIO"),
];

const AF_VSOCK_OP_UNKNOWN: u16 = 0;
const AF_VSOCK_OP_CONNECT: u16 = 1;
const AF_VSOCK_OP_DISCONNECT: u16 = 2;
const AF_VSOCK_OP_CONTROL: u16 = 3;
const AF_VSOCK_OP_PAYLOAD: u16 = 4;

const VSOCK_OP: &[(u16, &str)] = &[
    (AF_VSOCK_OP_UNKNOWN, "UNKNOWN"),
    (AF_VSOCK_OP_CONNECT, "CONNECT"),
    (AF_VSOCK_OP_DISCONNECT, "DISCONNECT"),
    (AF_VSOCK_OP_CONTROL, "CONTROL"),
    (AF_VSOCK_OP_PAYLOAD, "PAYLOAD"),
];

const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;

const VIRTIO_TYPE: &[(u16, &str)] = &[(VIRTIO_VSOCK_TYPE_STREAM, "STREAM")];

const VIRTIO_VSOCK_OP_INVALID: u16 = 0;
const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
const VIRTIO_VSOCK_OP_RST: u16 = 3;
const VIRTIO_VSOCK_OP_SHUTDOWN: u16 = 4;
const VIRTIO_VSOCK_OP_RW: u16 = 5;
const VIRTIO_VSOCK_OP_CREDIT_UPDATE: u16 = 6;
const VIRTIO_VSOCK_OP_CREDIT_REQUEST: u16 = 7;

const VIRTIO_OP: &[(u16, &str)] = &[
    (VIRTIO_VSOCK_OP_INVALID, "INVALID"),
    (VIRTIO_VSOCK_OP_REQUEST, "REQUEST"),
    (VIRTIO_VSOCK_OP_RESPONSE, "RESPONSE"),
    (VIRTIO_VSOCK_OP_RST, "RST"),
    (VIRTIO_VSOCK_OP_SHUTDOWN, "SHUTDOWN"),
    (VIRTIO_VSOCK_OP_RW, "RW"),
    (VIRTIO_VSOCK_OP_CREDIT_UPDATE, "CREDIT UPDATE"),
    (VIRTIO_VSOCK_OP_CREDIT_REQUEST, "CREDIT REQUEST"),
];

/// The sizes of `struct af_vsockmon_hdr` and `struct virtio_vsock_hdr`.
const AF_VSOCKMON_HDR_LEN: u32 = 32;
const VIRTIO_VSOCK_HDR_LEN: u32 = 44;

/// Prints the virtio header at `hdr`, which the caller has checked.
/// print-vsock.c, vsock_virtio_hdr_print.
fn vsock_virtio_hdr_print(ndo: &mut Netdissect, hdr: &[u8], at: usize) -> PrintResult {
    nd_print!(ndo, "len {}", get_le_u32(hdr, at + 24)?)?;
    let virtio_type = get_le_u16(hdr, at + 28)?;
    match tok2str(VIRTIO_TYPE, virtio_type) {
        Some(name) => nd_print!(ndo, ", type {name}")?,
        None => nd_print!(ndo, ", type Invalid type ({virtio_type})")?,
    }
    let op = get_le_u16(hdr, at + 30)?;
    match tok2str(VIRTIO_OP, op) {
        Some(name) => nd_print!(ndo, ", op {name}")?,
        None => nd_print!(ndo, ", op Invalid op ({op})")?,
    }
    nd_print!(ndo, ", flags {:x}", get_le_u32(hdr, at + 32)?)?;
    nd_print!(ndo, ", buf_alloc {}", get_le_u32(hdr, at + 36)?)?;
    nd_print!(ndo, ", fwd_cnt {}", get_le_u32(hdr, at + 40)?)
}

/// print-vsock.c, vsock_transport_hdr_size.
fn vsock_transport_hdr_size(transport: u16) -> u32 {
    match transport {
        AF_VSOCK_TRANSPORT_VIRTIO => VIRTIO_VSOCK_HDR_LEN,
        _ => 0,
    }
}

/// Prints the transport header after the monitor header, and returns
/// false when the capture is too short for it. print-vsock.c,
/// vsock_transport_hdr_print.
fn vsock_transport_hdr_print(
    ndo: &mut Netdissect,
    transport: u16,
    p: &[u8],
    caplen: u32,
) -> Result<bool, crate::netdissect::Stop> {
    if caplen < AF_VSOCKMON_HDR_LEN + vsock_transport_hdr_size(transport) {
        return Ok(false);
    }
    if transport == AF_VSOCK_TRANSPORT_VIRTIO {
        nd_print!(ndo, " (")?;
        vsock_virtio_hdr_print(ndo, p, AF_VSOCKMON_HDR_LEN as usize)?;
        nd_print!(ndo, ")")?;
    }
    Ok(true)
}

/// print-vsock.c, vsock_hdr_print.
fn vsock_hdr_print(ndo: &mut Netdissect, p: &[u8], caplen: u32) -> PrintResult {
    let transport = get_le_u16(p, 26)?;
    match tok2str(VSOCK_TRANSPORT, transport) {
        Some(name) => nd_print!(ndo, "{name}")?,
        None => nd_print!(ndo, "Invalid transport ({transport})")?,
    }
    let mut complete = true;
    if ndo.vflag != 0 {
        complete = vsock_transport_hdr_print(ndo, transport, p, caplen)?;
        if complete {
            nd_print!(ndo, "\n\t")?;
        }
    } else {
        nd_print!(ndo, " ")?;
    }
    let src_cid = get_le_u64(p, 0)?;
    let dst_cid = get_le_u64(p, 8)?;
    let src_port = get_le_u32(p, 16)?;
    let dst_port = get_le_u32(p, 20)?;
    let op = get_le_u16(p, 24)?;
    let op_name = match tok2str(VSOCK_OP, op) {
        Some(name) => name.to_string(),
        None => format!(" invalid op ({op})"),
    };
    nd_print!(
        ndo,
        "{src_cid}.{src_port} > {dst_cid}.{dst_port} {op_name}, length {caplen}"
    )?;
    if !complete {
        return nd_print_trunc(ndo);
    }
    let total_hdr_size = AF_VSOCKMON_HDR_LEN + vsock_transport_hdr_size(transport);
    if ndo.vflag > 1 && op == AF_VSOCK_OP_PAYLOAD {
        if caplen <= total_hdr_size {
            return nd_print_trunc(ndo);
        }
        nd_print!(ndo, "\n")?;
        print_unknown_data(
            ndo,
            p,
            total_hdr_size as usize,
            "\t",
            caplen - total_hdr_size,
        )?;
    }
    Ok(())
}

/// The printer for `DLT_VSOCK`. print-vsock.c, vsock_if_print.
pub fn vsock_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "vsock";
    let caplen = h.caplen;
    if caplen < AF_VSOCKMON_HDR_LEN {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return Ok(());
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(AF_VSOCKMON_HDR_LEN);
    vsock_hdr_print(ndo, p, caplen)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_enums, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            let h = PacketHeader {
                ts: Timeval { sec: 0, usec: 0 },
                caplen: data.len() as u32,
                len: data.len() as u32,
            };
            vsock_if_print(&mut ndo, &h, data).expect("printed");
        }
        String::from_utf8(out).expect("text")
    }

    fn monitor(op: u16, transport: u16) -> Vec<u8> {
        let mut data = 3u64.to_le_bytes().to_vec();
        data.extend(2u64.to_le_bytes());
        data.extend(1024u32.to_le_bytes());
        data.extend(80u32.to_le_bytes());
        data.extend(op.to_le_bytes());
        data.extend(transport.to_le_bytes());
        data.extend([44, 0, 0, 0]);
        data
    }

    fn virtio(op: u16) -> Vec<u8> {
        let mut data = vec![0; 24];
        data.extend(5u32.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend(op.to_le_bytes());
        data.extend(0xabu32.to_le_bytes());
        data.extend(262_144u32.to_le_bytes());
        data.extend(7u32.to_le_bytes());
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-vsock.c");
        let enums = c_enums(&source);
        let constants = module_constants(include_str!("print_vsock.rs"));
        let sizes = ["AF_VSOCKMON_HDR_LEN", "VIRTIO_VSOCK_HDR_LEN"];
        assert_eq!(constants.len(), 17 + sizes.len());
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(enums.get(name), Some(&value), "{name}");
            }
        }
        for (table, name) in [
            (values(VSOCK_TRANSPORT), "vsock_transport"),
            (values(VSOCK_OP), "vsock_op"),
            (values(VIRTIO_TYPE), "virtio_type"),
            (values(VIRTIO_OP), "virtio_op"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &enums), "{name}");
        }
    }

    #[test]
    fn headers() {
        let mut data = monitor(4, 2);
        data.extend(virtio(5));
        data.extend(b"hi");
        assert_eq!(
            print_with(&data, 0),
            "VIRTIO 3.1024 > 2.80 PAYLOAD, length 78"
        );
        assert_eq!(
            print_with(&data, 1),
            "VIRTIO (len 5, type STREAM, op RW, flags ab, buf_alloc 262144, fwd_cnt 7)\
             \n\t3.1024 > 2.80 PAYLOAD, length 78"
        );
        assert!(
            print_with(&data, 2).ends_with("length 78\n\t0x0000:  6869"),
            "{}",
            print_with(&data, 2)
        );
        let mut data = monitor(9, 7);
        data.extend(virtio(9));
        assert_eq!(
            print_with(&data, 1),
            "Invalid transport (7)\n\t3.1024 > 2.80  invalid op (9), length 76"
        );
        let mut data = monitor(1, 2);
        let mut body = virtio(9);
        body[28] = 4;
        data.extend(body);
        assert_eq!(
            print_with(&data, 1),
            "VIRTIO (len 5, type Invalid type (4), op Invalid op (9), flags ab, \
             buf_alloc 262144, fwd_cnt 7)\n\t3.1024 > 2.80 CONNECT, length 76"
        );
    }

    #[test]
    fn short_captures() {
        assert_eq!(print_with(&[0; 31], 1), " [|vsock]");
        let data = monitor(4, 2);
        assert_eq!(
            print_with(&data, 1),
            "VIRTIO3.1024 > 2.80 PAYLOAD, length 32 [|vsock]"
        );
        let mut data = monitor(4, 1);
        assert_eq!(
            print_with(&data, 2),
            "NO_INFO\n\t3.1024 > 2.80 PAYLOAD, length 32 [|vsock]"
        );
        data.push(0xee);
        assert!(print_with(&data, 2).ends_with("length 33\n\t0x0000:  ee"));
    }
}
