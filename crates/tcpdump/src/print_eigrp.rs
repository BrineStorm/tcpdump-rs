// Copyright (c) 1998-2004  Hannes Gredler <hannes@gredler.at>
//      The TCPDUMP project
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

//! The Enhanced Interior Gateway Routing Protocol. print-eigrp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_bytes, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck, trunc_here};
use crate::util_print::{bittok2str, print_unknown_data, tok2str};

const EIGRP_VERSION: u8 = 2;

const EIGRP_OPCODE_VALUES: &[(u8, &str)] = &[
    (1, "Update"),
    (3, "Query"),
    (4, "Reply"),
    (5, "Hello"),
    (6, "IPX SAP"),
    (7, "Probe"),
];

const EIGRP_COMMON_HEADER_FLAG_VALUES: &[(u32, &str)] = &[
    (0x01, "Init"),
    (0x02, "Conditionally Received"),
    (0x04, "Restart"),
    (0x08, "End-of-Table"),
];

const EIGRP_TLV_GENERAL_PARM: u16 = 0x0001;
const EIGRP_TLV_AUTH: u16 = 0x0002;
const EIGRP_TLV_SEQ: u16 = 0x0003;
const EIGRP_TLV_SW_VERSION: u16 = 0x0004;
const EIGRP_TLV_MCAST_SEQ: u16 = 0x0005;
const EIGRP_TLV_IP_INT: u16 = 0x0102;
const EIGRP_TLV_IP_EXT: u16 = 0x0103;
const EIGRP_TLV_AT_INT: u16 = 0x0202;
const EIGRP_TLV_AT_EXT: u16 = 0x0203;
const EIGRP_TLV_AT_CABLE_SETUP: u16 = 0x0204;
const EIGRP_TLV_IPX_INT: u16 = 0x0302;
const EIGRP_TLV_IPX_EXT: u16 = 0x0303;

const EIGRP_TLV_VALUES: &[(u16, &str)] = &[
    (EIGRP_TLV_GENERAL_PARM, "General Parameters"),
    (EIGRP_TLV_AUTH, "Authentication"),
    (EIGRP_TLV_SEQ, "Sequence"),
    (EIGRP_TLV_SW_VERSION, "Software Version"),
    (EIGRP_TLV_MCAST_SEQ, "Next Multicast Sequence"),
    (EIGRP_TLV_IP_INT, "IP Internal routes"),
    (EIGRP_TLV_IP_EXT, "IP External routes"),
    (EIGRP_TLV_AT_INT, "AppleTalk Internal routes"),
    (EIGRP_TLV_AT_EXT, "AppleTalk External routes"),
    (EIGRP_TLV_AT_CABLE_SETUP, "AppleTalk Cable setup"),
    (EIGRP_TLV_IPX_INT, "IPX Internal routes"),
    (EIGRP_TLV_IPX_EXT, "IPX External routes"),
];

const EIGRP_EXT_PROTO_ID_VALUES: &[(u8, &str)] = &[
    (0x01, "IGRP"),
    (0x02, "EIGRP"),
    (0x03, "Static"),
    (0x04, "RIP"),
    (0x05, "Hello"),
    (0x06, "OSPF"),
    (0x07, "IS-IS"),
    (0x08, "EGP"),
    (0x09, "BGP"),
    (0x0a, "IDRP"),
    (0x0b, "Connected"),
];

// The sizes of the structs of the original. The IP route structs count one
// byte of the destination, which takes up to four.
const COMMON_HEADER_LEN: u32 = 20;
const TLV_HEADER_LEN: u32 = 4;
const GENERAL_PARM_LEN: u32 = 8;
const SW_VERSION_LEN: u32 = 4;
const IP_INT_LEN: u32 = 22;
const IP_EXT_LEN: u32 = 42;
const AT_CABLE_SETUP_LEN: u32 = 8;
const AT_INT_LEN: u32 = 24;
const AT_EXT_LEN: u32 = 40;

const INDENT: &str = "\n\t    ";

/// Prints an EIGRP packet. print-eigrp.c, eigrp_print.
pub fn eigrp_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "eigrp";
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| eigrp_body(ndo, pptr, len))
}

fn eigrp_body(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    tcheck(pptr, 0, COMMON_HEADER_LEN as usize)?;

    let version = get_u8(pptr, 0)?;
    if version != EIGRP_VERSION {
        return Ok(nd_print!(
            ndo,
            "EIGRP version {version} packet not supported"
        )?);
    }
    let opcode = get_u8(pptr, 1)?;
    let opcode_name = tok2str(EIGRP_OPCODE_VALUES, opcode);

    // Without -v only the type of the message.
    if ndo.vflag < 1 {
        let name = opcode_name.map_or_else(|| format!("unknown ({opcode})"), str::to_string);
        return Ok(nd_print!(ndo, "EIGRP {name}, length: {len}")?);
    }

    if len < COMMON_HEADER_LEN {
        let name = opcode_name.map_or_else(|| format!("unknown ({opcode})"), str::to_string);
        return Ok(nd_print!(
            ndo,
            "EIGRP {name}, length: {len} (too short, < {COMMON_HEADER_LEN})"
        )?);
    }
    let mut tlen = len - COMMON_HEADER_LEN;

    let name = opcode_name.map_or_else(|| format!("unknown, type: {opcode}"), str::to_string);
    let flags = bittok2str(EIGRP_COMMON_HEADER_FLAG_VALUES, get_be_u32(pptr, 4)?);
    nd_print!(
        ndo,
        "\n\tEIGRP v{version}, opcode: {name} ({opcode}), chksum: 0x{:04x}, Flags: [{}]\
         \n\tseq: 0x{:08x}, ack: 0x{:08x}, VRID: {}, AS: {}, length: {tlen}",
        get_be_u16(pptr, 2)?,
        flags.as_deref().unwrap_or("none"),
        get_be_u32(pptr, 8)?,
        get_be_u32(pptr, 12)?,
        get_be_u16(pptr, 16)?,
        get_be_u16(pptr, 18)?,
    )?;

    let mut tptr = after(pptr, COMMON_HEADER_LEN as usize);
    while tlen > 0 {
        tcheck(tptr, 0, TLV_HEADER_LEN as usize)?;
        let tlv_len = u32::from(get_be_u16(tptr, 2)?);
        let tlv_type = get_be_u16(tptr, 0)?;

        if tlv_len < TLV_HEADER_LEN || tlv_len > tlen {
            print_unknown_data(ndo, tptr, TLV_HEADER_LEN as usize, INDENT, tlen)?;
            return Ok(());
        }

        let tlv_name = tok2str(EIGRP_TLV_VALUES, tlv_type).unwrap_or("Unknown");
        nd_print!(
            ndo,
            "\n\t  {tlv_name} TLV (0x{tlv_type:04x}), length: {tlv_len}"
        )?;
        // The original checks the length again here, which the check above
        // already rules out.
        let tlv = after(tptr, TLV_HEADER_LEN as usize);
        let tlv_tlen = tlv_len - TLV_HEADER_LEN;
        tcheck(tptr, 0, tlv_len as usize)?;

        tlv_print(ndo, tlv_type, tlv, tlv_tlen)?;

        // An additional dump.
        if ndo.vflag > 1 {
            print_unknown_data(ndo, tptr, TLV_HEADER_LEN as usize, INDENT, tlv_tlen)?;
        }
        tptr = after(tptr, tlv_len as usize);
        tlen -= tlv_len;
    }
    Ok(())
}

/// Prints " (too short, < N)" with the size of the TLV header and its
/// value when `tlv_tlen` is less than `need`, and says whether it did.
fn too_short(ndo: &mut Netdissect, tlv_tlen: u32, need: u32) -> Result<bool, Stop> {
    if tlv_tlen < need {
        nd_print!(ndo, " (too short, < {})", TLV_HEADER_LEN + need)?;
        return Ok(true);
    }
    Ok(false)
}

/// Prints the value of one TLV, `tlv_tlen` bytes at `tlv`. The body of the
/// switch in print-eigrp.c, eigrp_print.
fn tlv_print(ndo: &mut Netdissect, tlv_type: u16, tlv: &[u8], tlv_tlen: u32) -> PrintResult {
    match tlv_type {
        EIGRP_TLV_GENERAL_PARM => {
            if too_short(ndo, tlv_tlen, GENERAL_PARM_LEN)? {
                return Ok(());
            }
            nd_print!(
                ndo,
                "\n\t    holdtime: {}s, k1 {}, k2 {}, k3 {}, k4 {}, k5 {}",
                get_be_u16(tlv, 6)?,
                get_u8(tlv, 0)?,
                get_u8(tlv, 1)?,
                get_u8(tlv, 2)?,
                get_u8(tlv, 3)?,
                get_u8(tlv, 4)?,
            )
        }
        EIGRP_TLV_SW_VERSION => {
            if too_short(ndo, tlv_tlen, SW_VERSION_LEN)? {
                return Ok(());
            }
            nd_print!(
                ndo,
                "\n\t    IOS version: {}.{}, EIGRP version {}.{}",
                get_u8(tlv, 0)?,
                get_u8(tlv, 1)?,
                get_u8(tlv, 2)?,
                get_u8(tlv, 3)?,
            )
        }
        EIGRP_TLV_IP_INT | EIGRP_TLV_IP_EXT => {
            let ext = tlv_type == EIGRP_TLV_IP_EXT;
            let need = if ext { IP_EXT_LEN } else { IP_INT_LEN };
            if too_short(ndo, tlv_tlen, need)? {
                return Ok(());
            }
            // The delay starts the metric that comes before the prefix.
            let delay_at = if ext { 24 } else { 4 };
            let plen_at = (need - 2) as usize;
            let bit_length = get_u8(tlv, plen_at)?;
            if bit_length > 32 {
                return nd_print!(ndo, "\n\t    illegal prefix length {bit_length}");
            }
            // The prefix may reach past the TLV, the original reads it from
            // the captured data all the same.
            let byte_length = usize::from(bit_length).div_ceil(8);
            let mut prefix = [0; 4];
            if let Some(start) = prefix.get_mut(..byte_length) {
                start.copy_from_slice(get_bytes(tlv, plen_at + 1, byte_length)?);
            }
            let text = get_ipaddr_string(ndo, &prefix, 0)?;
            nd_print!(
                ndo,
                "\n\t    IPv4 prefix: {text:>15}/{bit_length}, nexthop: "
            )?;
            if get_be_u32(tlv, 0)? == 0 {
                nd_print!(ndo, "self")?;
            } else {
                let nexthop = get_ipaddr_string(ndo, tlv, 0)?;
                nd_print!(ndo, "{nexthop}")?;
            }
            if ext {
                let router = get_ipaddr_string(ndo, tlv, 4)?;
                let proto =
                    tok2str(EIGRP_EXT_PROTO_ID_VALUES, get_u8(tlv, 22)?).unwrap_or("unknown");
                nd_print!(
                    ndo,
                    "\n\t      origin-router {router}, origin-as {}, origin-proto {proto}, \
                     flags [0x{:02x}], tag 0x{:08x}, metric {}",
                    get_be_u32(tlv, 8)?,
                    get_u8(tlv, 23)?,
                    get_be_u32(tlv, 12)?,
                    get_be_u32(tlv, 16)?,
                )?;
            }
            metric_print(ndo, tlv, delay_at)
        }
        EIGRP_TLV_AT_CABLE_SETUP => {
            if too_short(ndo, tlv_tlen, AT_CABLE_SETUP_LEN)? {
                return Ok(());
            }
            nd_print!(
                ndo,
                "\n\t    Cable-range: {}-{}, Router-ID {}",
                get_be_u16(tlv, 0)?,
                get_be_u16(tlv, 2)?,
                get_be_u32(tlv, 4)?,
            )
        }
        EIGRP_TLV_AT_INT | EIGRP_TLV_AT_EXT => {
            let ext = tlv_type == EIGRP_TLV_AT_EXT;
            let need = if ext { AT_EXT_LEN } else { AT_INT_LEN };
            if too_short(ndo, tlv_tlen, need)? {
                return Ok(());
            }
            let cable = (need - 4) as usize;
            nd_print!(
                ndo,
                "\n\t     Cable-Range: {}-{}, nexthop: ",
                get_be_u16(tlv, cable)?,
                get_be_u16(tlv, cable + 2)?,
            )?;
            if get_be_u32(tlv, 0)? == 0 {
                nd_print!(ndo, "self")?;
            } else {
                nd_print!(ndo, "{}.{}", get_be_u16(tlv, 0)?, get_be_u16(tlv, 2)?)?;
            }
            if ext {
                let proto =
                    tok2str(EIGRP_EXT_PROTO_ID_VALUES, get_u8(tlv, 16)?).unwrap_or("unknown");
                nd_print!(
                    ndo,
                    "\n\t      origin-router {}, origin-as {}, origin-proto {proto}, \
                     flags [0x{:02x}], tag 0x{:08x}, metric {}",
                    get_be_u32(tlv, 4)?,
                    get_be_u32(tlv, 8)?,
                    get_u8(tlv, 17)?,
                    get_be_u32(tlv, 12)?,
                    get_be_u16(tlv, 18)?,
                )?;
            }
            metric_print(ndo, tlv, if ext { 20 } else { 4 })
        }
        // The original names the authentication, sequence and IPX TLVs
        // but has no decoder for them.
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, tlv, 0, INDENT, tlv_tlen)?;
            }
            Ok(())
        }
    }
}

/// Prints the delay, bandwidth, MTU, hop count, reliability and load that
/// start at `at` in a route TLV.
fn metric_print(ndo: &mut Netdissect, tlv: &[u8], at: usize) -> PrintResult {
    nd_print!(
        ndo,
        "\n\t      delay {} ms, bandwidth {} Kbps, mtu {}, hop {}, reliability {}, load {}",
        get_be_u32(tlv, at)? / 100,
        get_be_u32(tlv, at + 4)?,
        get_be_u24(tlv, at + 8)?,
        get_u8(tlv, at + 11)?,
        get_u8(tlv, at + 12)?,
        get_u8(tlv, at + 13)?,
    )
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as an EIGRP packet of `len` bytes with `-v` levels
    /// `vflag`, with the truncation marker that the caller of the original
    /// adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = eigrp_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        run(data, data.len() as u32, vflag)
    }

    /// A common header with `opcode` and `flags`, sequence 1, ack 2 and
    /// AS 100, followed by `tlvs`.
    fn packet(opcode: u8, flags: u32, tlvs: &[&[u8]]) -> Vec<u8> {
        let mut p = vec![2, opcode, 0x12, 0x34];
        p.extend(flags.to_be_bytes());
        p.extend([0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 100]);
        for tlv in tlvs {
            p.extend_from_slice(tlv);
        }
        p
    }

    /// The two header lines with -v for a Hello without flags.
    fn hello_header(length: u32) -> String {
        format!(
            "\n\tEIGRP v2, opcode: Hello (5), chksum: 0x1234, Flags: [none]\
             \n\tseq: 0x00000001, ack: 0x00000002, VRID: 0, AS: 100, length: {length}"
        )
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-eigrp.c");
        let defines = c_constants(&[&source]);
        for (name, value) in [
            ("EIGRP_VERSION", u64::from(EIGRP_VERSION)),
            ("EIGRP_TLV_GENERAL_PARM", EIGRP_TLV_GENERAL_PARM.into()),
            ("EIGRP_TLV_AUTH", EIGRP_TLV_AUTH.into()),
            ("EIGRP_TLV_SEQ", EIGRP_TLV_SEQ.into()),
            ("EIGRP_TLV_SW_VERSION", EIGRP_TLV_SW_VERSION.into()),
            ("EIGRP_TLV_MCAST_SEQ", EIGRP_TLV_MCAST_SEQ.into()),
            ("EIGRP_TLV_IP_INT", EIGRP_TLV_IP_INT.into()),
            ("EIGRP_TLV_IP_EXT", EIGRP_TLV_IP_EXT.into()),
            ("EIGRP_TLV_AT_INT", EIGRP_TLV_AT_INT.into()),
            ("EIGRP_TLV_AT_EXT", EIGRP_TLV_AT_EXT.into()),
            ("EIGRP_TLV_AT_CABLE_SETUP", EIGRP_TLV_AT_CABLE_SETUP.into()),
            ("EIGRP_TLV_IPX_INT", EIGRP_TLV_IPX_INT.into()),
            ("EIGRP_TLV_IPX_EXT", EIGRP_TLV_IPX_EXT.into()),
        ] {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(EIGRP_OPCODE_VALUES),
            c_table_values(&source, "eigrp_opcode_values", &defines)
        );
        assert_eq!(
            values(EIGRP_COMMON_HEADER_FLAG_VALUES),
            c_table_values(&source, "eigrp_common_header_flag_values", &defines)
        );
        assert_eq!(
            values(EIGRP_TLV_VALUES),
            c_table_values(&source, "eigrp_tlv_values", &defines)
        );
        assert_eq!(
            values(EIGRP_EXT_PROTO_ID_VALUES),
            c_table_values(&source, "eigrp_ext_proto_id_values", &defines)
        );
    }

    #[test]
    fn without_v_only_the_type_is_printed() {
        assert_eq!(print(&packet(5, 0, &[]), 0), "EIGRP Hello, length: 20");
        assert_eq!(
            print(&packet(9, 0, &[]), 0),
            "EIGRP unknown (9), length: 20"
        );
        let mut old = packet(5, 0, &[]);
        old[0] = 1;
        assert_eq!(print(&old, 1), "EIGRP version 1 packet not supported");
        assert_eq!(print(&packet(5, 0, &[])[..19], 0), " [|eigrp]");
        assert_eq!(
            run(&packet(9, 0, &[]), 19, 1),
            "EIGRP unknown (9), length: 19 (too short, < 20)"
        );
        assert_eq!(
            print(&packet(9, 0x0f, &[]), 1),
            "\n\tEIGRP v2, opcode: unknown, type: 9 (9), chksum: 0x1234, \
             Flags: [Init, Conditionally Received, Restart, End-of-Table]\
             \n\tseq: 0x00000001, ack: 0x00000002, VRID: 0, AS: 100, length: 0"
        );
    }

    #[test]
    fn parameters_versions_and_other_tlvs() {
        let parm: &[u8] = &[0, 1, 0, 12, 1, 0, 1, 0, 0, 0, 0, 15];
        let version: &[u8] = &[0, 4, 0, 8, 12, 4, 1, 2];
        let seq: &[u8] = &[0, 3, 0, 7, 4, 10, 0];
        let p = packet(5, 0, &[parm, version, seq]);
        assert_eq!(
            print(&p, 1),
            format!(
                "{}\n\t  General Parameters TLV (0x0001), length: 12\
                 \n\t    holdtime: 15s, k1 1, k2 0, k3 1, k4 0, k5 0\
                 \n\t  Software Version TLV (0x0004), length: 8\
                 \n\t    IOS version: 12.4, EIGRP version 1.2\
                 \n\t  Sequence TLV (0x0003), length: 7\
                 \n\t    0x0000:  040a 00",
                hello_header(27)
            )
        );
        // From -vv on every value is dumped after it is decoded.
        assert_eq!(
            print(&p, 2),
            format!(
                "{}\n\t  General Parameters TLV (0x0001), length: 12\
                 \n\t    holdtime: 15s, k1 1, k2 0, k3 1, k4 0, k5 0\
                 \n\t    0x0000:  0100 0100 0000 000f\
                 \n\t  Software Version TLV (0x0004), length: 8\
                 \n\t    IOS version: 12.4, EIGRP version 1.2\
                 \n\t    0x0000:  0c04 0102\
                 \n\t  Sequence TLV (0x0003), length: 7\
                 \n\t    0x0000:  040a 00",
                hello_header(27)
            )
        );
        let unknown: &[u8] = &[0x09, 0x99, 0, 4];
        assert_eq!(
            print(&packet(5, 0, &[unknown]), 1),
            format!("{}\n\t  Unknown TLV (0x0999), length: 4", hello_header(4))
        );
    }

    #[test]
    fn ip_routes() {
        let internal: &[u8] = &[
            1, 2, 0, 28, 0, 0, 0, 0, 0, 0, 0x27, 0x10, 0, 0, 1, 0, 0, 0x05, 0xdc, 1, 255, 1, 0, 0,
            24, 10, 1, 2,
        ];
        let external: &[u8] = &[
            1, 3, 0, 46, 10, 0, 0, 1, 1, 2, 3, 4, 0, 0, 0xfd, 0xe8, 0xde, 0xad, 0xbe, 0xef, 0, 0,
            0, 7, 0, 0, 9, 0x40, 0, 0, 0x0a, 0, 0, 0, 0x03, 0xe8, 0, 0x05, 0xdc, 2, 200, 3, 0, 0,
            8, 10,
        ];
        assert_eq!(
            print(&packet(1, 0, &[internal, external]), 1),
            "\n\tEIGRP v2, opcode: Update (1), chksum: 0x1234, Flags: [none]\
             \n\tseq: 0x00000001, ack: 0x00000002, VRID: 0, AS: 100, length: 74\
             \n\t  IP Internal routes TLV (0x0102), length: 28\
             \n\t    IPv4 prefix:        10.1.2.0/24, nexthop: self\
             \n\t      delay 100 ms, bandwidth 256 Kbps, mtu 1500, hop 1, reliability 255, load 1\
             \n\t  IP External routes TLV (0x0103), length: 46\
             \n\t    IPv4 prefix:        10.0.0.0/8, nexthop: 10.0.0.1\
             \n\t      origin-router 1.2.3.4, origin-as 65000, origin-proto BGP, flags [0x40], \
             tag 0xdeadbeef, metric 7\
             \n\t      delay 25 ms, bandwidth 1000 Kbps, mtu 1500, hop 2, reliability 200, load 3"
        );
    }

    #[test]
    fn odd_prefixes_follow_the_original() {
        let mut tlv = vec![1, 2, 0, 26];
        tlv.extend([0; 20]);
        tlv.extend([33, 10]);
        assert_eq!(
            print(&packet(5, 0, &[&tlv]), 1),
            format!(
                "{}\n\t  IP Internal routes TLV (0x0102), length: 26\
                 \n\t    illegal prefix length 33",
                hello_header(26)
            )
        );
        // A prefix of 32 bits reads three bytes past the TLV.
        tlv[24] = 32;
        let mut p = packet(5, 0, &[&tlv]);
        p.extend([20, 30, 40]);
        assert_eq!(
            run(&p, 46, 1),
            format!(
                "{}\n\t  IP Internal routes TLV (0x0102), length: 26\
                 \n\t    IPv4 prefix:     10.20.30.40/32, nexthop: self\
                 \n\t      delay 0 ms, bandwidth 0 Kbps, mtu 0, hop 0, reliability 0, load 0",
                hello_header(26)
            )
        );
        // When the capture ends there, the packet is cut.
        assert_eq!(
            run(&p[..47], 46, 1),
            format!(
                "{}\n\t  IP Internal routes TLV (0x0102), length: 26 [|eigrp]",
                hello_header(26)
            )
        );
    }

    #[test]
    fn appletalk_tlvs() {
        let cable: &[u8] = &[2, 4, 0, 12, 0, 100, 0, 200, 0, 0, 0, 5];
        let internal: &[u8] = &[
            2, 2, 0, 28, 0, 1, 0, 2, 0, 0, 0, 100, 0, 0, 0, 9, 0, 1, 0, 1, 2, 3, 0, 0, 0, 10, 0, 20,
        ];
        let external: &[u8] = &[
            2, 3, 0, 44, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 0x10, 0x0c, 1, 0x01, 0x2c, 0,
            0, 0, 0, 0, 0, 0, 1, 0, 0, 2, 3, 4, 5, 0, 0, 0, 1, 0, 2,
        ];
        assert_eq!(
            print(&packet(5, 0, &[cable, internal, external]), 1),
            format!(
                "{}\n\t  AppleTalk Cable setup TLV (0x0204), length: 12\
                 \n\t    Cable-range: 100-200, Router-ID 5\
                 \n\t  AppleTalk Internal routes TLV (0x0202), length: 28\
                 \n\t     Cable-Range: 10-20, nexthop: 1.2\
                 \n\t      delay 1 ms, bandwidth 9 Kbps, mtu 256, hop 1, reliability 2, load 3\
                 \n\t  AppleTalk External routes TLV (0x0203), length: 44\
                 \n\t     Cable-Range: 1-2, nexthop: self\
                 \n\t      origin-router 7, origin-as 8, origin-proto unknown, flags [0x01], \
                 tag 0x00000010, metric 300\
                 \n\t      delay 0 ms, bandwidth 1 Kbps, mtu 2, hop 3, reliability 4, load 5",
                hello_header(84)
            )
        );
    }

    #[test]
    fn bad_lengths_follow_the_original() {
        let version: &[u8] = &[0, 4, 0, 4];
        let route: &[u8] = &[1, 2, 0, 10, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            print(&packet(5, 0, &[version, route]), 1),
            format!(
                "{}\n\t  Software Version TLV (0x0004), length: 4 (too short, < 8)\
                 \n\t  IP Internal routes TLV (0x0102), length: 10 (too short, < 26)",
                hello_header(14)
            )
        );
        // A TLV shorter than its header or longer than the rest stops the
        // packet with a dump of the rest after the header.
        let short: &[u8] = &[0, 1, 0, 2, 0xaa, 0xbb];
        assert_eq!(
            print(&packet(5, 0, &[short]), 1),
            format!("{}\n\t    0x0000:  aabb", hello_header(6))
        );
        let long: &[u8] = &[0, 1, 0, 9, 0xaa, 0xbb, 0xcc];
        assert_eq!(
            print(&packet(5, 0, &[long]), 1),
            format!("{}\n\t    0x0000:  aabb cc", hello_header(7))
        );
        // A TLV that the capture cuts.
        let parm: &[u8] = &[0, 1, 0, 12, 1, 0, 1, 0, 0, 0, 0];
        assert_eq!(
            run(&packet(5, 0, &[parm]), 32, 1),
            format!(
                "{}\n\t  General Parameters TLV (0x0001), length: 12 [|eigrp]",
                hello_header(12)
            )
        );
        assert_eq!(
            run(&packet(5, 0, &[&parm[..3]]), 32, 1),
            format!("{} [|eigrp]", hello_header(12))
        );
    }
}
