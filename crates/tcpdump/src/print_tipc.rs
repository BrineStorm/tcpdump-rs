// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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
// specification:
//     https://web.archive.org/web/20150302152944/http://tipc.sourceforge.net/doc/draft-spec-tipc-07.html
//     https://web.archive.org/web/20161025110514/http://tipc.sourceforge.net/doc/tipc_message_formats.html

//! Transparent Inter-Process Communication (TIPC). print-tipc.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::get_be_u32;
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::util_print::tok2str;

const TIPC_USER_LOW_IMPORTANCE: u32 = 0;
const TIPC_USER_MEDIUM_IMPORTANCE: u32 = 1;
const TIPC_USER_HIGH_IMPORTANCE: u32 = 2;
const TIPC_USER_CRITICAL_IMPORTANCE: u32 = 3;
const TIPC_USER_BCAST_PROTOCOL: u32 = 5;
const TIPC_USER_MSG_BUNDLER: u32 = 6;
const TIPC_USER_LINK_PROTOCOL: u32 = 7;
const TIPC_USER_CONN_MANAGER: u32 = 8;
const TIPC_USER_CHANGEOVER_PROTOCOL: u32 = 10;
const TIPC_USER_NAME_DISTRIBUTOR: u32 = 11;
const TIPC_USER_MSG_FRAGMENTER: u32 = 12;
const TIPC_USER_LINK_CONFIG: u32 = 13;

const TIPC_CONN_MSG: u32 = 0;
const TIPC_DIRECT_MSG: u32 = 1;
const TIPC_NAMED_MSG: u32 = 2;
const TIPC_MCAST_MSG: u32 = 3;

const TIPCUSER_VALUES: &[(u32, &str)] = &[
    (TIPC_USER_LOW_IMPORTANCE, "Low Importance Data payload"),
    (
        TIPC_USER_MEDIUM_IMPORTANCE,
        "Medium Importance Data payload",
    ),
    (TIPC_USER_HIGH_IMPORTANCE, "High Importance Data payload"),
    (
        TIPC_USER_CRITICAL_IMPORTANCE,
        "Critical Importance Data payload",
    ),
    (TIPC_USER_BCAST_PROTOCOL, "Broadcast Link Protocol internal"),
    (TIPC_USER_MSG_BUNDLER, "Message Bundler Protocol internal"),
    (TIPC_USER_LINK_PROTOCOL, "Link State Protocol internal"),
    (TIPC_USER_CONN_MANAGER, "Connection Manager internal"),
    (
        TIPC_USER_CHANGEOVER_PROTOCOL,
        "Link Changeover Protocol internal",
    ),
    (
        TIPC_USER_NAME_DISTRIBUTOR,
        "Name Table Update Protocol internal",
    ),
    (
        TIPC_USER_MSG_FRAGMENTER,
        "Message Fragmentation Protocol internal",
    ),
    (
        TIPC_USER_LINK_CONFIG,
        "Neighbor Detection Protocol internal",
    ),
];

// The names of the direct and the multicast types are swapped in the
// original.
const TIPCMTYPE_VALUES: &[(u32, &str)] = &[
    (TIPC_CONN_MSG, "CONN_MSG"),
    (TIPC_DIRECT_MSG, "MCAST_MSG"),
    (TIPC_NAMED_MSG, "NAMED_MSG"),
    (TIPC_MCAST_MSG, "DIRECT_MSG"),
];

const TIPC_LINKCONF_MTYPE_VALUES: &[(u32, &str)] = &[(0, "Link request"), (1, "Link response")];

/// A TIPC address as zone, cluster and node. print-tipc.c, TIPC_ZONE,
/// TIPC_CLUSTER and TIPC_NODE.
fn addr(addr: u32) -> String {
    format!(
        "{}.{}.{}",
        (addr >> 24) & 0xff,
        (addr >> 12) & 0xfff,
        addr & 0xfff
    )
}

/// The fields of the first two words that every header has.
struct Common {
    ver: u32,
    user: &'static str,
    hsize: u32,
    msize: u32,
    w1: u32,
    mtype: u32,
}

/// print-tipc.c, TIPC_VER, TIPC_USER, TIPC_HSIZE, TIPC_MSIZE and
/// TIPC_MTYPE.
fn common(bp: &[u8]) -> Result<Common, crate::netdissect::Truncated> {
    let w0 = get_be_u32(bp, 0)?;
    let w1 = get_be_u32(bp, 4)?;
    Ok(Common {
        ver: (w0 >> 29) & 0x07,
        user: tok2str(TIPCUSER_VALUES, (w0 >> 25) & 0x0f).unwrap_or("unknown"),
        hsize: (w0 >> 21) & 0x0f,
        msize: w0 & 0x1ffff,
        w1,
        mtype: (w1 >> 29) & 0x07,
    })
}

/// print-tipc.c, print_payload.
fn print_payload(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let c = common(bp)?;
    let prev_node = get_be_u32(bp, 12)?;
    let orig_port = get_be_u32(bp, 16)?;
    let dest_port = get_be_u32(bp, 20)?;
    let mtype = tok2str(TIPCMTYPE_VALUES, c.mtype).unwrap_or("Unknown");
    let rest = format!(
        "headerlength {} bytes, MessageSize {} bytes, {}, messageType {mtype}",
        c.hsize * 4,
        c.msize,
        c.user
    );
    if c.hsize <= 6 {
        return nd_print!(
            ndo,
            "TIPC v{}.0 {}:{orig_port} > {dest_port}, {rest}",
            c.ver,
            addr(prev_node)
        );
    }
    let orig_node = get_be_u32(bp, 24)?;
    let dest_node = get_be_u32(bp, 28)?;
    nd_print!(
        ndo,
        "TIPC v{}.0 {}:{orig_port} > {}:{dest_port}, {rest}",
        c.ver,
        addr(orig_node),
        addr(dest_node)
    )?;
    if ndo.vflag != 0 {
        let broadcast_ack = c.w1 & 0xffff;
        let w2 = get_be_u32(bp, 8)?;
        let (link_ack, link_seq) = ((w2 >> 16) & 0xffff, w2 & 0xffff);
        nd_print!(
            ndo,
            "\n\tPrevious Node {}, Broadcast Ack {broadcast_ack}, Link Ack {link_ack}, Link \
             Sequence {link_seq}",
            addr(prev_node)
        )?;
    }
    Ok(())
}

/// print-tipc.c, print_internal.
fn print_internal(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let c = common(bp)?;
    let orig_node = get_be_u32(bp, 24)?;
    let dest_node = get_be_u32(bp, 28)?;
    let mtype = tok2str(TIPCMTYPE_VALUES, c.mtype).unwrap_or("Unknown");
    nd_print!(
        ndo,
        "TIPC v{}.0 {} > {}, headerlength {} bytes, MessageSize {} bytes, {}, messageType \
         {mtype} (0x{:08x})",
        c.ver,
        addr(orig_node),
        addr(dest_node),
        c.hsize * 4,
        c.msize,
        c.user,
        c.w1
    )?;
    if ndo.vflag != 0 {
        let seq_gap = (c.w1 >> 16) & 0x1fff;
        let broadcast_ack = c.w1 & 0xffff;
        let w2 = get_be_u32(bp, 8)?;
        let (bc_gap_after, bc_gap_to) = ((w2 >> 16) & 0xffff, w2 & 0xffff);
        let prev_node = get_be_u32(bp, 12)?;
        let w4 = get_be_u32(bp, 16)?;
        let (last_sent_frag, next_sent_frag) = ((w4 >> 16) & 0xffff, w4 & 0xffff);
        let sess_no = (get_be_u32(bp, 20)? >> 16) & 0xffff;
        let trans_seq = get_be_u32(bp, 32)?;
        let w9 = get_be_u32(bp, 36)?;
        let (msg_cnt, link_tol) = ((w9 >> 16) & 0xffff, w9 & 0xffff);
        nd_print!(
            ndo,
            "\n\tPrevious Node {}, Session No. {sess_no}, Broadcast Ack {broadcast_ack}, \
             Sequence Gap {seq_gap},  Broadcast Gap After {bc_gap_after}, Broadcast Gap To \
             {bc_gap_to}, Last Sent Packet No. {last_sent_frag}, Next sent Packet No. \
             {next_sent_frag}, Transport Sequence {trans_seq}, msg_count {msg_cnt}, Link \
             Tolerance {link_tol}",
            addr(prev_node)
        )?;
    }
    Ok(())
}

/// print-tipc.c, print_link_conf.
fn print_link_conf(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let c = common(bp)?;
    let dest_domain = get_be_u32(bp, 8)?;
    let prev_node = get_be_u32(bp, 12)?;
    let mtype = tok2str(TIPC_LINKCONF_MTYPE_VALUES, c.mtype).unwrap_or("Unknown");
    nd_print!(
        ndo,
        "TIPC v{}.0 {} > {}, headerlength {} bytes, MessageSize {} bytes, {}, messageType \
         {mtype}",
        c.ver,
        addr(prev_node),
        addr(dest_domain),
        c.hsize * 4,
        c.msize,
        c.user
    )?;
    if ndo.vflag != 0 {
        let node_sig = c.w1 & 0xffff;
        let ntwrk_id = get_be_u32(bp, 16)?;
        let media_id = get_be_u32(bp, 20)? & 0xff;
        nd_print!(
            ndo,
            "\n\tNodeSignature {node_sig}, network_id {ntwrk_id}, media_id {media_id}"
        )?;
    }
    Ok(())
}

/// Prints the TIPC header at `bp`. A message of an unknown user prints
/// nothing. print-tipc.c, tipc_print.
pub fn tipc_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    ndo.protocol = "tipc";
    let user = (get_be_u32(bp, 0)? >> 25) & 0x0f;
    match user {
        TIPC_USER_LOW_IMPORTANCE
        | TIPC_USER_MEDIUM_IMPORTANCE
        | TIPC_USER_HIGH_IMPORTANCE
        | TIPC_USER_CRITICAL_IMPORTANCE
        | TIPC_USER_NAME_DISTRIBUTOR
        | TIPC_USER_CONN_MANAGER => print_payload(ndo, bp),
        TIPC_USER_LINK_CONFIG => print_link_conf(ndo, bp),
        TIPC_USER_BCAST_PROTOCOL
        | TIPC_USER_MSG_BUNDLER
        | TIPC_USER_LINK_PROTOCOL
        | TIPC_USER_CHANGEOVER_PROTOCOL
        | TIPC_USER_MSG_FRAGMENTER => print_internal(ndo, bp),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(words: &[u32], vflag: u32) -> (String, PrintResult) {
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = tipc_print(&mut ndo, &data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    /// The first word with version 2, `user`, `hsize` words and a message
    /// of 100 bytes.
    fn w0(user: u32, hsize: u32) -> u32 {
        (2 << 29) | (user << 25) | (hsize << 21) | 100
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-tipc.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_tipc.rs"));
        assert_eq!(constants.len(), 16);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(TIPCUSER_VALUES),
            c_table_values(&source, "tipcuser_values", &defines)
        );
        assert_eq!(
            values(TIPCMTYPE_VALUES),
            c_table_values(&source, "tipcmtype_values", &defines)
        );
        assert_eq!(
            values(TIPC_LINKCONF_MTYPE_VALUES),
            c_table_values(&source, "tipc_linkconf_mtype_values", &defines)
        );
    }

    #[test]
    fn payload_messages() {
        let node = (1 << 24) | (2 << 12) | 3;
        let words = [w0(0, 6), 1 << 29, 0, node, 7, 8];
        let (text, result) = print(&words, 1);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "TIPC v2.0 1.2.3:7 > 8, headerlength 24 bytes, MessageSize 100 bytes, Low \
             Importance Data payload, messageType MCAST_MSG"
        );
        let words = [
            w0(11, 10),
            (3 << 29) | 5,
            0x0009_000a,
            node,
            7,
            8,
            node + 1,
            node + 2,
        ];
        let (text, _) = print(&words, 1);
        assert_eq!(
            text,
            "TIPC v2.0 1.2.4:7 > 1.2.5:8, headerlength 40 bytes, MessageSize 100 bytes, Name \
             Table Update Protocol internal, messageType DIRECT_MSG\n\tPrevious Node 1.2.3, \
             Broadcast Ack 5, Link Ack 9, Link Sequence 10"
        );
        let (text, result) = print(&words[..7], 0);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn internal_and_link_messages() {
        let words = [
            w0(7, 10),
            (1 << 29) | (3 << 16) | 4,
            0x0005_0006,
            1,
            0x0007_0008,
            0x0009_0000,
            2,
            3,
            11,
            0x000c_000d,
        ];
        let (text, _) = print(&words, 1);
        assert_eq!(
            text,
            "TIPC v2.0 0.0.2 > 0.0.3, headerlength 40 bytes, MessageSize 100 bytes, Link \
             State Protocol internal, messageType MCAST_MSG (0x20030004)\n\tPrevious Node \
             0.0.1, Session No. 9, Broadcast Ack 4, Sequence Gap 3,  Broadcast Gap After 5, \
             Broadcast Gap To 6, Last Sent Packet No. 7, Next sent Packet No. 8, Transport \
             Sequence 11, msg_count 12, Link Tolerance 13"
        );
        let words = [w0(13, 6), (2 << 29) | 0x1234, 3, 4, 5, 0x1ff];
        let (text, _) = print(&words, 1);
        assert_eq!(
            text,
            "TIPC v2.0 0.0.4 > 0.0.3, headerlength 24 bytes, MessageSize 100 bytes, Neighbor \
             Detection Protocol internal, messageType Unknown\n\tNodeSignature 4660, \
             network_id 5, media_id 255"
        );
        let (text, result) = print(&[w0(4, 6)], 1);
        assert_eq!(text, "");
        assert!(result.is_ok());
    }
}
