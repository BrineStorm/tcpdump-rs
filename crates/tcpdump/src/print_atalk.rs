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

//! AppleTalk over LocalTalk, Ethernet and UDP, with AARP. print-atalk.c and
//! appletalk.h.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::ethertype::ETHERTYPE_ATALK;
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::PacketHeader;
use crate::print_eigrp::eigrp_print;
use crate::util_print::{fn_print_char, nd_print_trunc, tok2str};

const LAP_SHORT_DDP: u8 = 1;
const LAP_DDP: u8 = 2;

const DDP_SIZE: u32 = 13;
const DDP_S_SIZE: u32 = 5;
const DDP_RTMP: u8 = 1;
const DDP_RTMP_REQUEST: u8 = 5;
const DDP_NBP: u8 = 2;
const DDP_ATP: u8 = 3;
const DDP_ECHO: u8 = 4;
const DDP_IP: u8 = 22;
const DDP_ARP: u8 = 23;
const DDP_EIGRP: u8 = 88;
const DDP_KLAP: u8 = 0x4b;

const ATP_REQ_CODE: u8 = 0x40;
const ATP_RSP_CODE: u8 = 0x80;
const ATP_REL_CODE: u8 = 0xc0;
const ATP_XO: u8 = 0x20;
const ATP_EOM: u8 = 0x10;
const ATP_STS: u8 = 0x08;

const NBP_BR_RQ: u8 = 0x10;
const NBP_LK_UP: u8 = 0x20;
const NBP_LK_UP_REPLY: u8 = 0x30;
const NBP_HEADER_SIZE: u32 = 2;
const NBP_TUPLE_SIZE: usize = 5;

const RTMP_SKT: u8 = 1;
const NBP_SKT: u8 = 2;
const ECHO_SKT: u8 = 4;
const ZIP_SKT: u8 = 6;

/// The sizes of struct LAP, struct atATP and struct aarp.
const LAP_SIZE: u32 = 3;
const ATP_SIZE: u32 = 8;
const AARP_SIZE: u32 = 28;

const TYPE2STR: &[(u8, &str)] = &[
    (DDP_RTMP, "rtmp"),
    (DDP_RTMP_REQUEST, "rtmpReq"),
    (DDP_ECHO, "echo"),
    (DDP_IP, "IP"),
    (DDP_ARP, "ARP"),
    (DDP_KLAP, "KLAP"),
];

const SKT2STR: &[(u8, &str)] = &[
    (RTMP_SKT, "rtmp"),
    (NBP_SKT, "nis"),
    (ECHO_SKT, "echo"),
    (ZIP_SKT, "zip"),
];

/// Whether the capture has `len` bytes of `bp`. netdissect.h, ND_TTEST_LEN.
fn ttest(bp: &[u8], len: u32) -> bool {
    tcheck_len(bp, 0, len as usize).is_ok()
}

/// The printer for `DLT_LTALK`. print-atalk.c, ltalk_if_print.
pub fn ltalk_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ltalk";
    let hdrlen = llap_print(ndo, p, h.len)?;
    // A header cut by the capture counts as a whole.
    let hdrlen = if hdrlen == 0 { h.caplen } else { hdrlen };
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// Prints an LLAP packet and returns the length of its headers, or 0 when
/// the capture cuts them. print-atalk.c, llap_print.
pub fn llap_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<u32, Stop> {
    ndo.protocol = "llap";
    if length < LAP_SIZE {
        nd_print!(ndo, " [|llap {length}]")?;
        return Ok(length);
    }
    if !ttest(bp, LAP_SIZE) {
        nd_print_trunc(ndo)?;
        return Ok(0);
    }
    let (dst, src, lap_type) = (get_u8(bp, 0)?, get_u8(bp, 1)?, get_u8(bp, 2)?);
    let bp = after(bp, LAP_SIZE as usize);
    let length = length - LAP_SIZE;
    match lap_type {
        LAP_SHORT_DDP => {
            if length < DDP_S_SIZE {
                nd_print!(ndo, " [|sddp {length}]")?;
                return Ok(length);
            }
            if !ttest(bp, DDP_S_SIZE) {
                nd_print!(ndo, " [|sddp]")?;
                return Ok(0);
            }
            let (dst_skt, src_skt) = (get_u8(bp, 2)?, get_u8(bp, 3)?);
            nd_print!(
                ndo,
                "{}.{}",
                ataddr_string(0, src),
                ddpskt_string(ndo, src_skt)
            )?;
            nd_print!(
                ndo,
                " > {}.{}:",
                ataddr_string(0, dst),
                ddpskt_string(ndo, dst_skt)
            )?;
            let ddp_type = get_u8(bp, 4)?;
            let bp = after(bp, DDP_S_SIZE as usize);
            ddp_print(ndo, bp, length - DDP_S_SIZE, ddp_type, 0, src, src_skt)?;
            Ok(LAP_SIZE + DDP_S_SIZE)
        }
        LAP_DDP => {
            if length < DDP_SIZE {
                nd_print!(ndo, " [|ddp {length}]")?;
                return Ok(length);
            }
            if !ttest(bp, DDP_SIZE) {
                nd_print!(ndo, " [|ddp]")?;
                return Ok(0);
            }
            ddp_header_print(ndo, bp, length, ":")?;
            Ok(LAP_SIZE + DDP_SIZE)
        }
        _ => {
            nd_print!(ndo, "{src} > {dst} at-lap#{lap_type} {length}")?;
            Ok(LAP_SIZE)
        }
    }
}

/// Prints the addresses of the long DDP header at `bp`, `colon` and the
/// rest of the packet. print-atalk.c, the lapDDP case of llap_print and
/// atalk_print.
fn ddp_header_print(ndo: &mut Netdissect, bp: &[u8], length: u32, colon: &str) -> PrintResult {
    let snet = get_be_u16(bp, 6)?;
    let (snode, sskt) = (get_u8(bp, 9)?, get_u8(bp, 11)?);
    nd_print!(
        ndo,
        "{}.{}",
        ataddr_string(snet, snode),
        ddpskt_string(ndo, sskt)
    )?;
    let dst = ataddr_string(get_be_u16(bp, 4)?, get_u8(bp, 8)?);
    let dst_skt = ddpskt_string(ndo, get_u8(bp, 10)?);
    nd_print!(ndo, " > {dst}.{dst_skt}{colon}")?;
    let ddp_type = get_u8(bp, 12)?;
    let bp = after(bp, DDP_SIZE as usize);
    ddp_print(ndo, bp, length - DDP_SIZE, ddp_type, snet, snode, sskt)
}

/// Prints an EtherTalk or TokenTalk packet. print-atalk.c, atalk_print.
pub fn atalk_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "atalk";
    if ndo.eflag == 0 {
        nd_print!(ndo, "AT ")?;
    }
    if length < DDP_SIZE {
        return nd_print!(ndo, " [|ddp {length}]");
    }
    if !ttest(bp, DDP_SIZE) {
        return nd_print!(ndo, " [|ddp]");
    }
    ddp_header_print(ndo, bp, length, ": ")
}

/// Prints an AARP packet. print-atalk.c, aarp_print.
pub fn aarp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "aarp";
    nd_print!(ndo, "aarp ")?;
    if !ttest(bp, AARP_SIZE) {
        return nd_print_trunc(ndo);
    }
    if length < AARP_SIZE {
        return nd_print!(ndo, " [|aarp {length}]");
    }
    // The last three bytes of a protocol address. print-atalk.c, AT.
    let at = |offset: usize| -> Result<String, Stop> {
        let net = u16::from_be_bytes([get_u8(bp, offset + 1)?, get_u8(bp, offset + 2)?]);
        Ok(ataddr_string(net, get_u8(bp, offset + 3)?))
    };
    let (psaddr, pdaddr) = (14, 24);
    let (htype, ptype) = (get_be_u16(bp, 0)?, get_be_u16(bp, 2)?);
    let (halen, palen, op) = (get_u8(bp, 4)?, get_u8(bp, 5)?, get_be_u16(bp, 6)?);
    if htype == 1 && ptype == ETHERTYPE_ATALK && usize::from(halen) == MAC_ADDR_LEN && palen == 4 {
        match op {
            1 => return nd_print!(ndo, "who-has {} tell {}", at(pdaddr)?, at(psaddr)?),
            2 => {
                let hsaddr = get_etheraddr_string(ndo, bp, 8)?;
                return nd_print!(ndo, "reply {} is-at {hsaddr}", at(psaddr)?);
            }
            3 => return nd_print!(ndo, "probe {} tell {}", at(pdaddr)?, at(psaddr)?),
            _ => {}
        }
    }
    // printf %#x prints no prefix for zero.
    let ptype = if ptype == 0 {
        "0".to_string()
    } else {
        format!("{ptype:#x}")
    };
    nd_print!(
        ndo,
        "len {length} op {op} htype {htype} ptype {ptype} halen {halen} palen {palen}"
    )
}

/// Prints the DDP payload of type `t`. print-atalk.c, ddp_print.
fn ddp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    t: u8,
    snet: u16,
    snode: u8,
    skt: u8,
) -> PrintResult {
    match t {
        DDP_NBP => nbp_print(ndo, bp, length, snet, snode, skt),
        DDP_ATP => atp_print(ndo, bp, length),
        DDP_EIGRP => eigrp_print(ndo, bp, length),
        _ => {
            let name = tok2str(TYPE2STR, t).map_or_else(|| format!("#{t}"), str::to_string);
            nd_print!(ndo, " at-{name} {length}")
        }
    }
}

/// print-atalk.c, atp_print.
fn atp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if !ttest(bp, ATP_SIZE) {
        return nd_print_trunc(ndo);
    }
    if length < ATP_SIZE {
        return nd_print!(ndo, " [|atp {length}]");
    }
    let length = length - ATP_SIZE;
    let control = get_u8(bp, 0)?;
    let (bitmap, trans_id) = (get_u8(bp, 1)?, get_be_u16(bp, 2)?);
    match control & 0xc0 {
        ATP_REQ_CODE => {
            let xo = if control & ATP_XO != 0 { " " } else { "*" };
            nd_print!(ndo, " atp-req{xo} {trans_id}")?;
            atp_bitmap_print(ndo, bitmap)?;
            if length != 0 {
                nd_print!(ndo, " [len={length}]")?;
            }
            match control & (ATP_EOM | ATP_STS) {
                ATP_EOM => nd_print!(ndo, " [EOM]")?,
                ATP_STS => nd_print!(ndo, " [STS]")?,
                0x18 => nd_print!(ndo, " [EOM,STS]")?,
                _ => {}
            }
        }
        ATP_RSP_CODE => {
            let eom = if control & ATP_EOM != 0 { "*" } else { " " };
            nd_print!(ndo, " atp-resp{eom}{trans_id}:{bitmap} ({length})")?;
            match control & (ATP_XO | ATP_STS) {
                ATP_XO => nd_print!(ndo, " [XO]")?,
                ATP_STS => nd_print!(ndo, " [STS]")?,
                0x28 => nd_print!(ndo, " [XO,STS]")?,
                _ => {}
            }
        }
        ATP_REL_CODE => {
            nd_print!(ndo, " atp-rel  {trans_id}")?;
            atp_bitmap_print(ndo, bitmap)?;
            // The length should be zero and there should be no flags.
            if length != 0 {
                nd_print!(ndo, " [len={length}]")?;
            }
            if control & (ATP_XO | ATP_EOM | ATP_STS) != 0 {
                let flags: Vec<&str> = [(ATP_XO, "XO"), (ATP_EOM, "EOM"), (ATP_STS, "STS")]
                    .into_iter()
                    .filter(|&(bit, _)| control & bit != 0)
                    .map(|(_, name)| name)
                    .collect();
                nd_print!(ndo, "[{}]", flags.join(","))?;
            }
        }
        _ => nd_print!(ndo, " atp-0x{control:x}  {trans_id} ({length})")?,
    }
    let data = get_be_u32(bp, 4)?;
    if data != 0 {
        nd_print!(ndo, " 0x{data:x}")?;
    }
    Ok(())
}

/// Prints a bitmap of sequence numbers as a range when its bits are
/// contiguous from 0. print-atalk.c, atp_bitmap_print.
fn atp_bitmap_print(ndo: &mut Netdissect, bm: u8) -> PrintResult {
    let wide = u32::from(bm);
    if (wide + 1) & wide != 0 {
        let bits: Vec<String> = (0..8)
            .filter(|i| bm & (1 << i) != 0)
            .map(|i: u32| i.to_string())
            .collect();
        nd_print!(ndo, "<{}>", bits.join(","))
    } else {
        let count = 8 - bm.leading_zeros();
        if count > 1 {
            nd_print!(ndo, "<0-{}>", count - 1)
        } else {
            nd_print!(ndo, "<0>")
        }
    }
}

/// print-atalk.c, nbp_print. The end of the capture is the end of `bp`.
fn nbp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    snet: u16,
    snode: u8,
    skt: u8,
) -> PrintResult {
    let tp = NBP_HEADER_SIZE as usize;
    if length < NBP_HEADER_SIZE {
        return nd_print!(ndo, " truncated-nbp {length}");
    }
    let length = length - NBP_HEADER_SIZE;
    // There must be room for at least one tuple.
    if length < 8 {
        return nd_print!(ndo, " truncated-nbp {}", length + NBP_HEADER_SIZE);
    }
    if tp > bp.len() {
        return nd_print_trunc(ndo);
    }
    let control = get_u8(bp, 0)?;
    let id = get_u8(bp, 1)?;
    match control & 0xf0 {
        kind @ (NBP_BR_RQ | NBP_LK_UP) => {
            let name = if kind == NBP_LK_UP {
                "nbp-lkup"
            } else {
                "nbp-brRq"
            };
            nd_print!(ndo, " {name} {id}:")?;
            if tp + NBP_TUPLE_SIZE > bp.len() {
                return nd_print_trunc(ndo);
            }
            nbp_name_print(ndo, bp, tp)?;
            // The spec allows only one tuple, with the source address and
            // a zero enumerator.
            if control & 0xf != 1 {
                nd_print!(ndo, " [ntup={}]", control & 0xf)?;
            }
            let enumerator = get_u8(bp, tp + 4)?;
            if enumerator != 0 {
                nd_print!(ndo, " [enum={enumerator}]")?;
            }
            let (net, node, tskt) = (
                get_be_u16(bp, tp)?,
                get_u8(bp, tp + 2)?,
                get_u8(bp, tp + 3)?,
            );
            if net != snet || node != snode || tskt != skt {
                nd_print!(ndo, " [addr={}.{tskt}]", ataddr_string(net, node))?;
            }
        }
        NBP_LK_UP_REPLY => {
            nd_print!(ndo, " nbp-reply {id}:")?;
            let mut next = Some(tp);
            for _ in 0..control & 0xf {
                let Some(tp) = next else { break };
                next = nbp_tuple_print(ndo, bp, tp, snet, snode, skt)?;
            }
        }
        _ => nd_print!(ndo, " nbp-0x{control:x}  {id} ({length})")?,
    }
    Ok(())
}

/// Prints the counted string at `cp` and returns the offset after it, or
/// None when it stops. print-atalk.c, print_cstring.
fn print_cstring(ndo: &mut Netdissect, bp: &[u8], cp: usize) -> Result<Option<usize>, Stop> {
    if cp >= bp.len() {
        nd_print_trunc(ndo)?;
        return Ok(None);
    }
    let length = get_u8(bp, cp)?;
    // The spec allows at most 32 bytes.
    if length > 32 {
        nd_print!(ndo, "[len={length}]")?;
        return Ok(None);
    }
    for cp in cp + 1..cp + 1 + usize::from(length) {
        if cp >= bp.len() {
            nd_print_trunc(ndo)?;
            return Ok(None);
        }
        fn_print_char(ndo, get_u8(bp, cp)?)?;
    }
    Ok(Some(cp + 1 + usize::from(length)))
}

/// Prints the tuple at `tp` and returns the offset of the next one.
/// print-atalk.c, nbp_tuple_print.
fn nbp_tuple_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tp: usize,
    snet: u16,
    snode: u8,
    skt: u8,
) -> Result<Option<usize>, Stop> {
    if tp + NBP_TUPLE_SIZE > bp.len() {
        nd_print_trunc(ndo)?;
        return Ok(None);
    }
    let tpn = nbp_name_print(ndo, bp, tp)?;
    let enumerator = get_u8(bp, tp + 4)?;
    if enumerator != 1 {
        nd_print!(ndo, "({enumerator})")?;
    }
    let tskt = get_u8(bp, tp + 3)?;
    if tskt != skt {
        nd_print!(ndo, " {tskt}")?;
    }
    let (net, node) = (get_be_u16(bp, tp)?, get_u8(bp, tp + 2)?);
    if net != snet || node != snode {
        nd_print!(ndo, " [addr={}]", ataddr_string(net, node))?;
    }
    Ok(tpn)
}

/// Prints the object, the type and the zone after the tuple at `tp`.
/// print-atalk.c, nbp_name_print.
fn nbp_name_print(ndo: &mut Netdissect, bp: &[u8], tp: usize) -> Result<Option<usize>, Stop> {
    nd_print!(ndo, " \"")?;
    let Some(cp) = print_cstring(ndo, bp, tp + NBP_TUPLE_SIZE)? else {
        return Ok(None);
    };
    nd_print!(ndo, ":")?;
    let Some(cp) = print_cstring(ndo, bp, cp)? else {
        return Ok(None);
    };
    nd_print!(ndo, "@")?;
    let Some(cp) = print_cstring(ndo, bp, cp)? else {
        return Ok(None);
    };
    nd_print!(ndo, "\"")?;
    Ok(Some(cp))
}

/// An AppleTalk address as net and host, or the net alone for host 255.
/// The original never reads its file of names, since its flag for the
/// first call starts as true. print-atalk.c, ataddr_string.
fn ataddr_string(atnet: u16, athost: u8) -> String {
    if athost != 255 {
        format!("{atnet}.{athost}")
    } else {
        atnet.to_string()
    }
}

/// print-atalk.c, ddpskt_string.
fn ddpskt_string(ndo: &Netdissect, skt: u8) -> String {
    match tok2str(SKT2STR, skt) {
        Some(name) if ndo.nflag == 0 => name.to_string(),
        _ => skt.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn run(f: impl FnOnce(&mut Netdissect) -> PrintResult) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = f(&mut ndo);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn text(f: impl FnOnce(&mut Netdissect) -> PrintResult) -> String {
        let (text, result) = run(f);
        assert!(result.is_ok(), "{text}");
        text
    }

    /// A long DDP header from 1.2 socket 3 to 4.255 socket 2 of `t`.
    fn ddp(t: u8, payload: &[u8]) -> Vec<u8> {
        let mut data = vec![0, 0, 0, 0, 0, 4, 0, 1, 255, 2, 2, 3, t];
        data.extend(payload);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-atalk.c");
        let header = read("appletalk.h");
        let defines = c_constants(&[&source, &header]);
        let names = [
            ("LAP_SHORT_DDP", "lapShortDDP"),
            ("LAP_DDP", "lapDDP"),
            ("DDP_SIZE", "ddpSize"),
            ("DDP_S_SIZE", "ddpSSize"),
            ("DDP_RTMP", "ddpRTMP"),
            ("DDP_RTMP_REQUEST", "ddpRTMPrequest"),
            ("DDP_NBP", "ddpNBP"),
            ("DDP_ATP", "ddpATP"),
            ("DDP_ECHO", "ddpECHO"),
            ("DDP_IP", "ddpIP"),
            ("DDP_ARP", "ddpARP"),
            ("DDP_EIGRP", "ddpEIGRP"),
            ("DDP_KLAP", "ddpKLAP"),
            ("ATP_REQ_CODE", "atpReqCode"),
            ("ATP_RSP_CODE", "atpRspCode"),
            ("ATP_REL_CODE", "atpRelCode"),
            ("ATP_XO", "atpXO"),
            ("ATP_EOM", "atpEOM"),
            ("ATP_STS", "atpSTS"),
            ("NBP_BR_RQ", "nbpBrRq"),
            ("NBP_LK_UP", "nbpLkUp"),
            ("NBP_LK_UP_REPLY", "nbpLkUpReply"),
            ("NBP_HEADER_SIZE", "nbpHeaderSize"),
            ("NBP_TUPLE_SIZE", "nbpTupleSize"),
            ("RTMP_SKT", "rtmpSkt"),
            ("NBP_SKT", "nbpSkt"),
            ("ECHO_SKT", "echoSkt"),
            ("ZIP_SKT", "zipSkt"),
        ];
        let constants = module_constants(include_str!("print_atalk.rs"));
        assert_eq!(constants.len(), names.len() + 3);
        for (rust, c) in names {
            assert_eq!(defines.get(c), constants.get(rust), "{rust}");
        }
        assert_eq!(
            values(TYPE2STR),
            c_table_values(&source, "type2str", &defines)
        );
        assert_eq!(
            values(SKT2STR),
            c_table_values(&source, "skt2str", &defines)
        );
    }

    #[test]
    fn ddp_headers() {
        let data = ddp(DDP_IP, &[1, 2]);
        assert_eq!(
            text(|ndo| atalk_print(ndo, &data, 15)),
            "AT 1.2.3 > 4.nis:  at-IP 2"
        );
        let data = ddp(99, &[]);
        assert_eq!(
            text(|ndo| {
                ndo.nflag = 1;
                atalk_print(ndo, &data, 13)
            }),
            "AT 1.2.3 > 4.2:  at-#99 0"
        );
        assert_eq!(text(|ndo| atalk_print(ndo, &data, 12)), "AT  [|ddp 12]");
        assert_eq!(text(|ndo| atalk_print(ndo, &data[..12], 13)), "AT  [|ddp]");
        let mut lap = vec![7, 8, LAP_DDP];
        lap.extend(ddp(DDP_RTMP, &[]));
        let (text, result) = run(|ndo| llap_print(ndo, &lap, 16).map(|len| assert_eq!(len, 16)));
        assert!(result.is_ok());
        assert_eq!(text, "1.2.3 > 4.nis: at-rtmp 0");
        let sddp = [7, 8, LAP_SHORT_DDP, 0, 0, 1, 4, DDP_ECHO];
        let (text, result) = run(|ndo| llap_print(ndo, &sddp, 8).map(|len| assert_eq!(len, 8)));
        assert!(result.is_ok());
        assert_eq!(text, "0.8.echo > 0.7.rtmp: at-echo 0");
        let (text, _) = run(|ndo| llap_print(ndo, &sddp[..7], 8).map(|len| assert_eq!(len, 0)));
        assert_eq!(text, " [|sddp]");
        let (text, _) = run(|ndo| llap_print(ndo, &[7, 8, 9], 3).map(|len| assert_eq!(len, 3)));
        assert_eq!(text, "8 > 7 at-lap#9 0");
        let (text, _) = run(|ndo| llap_print(ndo, &[7, 8], 2).map(|len| assert_eq!(len, 2)));
        assert_eq!(text, " [|llap 2]");
    }

    #[test]
    fn atp_packets() {
        let atp = |control: u8, bitmap: u8, extra: usize| {
            let mut payload = vec![control, bitmap, 1, 2, 0, 0, 0, 0];
            payload.resize(8 + extra, 0);
            let data = ddp(DDP_ATP, &payload);
            let length = data.len() as u32;
            text(|ndo| atalk_print(ndo, &data, length))
        };
        assert!(atp(0x40 | ATP_EOM, 0x07, 0).ends_with(" atp-req* 258<0-2> [EOM]"));
        assert!(
            atp(0x40 | ATP_XO | 0x18, 0x05, 2).ends_with(" atp-req  258<0,2> [len=2] [EOM,STS]")
        );
        assert!(atp(0x40, 0x01, 0).ends_with(" atp-req* 258<0>"));
        assert!(atp(0x80 | ATP_EOM | 0x28, 3, 1).ends_with(" atp-resp*258:3 (1) [XO,STS]"));
        assert!(atp(0xc0 | 0x30, 0, 0).ends_with(" atp-rel  258<0>[XO,EOM]"));
        assert!(atp(0x00, 0, 0).ends_with(" atp-0x0  258 (0)"));
        let data = ddp(DDP_ATP, &[0, 0, 0, 0, 0, 0, 0xab, 0xcd]);
        assert!(text(|ndo| atalk_print(ndo, &data, 21)).ends_with(" 0xabcd"));
        assert!(text(|ndo| atalk_print(ndo, &data, 20)).ends_with(" [|atp 7]"));
        assert!(text(|ndo| atalk_print(ndo, &data[..20], 21)).ends_with(" [|atalk]"));
    }

    #[test]
    fn nbp_packets() {
        let mut payload = vec![NBP_LK_UP | 1, 9, 0, 1, 2, 3, 0];
        payload.extend([1, b'a', 2, b'b', b'c', 1, b'z']);
        let data = ddp(DDP_NBP, &payload);
        let length = data.len() as u32;
        assert!(text(|ndo| atalk_print(ndo, &data, length)).ends_with(" nbp-lkup 9: \"a:bc@z\""));
        payload[0] = NBP_BR_RQ | 2;
        payload[6] = 5;
        payload[5] = 7;
        let data = ddp(DDP_NBP, &payload);
        assert!(
            text(|ndo| atalk_print(ndo, &data, length))
                .ends_with(" nbp-brRq 9: \"a:bc@z\" [ntup=2] [enum=5] [addr=1.2.7]")
        );
        let mut payload = vec![NBP_LK_UP_REPLY | 2, 9, 0, 1, 2, 4, 1];
        payload.extend([1, b'a', 0, 0, 0, 5, 6, 7, 2, 0, 40]);
        let data = ddp(DDP_NBP, &payload);
        let length = data.len() as u32;
        assert!(
            text(|ndo| atalk_print(ndo, &data, length))
                .ends_with(" nbp-reply 9: \"a:@\" 4 \":[len=40](2) 7 [addr=5.6]")
        );
        let data = ddp(DDP_NBP, &[0x50, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(text(|ndo| atalk_print(ndo, &data, 23)).ends_with(" nbp-0x50  1 (8)"));
        assert!(text(|ndo| atalk_print(ndo, &data, 22)).ends_with(" truncated-nbp 9"));
        assert!(text(|ndo| atalk_print(ndo, &data[..18], 23)).ends_with(" nbp-0x50  1 (8)"));
    }

    #[test]
    fn aarp_packets() {
        let mut data = vec![0, 1, 0x80, 0x9b, 6, 4, 0, 1];
        data.extend([0, 1, 2, 3, 4, 5, 0, 0, 7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 8, 255]);
        assert_eq!(
            text(|ndo| aarp_print(ndo, &data, 28)),
            "aarp who-has 8 tell 7.9"
        );
        data[7] = 2;
        assert_eq!(
            text(|ndo| {
                ndo.nflag = 1;
                aarp_print(ndo, &data, 28)
            }),
            "aarp reply 7.9 is-at 00:01:02:03:04:05"
        );
        data[7] = 4;
        assert_eq!(
            text(|ndo| aarp_print(ndo, &data, 28)),
            "aarp len 28 op 4 htype 1 ptype 0x809b halen 6 palen 4"
        );
        data[2] = 0;
        data[3] = 0;
        assert!(text(|ndo| aarp_print(ndo, &data, 28)).ends_with("ptype 0 halen 6 palen 4"));
        assert_eq!(text(|ndo| aarp_print(ndo, &data, 27)), "aarp  [|aarp 27]");
        assert_eq!(
            text(|ndo| aarp_print(ndo, &data[..27], 28)),
            "aarp  [|aarp]"
        );
    }

    #[test]
    fn bitmaps() {
        for (bm, expected) in [
            (0, "<0>"),
            (1, "<0>"),
            (0xff, "<0-7>"),
            (0x80, "<7>"),
            (0x82, "<1,7>"),
        ] {
            assert_eq!(text(|ndo| atp_bitmap_print(ndo, bm)), expected, "{bm}");
        }
    }
}
