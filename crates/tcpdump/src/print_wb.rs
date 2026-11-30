// Copyright (c) 1993, 1994, 1995, 1996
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

//! The whiteboard tool of LBL, wb. print-wb.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{nd_print_invalid, nd_printjnp, tok2str};

/// Drawing operations start at multiples of this, a power of two.
const DOP_ALIGN: usize = 4;

const PT_DRAWOP: u8 = 0;
const PT_ID: u8 = 1;
const PT_RREQ: u8 = 2;
const PT_RREP: u8 = 3;
const PT_KILL: u8 = 4;
const PT_PREQ: u8 = 5;
const PT_PREP: u8 = 7;

const DT_RECT: u8 = 2;
const DT_LINE: u8 = 3;
const DT_ML: u8 = 4;
const DT_DEL: u8 = 5;
const DT_XFORM: u8 = 6;
const DT_ELL: u8 = 7;
const DT_CHAR: u8 = 8;
const DT_STR: u8 = 9;
const DT_NOP: u8 = 10;
const DT_PSCODE: u8 = 11;
const DT_PSCOMP: u8 = 12;
const DT_REF: u8 = 13;
const DT_SKIP: u8 = 14;
const DT_HOLE: u8 = 15;

const DOP_STR: &[(u8, &str)] = &[
    (DT_RECT, "RECT"),
    (DT_LINE, "LINE"),
    (DT_ML, "ML"),
    (DT_DEL, "DEL"),
    (DT_XFORM, "XFORM"),
    (DT_ELL, "ELL"),
    (DT_CHAR, "CHAR"),
    (DT_STR, "STR"),
    (DT_NOP, "NOP"),
    (DT_PSCODE, "PSCODE"),
    (DT_PSCOMP, "PSCOMP"),
    (DT_REF, "REF"),
    (DT_SKIP, "SKIP"),
    (DT_HOLE, "HOLE"),
];

/// The sizes of struct pkt_hdr, struct dophdr, struct pkt_dop, struct
/// pkt_rreq, struct pkt_rrep, struct id_off, struct pgstate, struct
/// pkt_id, struct pkt_preq and struct pkt_prep.
const PKT_HDR_SIZE: u32 = 12;
const DOPHDR_SIZE: usize = 8;
const PKT_DOP_SIZE: u32 = 16;
const PKT_RREQ_SIZE: u32 = 20;
const PKT_RREP_SIZE: u32 = 20;
const ID_OFF_SIZE: usize = 8;
const PGSTATE_SIZE: usize = 16;
const PKT_ID_SIZE: u32 = 28;
const PKT_PREQ_SIZE: u32 = 16;
const PKT_PREP_SIZE: u32 = 4;

/// Prints a whiteboard multicast packet. print-wb.c, wb_print.
pub fn wb_print(ndo: &mut Netdissect, hdr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "wb";
    if len < PKT_HDR_SIZE {
        return nd_print_invalid(ndo);
    }
    tcheck_len_longjmp(hdr, 0, PKT_HDR_SIZE as usize)?;
    let len = len - PKT_HDR_SIZE;
    if get_u8(hdr, 11)? != 0 {
        nd_print!(ndo, "*")?;
    }
    let body = after(hdr, PKT_HDR_SIZE as usize);
    let printed = match get_u8(hdr, 10)? {
        PT_KILL => return nd_print!(ndo, " wb-kill"),
        PT_ID => wb_id(ndo, body, len)?,
        PT_RREQ => wb_rreq(ndo, body, len)?,
        PT_RREP => wb_rrep(ndo, body, len)?,
        PT_DRAWOP => wb_drawop(ndo, body, len)?,
        PT_PREQ => wb_preq(ndo, body, len)?,
        PT_PREP => wb_prep(ndo, body, len)?,
        t => {
            nd_print!(ndo, " wb-{t}!")?;
            false
        }
    };
    if !printed {
        nd_print_invalid(ndo)?;
    }
    Ok(())
}

/// Reads the page at `off` as its site address and number.
fn page(ndo: &Netdissect, bp: &[u8], off: usize) -> Result<(String, u32), Stop> {
    Ok((get_ipaddr_string(ndo, bp, off)?, get_be_u32(bp, off + 4)?))
}

/// Prints the list of site ids and offsets of `nid` entries at `off` and
/// returns the offset after it.
fn id_offs_print(ndo: &mut Netdissect, bp: &[u8], off: usize, nid: usize) -> Result<usize, Stop> {
    let mut c = '<';
    for io in (off..).step_by(ID_OFF_SIZE).take(nid) {
        let id = get_ipaddr_string(ndo, bp, io)?;
        let io_off = get_be_u32(bp, io + 4)?;
        nd_print!(ndo, "{c}{id}:{io_off}")?;
        c = ',';
    }
    Ok(off + nid * ID_OFF_SIZE)
}

/// Prints an announcement. Returns false when it is too short.
/// print-wb.c, wb_id.
fn wb_id(ndo: &mut Netdissect, id: &[u8], len: u32) -> Result<bool, Stop> {
    nd_print!(ndo, " wb-id:")?;
    if len < PKT_ID_SIZE {
        return Ok(false);
    }
    let len = len - PKT_ID_SIZE;
    let slot = get_be_u32(id, 12)?;
    let (sid, uid) = page(ndo, id, 16)?;
    let mslot = get_be_u32(id, 0)?;
    let (msid, muid) = page(ndo, id, 4)?;
    nd_print!(ndo, " {slot}/{sid}:{uid} (max {mslot}/{msid}:{muid}) ")?;
    // The rest of the fixed part.
    tcheck_len_longjmp(id, 0, PKT_ID_SIZE as usize)?;
    let nid = get_be_u16(id, 24)?;
    let ids_len = ID_OFF_SIZE as u32 * u32::from(nid);
    if len < ids_len {
        return Ok(false);
    }
    let sitename = id_offs_print(ndo, id, PKT_ID_SIZE as usize, nid.into())?;
    nd_print!(ndo, "> \"")?;
    nd_printjnp(ndo, id, sitename, len - ids_len)?;
    nd_print!(ndo, "\"")?;
    Ok(true)
}

/// Prints a repair request. print-wb.c, wb_rreq.
fn wb_rreq(ndo: &mut Netdissect, rreq: &[u8], len: u32) -> Result<bool, Stop> {
    nd_print!(ndo, " wb-rreq:")?;
    if len < PKT_RREQ_SIZE {
        return Ok(false);
    }
    let id = get_ipaddr_string(ndo, rreq, 0)?;
    let (sid, uid) = page(ndo, rreq, 4)?;
    let (sseq, eseq) = (get_be_u32(rreq, 12)?, get_be_u32(rreq, 16)?);
    nd_print!(ndo, " please repair {id} {sid}:{uid}<{sseq}:{eseq}>")?;
    Ok(true)
}

/// Prints a page vector request. print-wb.c, wb_preq.
fn wb_preq(ndo: &mut Netdissect, preq: &[u8], len: u32) -> Result<bool, Stop> {
    nd_print!(ndo, " wb-preq:")?;
    if len < PKT_PREQ_SIZE {
        return Ok(false);
    }
    let low = get_be_u32(preq, 8)?;
    let (sid, uid) = page(ndo, preq, 0)?;
    nd_print!(ndo, " need {low}/{sid}:{uid}")?;
    // The rest of the fixed part.
    tcheck_len_longjmp(preq, 0, PKT_PREQ_SIZE as usize)?;
    Ok(true)
}

/// Prints a page vector reply. Only the capture bounds the page states.
/// print-wb.c, wb_prep.
fn wb_prep(ndo: &mut Netdissect, prep: &[u8], len: u32) -> Result<bool, Stop> {
    nd_print!(ndo, " wb-prep:")?;
    if len < PKT_PREP_SIZE {
        return Ok(false);
    }
    let n = get_be_u32(prep, 0)?;
    let mut ps = PKT_PREP_SIZE as usize;
    for _ in 0..n {
        let slot = get_be_u32(prep, ps)?;
        let (sid, uid) = page(ndo, prep, ps + 4)?;
        nd_print!(ndo, " {slot}/{sid}:{uid}")?;
        // The rest of the fixed part.
        tcheck_len_longjmp(prep, ps, PGSTATE_SIZE)?;
        // The original reads one byte of the 16-bit count.
        let nid = get_u8(prep, ps + 12)?;
        ps = id_offs_print(ndo, prep, ps + PGSTATE_SIZE, nid.into())?;
        nd_print!(ndo, ">")?;
    }
    Ok(true)
}

/// Prints the types of the drawing operations from `ss` to `es` that
/// follow the header of `dop`. print-wb.c, wb_dops.
fn wb_dops(ndo: &mut Netdissect, dop: &[u8], mut ss: u32, es: u32) -> PrintResult {
    let mut dh = PKT_DOP_SIZE as usize;
    nd_print!(ndo, " <")?;
    while ss <= es {
        let t = get_u8(dop, dh + 7)?;
        let name = tok2str(DOP_STR, t).map_or_else(|| format!("dop-{t}!"), str::to_string);
        nd_print!(ndo, " {name}")?;
        if t == DT_SKIP || t == DT_HOLE {
            let ts = get_be_u32(dop, dh)?;
            nd_print!(ndo, "{}", ts.wrapping_sub(ss).wrapping_add(1))?;
            if ss > ts || ts > es {
                nd_print!(ndo, "[|]")?;
                if ts < ss {
                    return Ok(());
                }
            }
            ss = ts;
        }
        // print-wb.c, DOP_NEXT.
        let body = usize::from(get_be_u16(dop, dh + 4)?) + DOPHDR_SIZE;
        dh = dh.saturating_add(body.next_multiple_of(DOP_ALIGN));
        // The count wraps like in the original. The end of the capture
        // stops the loop.
        ss = ss.wrapping_add(1);
    }
    nd_print!(ndo, " >")
}

/// Prints the page and the sequence numbers of a drawing operation at
/// `dop`, and its operations with -v.
fn dop_print(ndo: &mut Netdissect, dop: &[u8]) -> PrintResult {
    let (sid, uid) = page(ndo, dop, 0)?;
    let (sseq, eseq) = (get_be_u32(dop, 8)?, get_be_u32(dop, 12)?);
    nd_print!(ndo, " {sid}:{uid}<{sseq}:{eseq}>")?;
    if ndo.vflag != 0 {
        wb_dops(ndo, dop, sseq, eseq)?;
    }
    Ok(())
}

/// Prints a repair reply. print-wb.c, wb_rrep.
fn wb_rrep(ndo: &mut Netdissect, rrep: &[u8], len: u32) -> Result<bool, Stop> {
    nd_print!(ndo, " wb-rrep:")?;
    if len < PKT_RREP_SIZE {
        return Ok(false);
    }
    let id = get_ipaddr_string(ndo, rrep, 0)?;
    // The original reads the whole line before it prints.
    page(ndo, rrep, 4)?;
    get_be_u32(rrep, 16)?;
    nd_print!(ndo, " for {id}")?;
    dop_print(ndo, after(rrep, 4))?;
    Ok(true)
}

/// Prints a drawing operation. print-wb.c, wb_drawop.
fn wb_drawop(ndo: &mut Netdissect, dop: &[u8], len: u32) -> Result<bool, Stop> {
    nd_print!(ndo, " wb-dop:")?;
    if len < PKT_DOP_SIZE {
        return Ok(false);
    }
    dop_print(ndo, dop)?;
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let _ = wb_print(&mut ndo, data, len);
        }
        String::from_utf8(out).expect("text")
    }

    fn packet(t: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut data = vec![0, 0, 0, 1, 0, 0, 0, 2, 0, 1, t, flags];
        data.extend(body);
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-wb.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_wb.rs"));
        let mut checked = 0;
        for (name, value) in constants {
            if name.ends_with("_SIZE") {
                continue;
            }
            assert_eq!(defines.get(name), Some(&value), "{name}");
            checked += 1;
        }
        assert_eq!(checked, 22);
        assert_eq!(
            values(DOP_STR),
            c_table_values(&source, "dop_str", &defines)
        );
    }

    #[test]
    fn short_packets_are_invalid() {
        assert_eq!(print(&[0; 11], 11, 0), " (invalid)");
        assert_eq!(print(&packet(PT_KILL, 1, &[]), 12, 0), "* wb-kill");
        assert_eq!(print(&packet(9, 0, &[]), 12, 0), " wb-9! (invalid)");
        assert_eq!(
            print(&packet(PT_RREQ, 0, &[0; 20]), 31, 0),
            " wb-rreq: (invalid)"
        );
        assert_eq!(
            print(&packet(PT_PREP, 0, &[]), 15, 0),
            " wb-prep: (invalid)"
        );
    }

    #[test]
    fn requests() {
        let body = [10, 0, 0, 1, 10, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5];
        let data = packet(PT_RREQ, 0, &body);
        assert_eq!(
            print(&data, 32, 0),
            " wb-rreq: please repair 10.0.0.1 10.0.0.2:3<4:5>"
        );
        let data = packet(PT_PREQ, 0, &body[4..]);
        assert_eq!(print(&data, 28, 0), " wb-preq: need 4/10.0.0.2:3");
        let data = packet(PT_RREP, 0, &body);
        assert_eq!(
            print(&data, 32, 0),
            " wb-rrep: for 10.0.0.1 10.0.0.2:3<4:5>"
        );
        assert_eq!(print(&data[..31], 32, 0), " wb-rrep:");
    }

    #[test]
    fn announcements() {
        let mut body = vec![0, 0, 0, 7, 10, 0, 0, 1, 0, 0, 0, 2];
        body.extend([0, 0, 0, 3, 10, 0, 0, 4, 0, 0, 0, 5, 0, 2, 0, 0]);
        body.extend([10, 0, 0, 6, 0, 0, 0, 7, 10, 0, 0, 8, 0, 0, 0, 9]);
        body.extend(b"site\0x");
        let data = packet(PT_ID, 0, &body);
        let len = data.len() as u32;
        assert_eq!(
            print(&data, len, 0),
            " wb-id: 3/10.0.0.4:5 (max 7/10.0.0.1:2) <10.0.0.6:7,10.0.0.8:9> \"site\""
        );
        assert_eq!(
            print(&data, 12 + 28 + 15, 0),
            " wb-id: 3/10.0.0.4:5 (max 7/10.0.0.1:2)  (invalid)"
        );
    }

    #[test]
    fn page_vector_replies() {
        let mut body = vec![0, 0, 0, 2];
        body.extend([
            0, 0, 0, 1, 10, 0, 0, 2, 0, 0, 0, 3, 1, 0xff, 0, 0, 10, 0, 0, 9, 0, 0, 0, 4,
        ]);
        body.extend([0, 0, 0, 5, 10, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 0]);
        let data = packet(PT_PREP, 0, &body);
        let len = data.len() as u32;
        assert_eq!(
            print(&data, len, 0),
            " wb-prep: 1/10.0.0.2:3<10.0.0.9:4> 5/10.0.0.6:7>"
        );
    }

    #[test]
    fn drawing_operations() {
        let mut body = vec![10, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 6];
        body.extend([0, 0, 0, 0, 0, 1, 0, DT_LINE, 0, 0, 0, 0]);
        body.extend([0, 0, 0, 5, 0, 0, 0, DT_SKIP]);
        body.extend([0, 0, 0, 0, 0, 0, 0, 99]);
        let data = packet(PT_DRAWOP, 0, &body);
        let len = data.len() as u32;
        assert_eq!(print(&data, len, 0), " wb-dop: 10.0.0.1:2<3:6>");
        assert_eq!(
            print(&data, len, 1),
            " wb-dop: 10.0.0.1:2<3:6> < LINE SKIP2 dop-99! >"
        );
        body[31] = 9;
        let data = packet(PT_DRAWOP, 0, &body);
        assert_eq!(
            print(&data, len, 1),
            " wb-dop: 10.0.0.1:2<3:6> < LINE SKIP6[|] >"
        );
        body[31] = 1;
        let data = packet(PT_DRAWOP, 0, &body);
        assert_eq!(
            print(&data, len, 1),
            " wb-dop: 10.0.0.1:2<3:6> < LINE SKIP4294967294[|]"
        );
    }
}
