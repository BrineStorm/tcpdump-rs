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
// Copyright (c) 2009 Mojatatu Networks, Inc
//
// specification: RFC 5810
//! Forwarding and Control Element Separation messages, RFC 5810.
//! print-forces.c.
//!
//! The printers of the original return -1 for a message they reject, and
//! the caller then dumps the whole message. A short packet stops the
//! printing like elsewhere.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u16, get_be_u32, get_be_u64, get_u8, ttest_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_ascii::hex_print;
use crate::util_print::{nd_print_trunc, tok2str, tok2str_or_else};

const FORCES_HDRL: u32 = 24;
const FORCES_ALNL: u32 = 4;
const TLV_HDRL: u32 = 4;
const ILV_HDRL: u32 = 8;

const TOM_RSVD: u32 = 0x0;
const TOM_ASSNSETUP: u32 = 0x1;
const TOM_ASSNTEARD: u32 = 0x2;
const TOM_CONFIG: u32 = 0x3;
const TOM_QUERY: u32 = 0x4;
const TOM_EVENTNOT: u32 = 0x5;
const TOM_PKTREDIR: u32 = 0x6;
const TOM_HEARTBT: u32 = 0x0F;
const TOM_ASSNSETREP: u32 = 0x11;
const TOM_CONFIGREP: u32 = 0x13;
const TOM_QUERYREP: u32 = 0x14;

// The flags of a message type, resv1(8b):maxtlvs(4b):resv2(2b):mintlv(2b).
const ZERO_TTLV: u16 = 0x01;
const ZERO_MORE_TTLV: u16 = 0x02;
const ONE_MORE_TTLV: u16 = 0x04;
const ONE_TLV: u16 = 0x10;
const TWO_TLV: u16 = 0x20;
const MAX_TLV: u16 = 0xF0;
const TTLV_T1: u16 = ONE_MORE_TTLV | ONE_TLV;
const TTLV_T2: u16 = ONE_MORE_TTLV | MAX_TLV;

const F_OP_RSV: u16 = 0;
const F_OP_SET: u16 = 1;
const F_OP_SETPROP: u16 = 2;
const F_OP_SETRESP: u16 = 3;
const F_OP_SETPRESP: u16 = 4;
const F_OP_DEL: u16 = 5;
const F_OP_DELRESP: u16 = 6;
const F_OP_GET: u16 = 7;
const F_OP_GETPROP: u16 = 8;
const F_OP_GETRESP: u16 = 9;
const F_OP_GETPRESP: u16 = 10;
const F_OP_REPORT: u16 = 11;
const F_OP_COMMIT: u16 = 12;
const F_OP_RCOMMIT: u16 = 13;
const F_OP_RTRCOMP: u16 = 14;
const F_OP_MAX: u16 = F_OP_RTRCOMP;

/// The bit of an operation in the operation masks.
const fn b_op(op: u16) -> u16 {
    1 << (op - 1)
}

const OP_MIN_SIZ: u32 = 8;

const B_FULLD: u16 = 0x1;
const B_SPARD: u16 = 0x2;
const B_RESTV: u16 = 0x4;
const B_KEYIN: u16 = 0x8;
const B_APPND: u16 = 0x10;
const B_TRNG: u16 = 0x20;

const F_LFB_RSVD: u32 = 0x0;
const F_LFB_FEO: u32 = 0x1;
const F_LFB_FEPO: u32 = 0x2;

const F_TLV_RSVD: u16 = 0x0000;
const F_TLV_REDR: u16 = 0x0001;
const F_TLV_ASRS: u16 = 0x0010;
const F_TLV_ASRT: u16 = 0x0011;
const F_TLV_LFBS: u16 = 0x1000;
const F_TLV_PDAT: u16 = 0x0110;
const F_TLV_KEYI: u16 = 0x0111;
const F_TLV_FULD: u16 = 0x0112;
const F_TLV_SPAD: u16 = 0x0113;
const F_TLV_REST: u16 = 0x0114;
const F_TLV_METD: u16 = 0x0115;
const F_TLV_REDD: u16 = 0x0116;

const TLV_HLN: u32 = 4;

const INVALID_RLEN: u32 = 1;
const INVALID_STLN: u32 = 2;
const INVALID_LTLN: u32 = 3;
const INVALID_ALEN: u32 = 4;

const F_SELKEY: u16 = 1;
const F_SELTABRANGE: u16 = 2;
const F_TABAPPEND: u16 = 4;

const RESLEN: u32 = 4;
const PTH_DESC_SIZE: u32 = 12;
const ASTDLN: u32 = 4;
const ASTMCD: u32 = 255;
const ASRDLN: u32 = 4;
const ASRMCD: u32 = 3;
const RD_MIN: u32 = 8;
const OP_OFF: u32 = 8;
const OP_MIN: u32 = 12;

const IND_SIZE: i32 = 256;

const ASSNS_OPS: u16 = b_op(F_OP_REPORT);
const CFG_OPS: u16 =
    b_op(F_OP_SET) | b_op(F_OP_SETPROP) | b_op(F_OP_DEL) | b_op(F_OP_COMMIT) | b_op(F_OP_RTRCOMP);
const CFG_ROPS: u16 =
    b_op(F_OP_SETRESP) | b_op(F_OP_SETPRESP) | b_op(F_OP_DELRESP) | b_op(F_OP_RCOMMIT);
const CFG_QY: u16 = b_op(F_OP_GET) | b_op(F_OP_GETPROP);
const CFG_QYR: u16 = b_op(F_OP_GETRESP) | b_op(F_OP_GETPRESP);
const CFG_EVN: u16 = b_op(F_OP_REPORT);

// The result codes, 0x18 to 0xfe are reserved.
const E_UNSPECIFIED_ERROR: u8 = 0xFF;

/// A printer of the data of a TLV. The function pointers in the tables of
/// the original.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Printer {
    Lfbselect,
    Redirect,
    Asrtlv,
    Asttlv,
    Recpdoptlv,
    Genoptlv,
    Invoptlv,
    Prestlv,
    Pkeyitlv,
    Fdatatlv,
    Sdatatlv,
}

/// A message type. print-forces.c, struct tom_h.
struct TomH {
    v: u32,
    flags: u16,
    op_msk: u16,
    s: &'static str,
    print: Option<Printer>,
}

/// An operation. print-forces.c, struct optlv_h. The original reads no
/// flags of an operation.
struct OptlvH {
    op_msk: u16,
    s: &'static str,
    print: Option<Printer>,
}

/// A path data TLV. print-forces.c, struct pdata_ops.
struct PdataOps {
    v: u16,
    op_msk: u16,
    s: &'static str,
    print: Option<Printer>,
}

const FORCES_ACKS: &[(u32, &str)] = &[
    (0x0, "NoACK"),
    (0x1, "SuccessACK"),
    (0x2, "FailureACK"),
    (0x3, "AlwaysACK"),
];

const FORCES_EMS: &[(u32, &str)] = &[
    (0x0, "EMReserved"),
    (0x1, "execute-all-or-none"),
    (0x2, "execute-until-failure"),
    (0x3, "continue-execute-on-failure"),
];

const FORCES_ATS: &[(u32, &str)] = &[(0x0, "Standalone"), (0x1, "2PCtransaction")];

const FORCES_TPS: &[(u32, &str)] = &[
    (0x0, "StartofTransaction"),
    (0x1, "MiddleofTransaction"),
    (0x2, "EndofTransaction"),
    (0x3, "abort"),
];

const FORCES_LFBS: &[(u32, &str)] = &[
    (F_LFB_RSVD, "Invalid TLV"),
    (F_LFB_FEO, "FEObj LFB"),
    (F_LFB_FEPO, "FEProtoObj LFB"),
];

const OPTLV_MSG: [OptlvH; F_OP_MAX as usize + 1] = [
    OptlvH {
        op_msk: 0,
        s: "Invalid OPTLV",
        print: Some(Printer::Invoptlv),
    },
    OptlvH {
        op_msk: B_FULLD | B_SPARD,
        s: " Set",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_FULLD | B_SPARD,
        s: " SetProp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_RESTV,
        s: " SetResp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_RESTV,
        s: " SetPropResp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: 0,
        s: " Del",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_RESTV,
        s: " DelResp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: 0,
        s: " Get",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: 0,
        s: " GetProp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_FULLD | B_SPARD | B_RESTV,
        s: " GetResp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_FULLD | B_RESTV,
        s: " GetPropResp",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: B_FULLD | B_SPARD,
        s: " Report",
        print: Some(Printer::Recpdoptlv),
    },
    OptlvH {
        op_msk: 0,
        s: " Commit",
        print: None,
    },
    OptlvH {
        op_msk: B_RESTV,
        s: " RCommit",
        print: Some(Printer::Genoptlv),
    },
    OptlvH {
        op_msk: 0,
        s: " RTRCOMP",
        print: None,
    },
];

/// print-forces.c, get_forces_optlv_h.
fn get_forces_optlv_h(opt: u16) -> &'static OptlvH {
    let index = if opt > F_OP_MAX { F_OP_RSV } else { opt };
    OPTLV_MSG.get(usize::from(index)).unwrap_or(&OPTLV_MSG[0])
}

/// The text of the indentation by `indent` spaces, the first of them
/// replaced by a newline with `nlpref`. The static buffer of the original
/// limits the text to 255 characters. print-forces.c, indent_pr.
fn indent_pr(indent: i32, nlpref: bool) -> String {
    let mut indent = indent.min(IND_SIZE - 1);
    let mut text = String::new();
    if nlpref {
        text.push('\n');
        indent -= 1;
    }
    for _ in 0..indent.max(0) {
        text.push(' ');
    }
    text
}

/// The indentation of `indent_pr` with a newline, without the newline.
/// The `ib + 1` of the original.
fn skip_nl(ib: &str) -> &str {
    ib.strip_prefix('\n').unwrap_or(ib)
}

/// print-forces.c, tom_valid.
fn tom_valid(tom: u8) -> bool {
    tom > 0 && !(0x7..=0xe).contains(&tom) && tom != 0x10 && tom <= 0x14
}

/// The kind of node of an ID. print-forces.c, ForCES_node.
fn forces_node(node: u32) -> &'static str {
    match node {
        0..=0x3FFF_FFFF => "FE",
        0x4000_0000..=0x7FFF_FFFF => "CE",
        0xC000_0000..=0xFFFF_FFEF => "AllMulticast",
        0xFFFF_FFFD => "AllCEsBroadcast",
        0xFFFF_FFFE => "AllFEsBroadcast",
        0xFFFF_FFFF => "AllBroadcast",
        _ => "ForCESreserved",
    }
}

/// print-forces.c, op_valid.
fn op_valid(op: u16, mask: u16) -> bool {
    if op == 0 {
        return false;
    }
    if op <= F_OP_MAX {
        return b_op(op) & mask != 0;
    }
    // Vendor operations.
    op >= 0x8000
}

const FORCES_TLV: &[(u16, &str)] = &[
    (F_TLV_RSVD, "Invalid TLV"),
    (F_TLV_REDR, "REDIRECT TLV"),
    (F_TLV_ASRS, "ASResult TLV"),
    (F_TLV_ASRT, "ASTreason TLV"),
    (F_TLV_LFBS, "LFBselect TLV"),
    (F_TLV_PDAT, "PATH-DATA TLV"),
    (F_TLV_KEYI, "KEYINFO TLV"),
    (F_TLV_FULD, "FULLDATA TLV"),
    (F_TLV_SPAD, "SPARSEDATA TLV"),
    (F_TLV_REST, "RESULT TLV"),
    (F_TLV_METD, "METADATA TLV"),
    (F_TLV_REDD, "REDIRECTDATA TLV"),
];

/// Whether a type may be a top-level TLV. print-forces.c, ttlv_valid.
fn ttlv_valid(ttlv: u16) -> bool {
    matches!(ttlv, 1 | 0x1000 | 0x10..=0x11 | 0x110..=0x116)
}

/// A length rounded up to the alignment of 4 bytes. print-forces.c,
/// F_ALN_LEN.
fn f_aln_len(len: u32) -> u32 {
    len.wrapping_add(FORCES_ALNL - 1) & !(FORCES_ALNL - 1)
}

const FORCES_TLV_ERR: &[(u32, &str)] = &[
    (INVALID_RLEN, "Invalid total length"),
    (INVALID_STLN, "xLV too short"),
    (INVALID_LTLN, "xLV too long"),
    (INVALID_ALEN, "data padding missing"),
];

/// The name of a TLV or the number with `#`. tok2str of the original
/// without a format.
fn tok<T: PartialEq + Copy + Into<u32>>(table: &[(T, &'static str)], value: T) -> String {
    // The format "#%d" of tok2str prints the unsigned value as signed.
    tok2str_or_else(table, value, |v| format!("#{}", v.into() as i32))
}

/// print-forces.c, tlv_valid.
fn tlv_valid(tlvl: u32, rlen: u32) -> u32 {
    if rlen < TLV_HDRL {
        INVALID_RLEN
    } else if tlvl < TLV_HDRL {
        INVALID_STLN
    } else if tlvl > rlen {
        INVALID_LTLN
    } else if rlen < f_aln_len(tlvl) {
        INVALID_ALEN
    } else {
        0
    }
}

/// print-forces.c, ilv_valid.
fn ilv_valid(ilv: &[u8], rlen: u32) -> Result<u32, Stop> {
    if rlen < ILV_HDRL {
        return Ok(INVALID_RLEN);
    }
    let length = get_be_u32(ilv, 4)?;
    Ok(if length < ILV_HDRL {
        INVALID_STLN
    } else if length > rlen {
        INVALID_LTLN
    } else if rlen < f_aln_len(length) {
        INVALID_ALEN
    } else {
        0
    })
}

const FORCES_MSG: [TomH; 11] = [
    TomH {
        v: TOM_RSVD,
        flags: ZERO_TTLV,
        op_msk: 0,
        s: "Invalid message",
        print: None,
    },
    TomH {
        v: TOM_ASSNSETUP,
        flags: ZERO_MORE_TTLV | TWO_TLV,
        op_msk: ASSNS_OPS,
        s: "Association Setup",
        print: Some(Printer::Lfbselect),
    },
    TomH {
        v: TOM_ASSNTEARD,
        flags: TTLV_T1,
        op_msk: 0,
        s: "Association TearDown",
        print: Some(Printer::Asttlv),
    },
    TomH {
        v: TOM_CONFIG,
        flags: TTLV_T2,
        op_msk: CFG_OPS,
        s: "Config",
        print: Some(Printer::Lfbselect),
    },
    TomH {
        v: TOM_QUERY,
        flags: TTLV_T2,
        op_msk: CFG_QY,
        s: "Query",
        print: Some(Printer::Lfbselect),
    },
    TomH {
        v: TOM_EVENTNOT,
        flags: TTLV_T1,
        op_msk: CFG_EVN,
        s: "Event Notification",
        print: Some(Printer::Lfbselect),
    },
    TomH {
        v: TOM_PKTREDIR,
        flags: TTLV_T2,
        op_msk: 0,
        s: "Packet Redirect",
        print: Some(Printer::Redirect),
    },
    TomH {
        v: TOM_HEARTBT,
        flags: ZERO_TTLV,
        op_msk: 0,
        s: "HeartBeat",
        print: None,
    },
    TomH {
        v: TOM_ASSNSETREP,
        flags: TTLV_T1,
        op_msk: 0,
        s: "Association Response",
        print: Some(Printer::Asrtlv),
    },
    TomH {
        v: TOM_CONFIGREP,
        flags: TTLV_T2,
        op_msk: CFG_ROPS,
        s: "Config Response",
        print: Some(Printer::Lfbselect),
    },
    TomH {
        v: TOM_QUERYREP,
        flags: TTLV_T2,
        op_msk: CFG_QYR,
        s: "Query Response",
        print: Some(Printer::Lfbselect),
    },
];

/// print-forces.c, get_forces_tom.
fn get_forces_tom(tom: u8) -> &'static TomH {
    FORCES_MSG
        .iter()
        .find(|th| th.v == u32::from(tom))
        .unwrap_or(&FORCES_MSG[0])
}

/// print-forces.c, pd_valid.
fn pd_valid(pd: u16) -> bool {
    (F_TLV_PDAT..=F_TLV_REST).contains(&pd)
}

/// print-forces.c, chk_op_type.
fn chk_op_type(ndo: &mut Netdissect, type_: u16, msk: u16, omsk: u16) -> PrintResult {
    if type_ != F_TLV_PDAT {
        if msk & B_KEYIN != 0 {
            if type_ != F_TLV_KEYI {
                nd_print!(ndo, "Based on flags expected KEYINFO TLV!\n")?;
            }
        } else if msk & omsk == 0 {
            nd_print!(
                ndo,
                "Illegal DATA encoding for type 0x{type_:x} programmed {omsk:x} got {msk:x}\n"
            )?;
        }
    }
    Ok(())
}

// The table of the original has room for 11 rows and fills 6. The empty
// rows never match a valid type.
const FORCES_PDATA: [PdataOps; 6] = [
    PdataOps {
        v: 0,
        op_msk: 0,
        s: "Invalid message",
        print: None,
    },
    PdataOps {
        v: F_TLV_KEYI,
        op_msk: 0,
        s: "KEYINFO TLV",
        print: Some(Printer::Pkeyitlv),
    },
    PdataOps {
        v: F_TLV_FULD,
        op_msk: B_FULLD,
        s: "FULLDATA TLV",
        print: Some(Printer::Fdatatlv),
    },
    PdataOps {
        v: F_TLV_SPAD,
        op_msk: B_SPARD,
        s: "SPARSEDATA TLV",
        print: Some(Printer::Sdatatlv),
    },
    PdataOps {
        v: F_TLV_REST,
        op_msk: B_RESTV,
        s: "RESULT TLV",
        print: Some(Printer::Prestlv),
    },
    PdataOps {
        v: F_TLV_PDAT,
        op_msk: 0,
        s: "Inner PATH-DATA TLV",
        print: Some(Printer::Recpdoptlv),
    },
];

/// print-forces.c, get_forces_pd.
fn get_forces_pd(pd: u16) -> &'static PdataOps {
    FORCES_PDATA
        .iter()
        .skip(1)
        .find(|pdo| pdo.v == pd)
        .unwrap_or(&FORCES_PDATA[0])
}

const FORCES_ERRS: &[(u8, &str)] = &[
    (0, "SUCCESS"),
    (1, "INVALID HEADER"),
    (2, "LENGTH MISMATCH"),
    (3, "VERSION MISMATCH"),
    (4, "INVALID DESTINATION PID"),
    (5, "LFB UNKNOWN"),
    (6, "LFB NOT FOUND"),
    (7, "LFB INSTANCE ID NOT FOUND"),
    (8, "INVALID PATH"),
    (9, "COMPONENT DOES NOT EXIST"),
    (10, "EXISTS ALREADY"),
    (11, "NOT FOUND"),
    (12, "READ ONLY"),
    (13, "INVALID ARRAY CREATION"),
    (14, "VALUE OUT OF RANGE"),
    (15, "CONTENTS TOO LONG"),
    (16, "INVALID PARAMETERS"),
    (17, "INVALID MESSAGE TYPE"),
    (18, "INVALID FLAGS"),
    (19, "INVALID TLV"),
    (20, "EVENT ERROR"),
    (21, "NOT SUPPORTED"),
    (22, "MEMORY ERROR"),
    (23, "INTERNAL ERROR"),
    (E_UNSPECIFIED_ERROR, "UNSPECIFIED ERROR"),
];

/// What a printer of the original returns, -1 for a rejected message.
type Rc = Result<i32, Stop>;

/// Prints the marker of a short packet and rejects the message. The
/// `trunc` label of the printers.
fn trunc(ndo: &mut Netdissect) -> Rc {
    nd_print_trunc(ndo)?;
    Ok(-1)
}

/// Calls the printer of a table row.
fn call(
    ndo: &mut Netdissect,
    printer: Printer,
    pptr: &[u8],
    len: u32,
    op_msk: u16,
    indent: i32,
) -> Rc {
    match printer {
        Printer::Lfbselect => lfbselect_print(ndo, pptr, len, op_msk, indent),
        Printer::Redirect => redirect_print(ndo, pptr, len, indent),
        Printer::Asrtlv => asrtlv_print(ndo, pptr, len, indent),
        Printer::Asttlv => asttlv_print(ndo, pptr, len, indent),
        Printer::Recpdoptlv => recpdoptlv_print(ndo, pptr, len, op_msk, indent),
        Printer::Genoptlv => genoptlv_print(ndo, pptr, len, op_msk, indent),
        Printer::Invoptlv => invoptlv_print(ndo, pptr, len, indent),
        Printer::Prestlv => prestlv_print(ndo, pptr, len, indent),
        Printer::Pkeyitlv => pkeyitlv_print(ndo, pptr, len, indent),
        Printer::Fdatatlv => fdatatlv_print(ndo, pptr, len, indent),
        Printer::Sdatatlv => sdatatlv_print(ndo, pptr, len, indent),
    }
}

/// The type and length of the TLV at the start of `tlv`.
fn tlv_header(tlv: &[u8]) -> Result<(u16, u16), Stop> {
    Ok((get_be_u16(tlv, 0)?, get_be_u16(tlv, 2)?))
}

/// The data of a TLV. print-forces.c, TLV_DATA.
fn tlv_data(tlv: &[u8]) -> &[u8] {
    after(tlv, TLV_HDRL as usize)
}

/// The TLV after the one at the start of `tlv`, with its padded length
/// taken from `rlen`. print-forces.c, GO_NXT_TLV.
fn go_nxt_tlv<'a>(tlv: &'a [u8], rlen: &mut u32) -> Result<&'a [u8], Stop> {
    let aln = f_aln_len(u32::from(get_be_u16(tlv, 2)?));
    *rlen = rlen.wrapping_sub(aln);
    Ok(after(tlv, aln as usize))
}

/// The ILV after the one at the start of `ilv`. print-forces.c,
/// GO_NXT_ILV.
fn go_nxt_ilv<'a>(ilv: &'a [u8], rlen: &mut u32) -> Result<&'a [u8], Stop> {
    let aln = f_aln_len(get_be_u32(ilv, 4)?);
    *rlen = rlen.wrapping_sub(aln);
    Ok(after(ilv, aln as usize))
}

/// A RESULT TLV. print-forces.c, prestlv_print.
fn prestlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let tdp = tlv_data(pptr);
    let dlen = len - TLV_HDRL;
    if dlen != RESLEN {
        nd_print!(ndo, "illegal RESULT-TLV: {dlen} bytes!\n")?;
        return Ok(-1);
    }
    if !ttest_len(tdp, 0, RESLEN as usize) {
        return trunc(ndo);
    }
    let result = get_u8(tdp, 0)?;
    if (0x18..=0xFE).contains(&result) {
        nd_print!(ndo, "illegal reserved result code: 0x{result:x}!\n")?;
        return Ok(-1);
    }
    if ndo.vflag >= 3 {
        let ib = indent_pr(indent, false);
        let name = tok(FORCES_ERRS, result);
        nd_print!(ndo, "{ib}  Result: {name} (code 0x{result:x})\n")?;
    }
    Ok(0)
}

/// A FULLDATA TLV. print-forces.c, fdatatlv_print.
fn fdatatlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let tdp = tlv_data(pptr);
    let rlen = len.wrapping_sub(TLV_HDRL);
    if !ttest_len(pptr, 0, TLV_HDRL as usize) {
        return trunc(ndo);
    }
    if get_be_u16(pptr, 0)? != F_TLV_FULD {
        nd_print!(ndo, "Error: expecting FULLDATA!\n")?;
        return Ok(-1);
    }
    if ndo.vflag >= 3 {
        let ib = indent_pr(indent + 2, true);
        nd_print!(ndo, "{}[", skip_nl(&ib))?;
        hex_print(ndo, &ib, tdp, rlen)?;
        nd_print!(ndo, "\n{}]", skip_nl(&ib))?;
    }
    Ok(0)
}

/// The ILVs of a SPARSEDATA TLV. print-forces.c, sdatailv_print.
fn sdatailv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    if len < ILV_HDRL {
        nd_print!(ndo, "Error: BAD SPARSEDATA-TLV!\n")?;
        return Ok(-1);
    }
    let mut rlen = len;
    let indent = indent + 1;
    let mut ilv = pptr;
    while rlen != 0 {
        let ib = indent_pr(indent, true);
        let tdp = after(ilv, ILV_HDRL as usize);
        let invilv = ilv_valid(ilv, rlen)?;
        if invilv != 0 {
            let name = tok(FORCES_TLV_ERR, invilv);
            nd_print!(ndo, "Error: {name}, rlen {rlen}\n")?;
            return Ok(-1);
        }
        if ndo.vflag >= 3 {
            let ilvl = get_be_u32(ilv, 4)?;
            let type_ = get_be_u32(ilv, 0)?;
            nd_print!(
                ndo,
                "\n{} ILV: type {type_:x} length {ilvl}\n",
                skip_nl(&ib)
            )?;
            hex_print(ndo, "\t\t[", tdp, ilvl - ILV_HDRL)?;
        }
        ilv = go_nxt_ilv(ilv, &mut rlen)?;
    }
    Ok(0)
}

/// A SPARSEDATA TLV. print-forces.c, sdatatlv_print.
fn sdatatlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let tdp = tlv_data(pptr);
    let rlen = len - TLV_HDRL;
    if !ttest_len(pptr, 0, TLV_HDRL as usize) {
        return trunc(ndo);
    }
    if get_be_u16(pptr, 0)? != F_TLV_SPAD {
        nd_print!(ndo, "Error: expecting SPARSEDATA!\n")?;
        return Ok(-1);
    }
    sdatailv_print(ndo, tdp, rlen, indent)
}

/// A KEYINFO TLV. print-forces.c, pkeyitlv_print.
fn pkeyitlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let tdp = tlv_data(pptr);
    let kdtlv = after(tdp, 4);
    let ib = indent_pr(indent, false);
    let id = get_be_u32(tdp, 0)?;
    nd_print!(ndo, "{ib}Keyinfo: Key 0x{id:x}\n")?;
    let (type_, tll) = tlv_header(kdtlv)?;
    let invtlv = tlv_valid(u32::from(tll), len);
    if invtlv != 0 {
        let name = tok(FORCES_TLV_ERR, invtlv);
        nd_print!(ndo, "{name} TLV type 0x{type_:x} len {tll}\n")?;
        return Ok(-1);
    }
    // The original passes the data of the key TLV as the FULLDATA TLV.
    fdatatlv_print(ndo, tlv_data(kdtlv), u32::from(tll), indent)
}

/// The IDs, the key or range and the data of a path. Returns the length
/// left after them. print-forces.c, pdatacnt_print.
fn pdatacnt_print(
    ndo: &mut Netdissect,
    mut pptr: &[u8],
    mut len: u32,
    idcnt: u16,
    op_msk: u16,
    indent: i32,
) -> Rc {
    let ib = indent_pr(indent, false);
    if op_msk & B_APPND != 0 && ndo.vflag >= 3 {
        nd_print!(ndo, "{ib}TABLE APPEND\n")?;
    }
    for i in 0..u32::from(idcnt) {
        if !ttest_len(pptr, 0, 4) || len < 4 {
            return trunc(ndo);
        }
        let id = get_be_u32(pptr, 0)?;
        if ndo.vflag >= 3 {
            nd_print!(ndo, "{ib}ID#{:02}: {id}\n", i + 1)?;
        }
        len -= 4;
        pptr = after(pptr, 4);
    }

    if op_msk & B_TRNG != 0 {
        if len < PTH_DESC_SIZE {
            nd_print!(
                ndo,
                "pathlength {len} with key/range too short {PTH_DESC_SIZE}\n"
            )?;
            return Ok(-1);
        }
        pptr = after(pptr, TLV_HDRL as usize);
        len -= TLV_HDRL;
        let starti = get_be_u32(pptr, 0)?;
        pptr = after(pptr, 4);
        len -= 4;
        let endi = get_be_u32(pptr, 0)?;
        pptr = after(pptr, 4);
        len -= 4;
        if ndo.vflag >= 3 {
            nd_print!(ndo, "{ib}Table range: [{starti},{endi}]\n")?;
        }
    }
    if op_msk & B_KEYIN != 0 {
        if len < PTH_DESC_SIZE {
            nd_print!(
                ndo,
                "pathlength {len} with key/range too short {PTH_DESC_SIZE}\n"
            )?;
            return Ok(-1);
        }
        // The key ID and the header of the key.
        pptr = after(pptr, 4);
        len -= 4;
        let keytlv = pptr;
        pptr = after(pptr, TLV_HDRL as usize);
        len -= TLV_HDRL;
        let mut tll = u32::from(get_be_u16(keytlv, 2)?);
        if tll < TLV_HDRL {
            nd_print!(ndo, "key content length {tll} < {TLV_HDRL}\n")?;
            return Ok(-1);
        }
        tll -= TLV_HDRL;
        if len < tll {
            nd_print!(ndo, "key content too short\n")?;
            return Ok(-1);
        }
        pptr = after(pptr, tll as usize);
        len -= tll;
    }

    if len != 0 {
        let pdtlv = pptr;
        let (type_, tlvl) = tlv_header(pdtlv)?;
        let invtlv = tlv_valid(u32::from(tlvl), len);
        if invtlv != 0 {
            let name = tok(FORCES_TLV_ERR, invtlv);
            nd_print!(
                ndo,
                "{name} Outstanding bytes {len} for TLV type 0x{type_:x} TLV len {tlvl}\n"
            )?;
            return pd_err(ndo, tlvl, pptr, len);
        }
        let tlvl32 = u32::from(tlvl);
        let tll = tlvl32 - TLV_HDRL;
        let aln = f_aln_len(tlvl32);
        let mut pad = 0;
        if aln > tlvl32 {
            if aln > len {
                nd_print!(
                    ndo,
                    "Invalid padded pathdata TLV type 0x{type_:x} len {tlvl} missing {} pad bytes\n",
                    aln - len
                )?;
            } else {
                pad = aln - tlvl32;
            }
        }
        if pd_valid(type_) {
            let ops = get_forces_pd(type_);
            if ndo.vflag >= 3 && ops.v != F_TLV_PDAT {
                if pad != 0 {
                    nd_print!(
                        ndo,
                        "{ib}  {} (Length {tlvl} DataLen {tll} pad {pad} Bytes)\n",
                        ops.s
                    )?;
                } else {
                    nd_print!(ndo, "{ib}  {} (Length {tlvl} DataLen {tll} Bytes)\n", ops.s)?;
                }
            }
            chk_op_type(ndo, type_, op_msk, ops.op_msk)?;
            if let Some(printer) = ops.print
                && call(
                    ndo,
                    printer,
                    pdtlv,
                    tll + pad + TLV_HDRL,
                    op_msk,
                    indent + 2,
                )? == -1
            {
                return Ok(-1);
            }
            len -= TLV_HDRL + pad + tll;
        } else {
            nd_print!(
                ndo,
                "Invalid path data content type 0x{type_:x} len {tlvl}\n"
            )?;
            return pd_err(ndo, tlvl, pptr, len);
        }
    }
    Ok(len as i32)
}

/// Dumps the bad data of a path, or returns the length left for an empty
/// TLV. The `pd_err` label of pdatacnt_print in print-forces.c.
fn pd_err(ndo: &mut Netdissect, tlvl: u16, pptr: &[u8], len: u32) -> Rc {
    if tlvl != 0 {
        hex_print(ndo, "Bad Data val\n\t  [", pptr, len)?;
        nd_print!(ndo, "]\n")?;
        return Ok(-1);
    }
    Ok(len as i32)
}

/// A path data with its flags and IDs. print-forces.c, pdata_print.
fn pdata_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, op_msk: u16, indent: i32) -> Rc {
    let ib = indent_pr(indent, false);
    if !ttest_len(pptr, 0, 4) || len < 4 {
        return trunc(ndo);
    }
    let pflags = get_be_u16(pptr, 0)?;
    let idcnt = get_be_u16(pptr, 2)?;
    if ndo.vflag >= 3 {
        nd_print!(ndo, "\n{ib}Pathdata: Flags 0x{pflags:x} ID count {idcnt}\n")?;
    }
    let mut op_msk = op_msk;
    if pflags & F_SELKEY != 0 {
        op_msk |= B_KEYIN;
    }
    // A GET of a table range.
    if pflags & F_SELTABRANGE != 0 {
        op_msk |= B_TRNG;
    }
    // A SET that appends to a table.
    if pflags & F_TABAPPEND != 0 {
        op_msk |= B_APPND;
    }
    let pptr = after(pptr, 4);
    let len = len - 4;
    let minsize = u32::from(idcnt) * 4;
    if len < minsize {
        nd_print!(ndo, "\t\t\ttruncated IDs expected {minsize}B got {len}B\n")?;
        hex_print(ndo, "\t\t\tID Data[", pptr, len)?;
        nd_print!(ndo, "]\n")?;
        return Ok(-1);
    }
    if op_msk & B_TRNG != 0 && op_msk & B_KEYIN != 0 {
        nd_print!(ndo, "\t\t\tIllegal to have both Table ranges and keys\n")?;
        return Ok(-1);
    }
    let more_pd = pdatacnt_print(ndo, pptr, len, idcnt, op_msk, indent)?;
    if more_pd > 0 {
        let more = more_pd as u32;
        let consumed = len - more;
        recpdoptlv_print(
            ndo,
            after(pptr, consumed as usize),
            more,
            op_msk,
            indent + 1,
        )
    } else {
        Ok(0)
    }
}

/// The operation of an RCommit. print-forces.c, genoptlv_print.
fn genoptlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, op_msk: u16, indent: i32) -> Rc {
    let ib = indent_pr(indent, false);
    let (type_, tlvl) = tlv_header(pptr)?;
    let invtlv = tlv_valid(u32::from(tlvl), len);
    let name = tok(FORCES_TLV, type_);
    nd_print!(
        ndo,
        "genoptlvprint - {name} TLV type 0x{type_:x} len {tlvl}\n"
    )?;
    if invtlv != 0 {
        nd_print!(ndo, "\t\t\tInvalid ForCES TLV type={type_:x}")?;
        return Ok(-1);
    }
    let dp = tlv_data(pptr);
    if !ttlv_valid(type_) {
        let err = tok(FORCES_TLV_ERR, invtlv);
        nd_print!(ndo, "{err} TLV type 0x{type_:x} len {tlvl}\n")?;
        return Ok(-1);
    }
    let dlen = u32::from(tlvl) - TLV_HDRL;
    if ndo.vflag >= 3 {
        nd_print!(ndo, "{ib}{name}, length {tlvl} (data length {dlen} Bytes)")?;
    }
    pdata_print(ndo, dp, dlen, op_msk, indent + 1)
}

/// A list of PATH-DATA TLVs. print-forces.c, recpdoptlv_print.
fn recpdoptlv_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut len: u32,
    op_msk: u16,
    indent: i32,
) -> Rc {
    let mut pdtlv = pptr;
    while len != 0 {
        let tlvl = get_be_u16(pdtlv, 2)?;
        if tlv_valid(u32::from(tlvl), len) != 0 {
            break;
        }
        let ib = indent_pr(indent, false);
        let type_ = get_be_u16(pdtlv, 0)?;
        let dlen = u32::from(tlvl) - TLV_HDRL;
        if ndo.vflag >= 3 {
            let name = tok(FORCES_TLV, type_);
            nd_print!(
                ndo,
                "{ib}{name}, length {tlvl} (data encapsulated {dlen} Bytes)"
            )?;
        }
        if pdata_print(ndo, tlv_data(pdtlv), dlen, op_msk, indent + 1)? == -1 {
            return Ok(-1);
        }
        pdtlv = go_nxt_tlv(pdtlv, &mut len)?;
    }
    if len != 0 {
        let (type_, tlvl) = tlv_header(pdtlv)?;
        nd_print!(
            ndo,
            "\n\t\tMessy PATHDATA TLV header, type (0x{type_:x})\n\t\texcess of {} Bytes ",
            len.wrapping_sub(u32::from(tlvl))
        )?;
        return Ok(-1);
    }
    Ok(0)
}

/// An operation that the message may not have. print-forces.c,
/// invoptlv_print.
fn invoptlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let ib = indent_pr(indent, true);
    if ndo.vflag >= 3 {
        nd_print!(ndo, "{}Data[", skip_nl(&ib))?;
        hex_print(ndo, &ib, pptr, len)?;
        nd_print!(ndo, "{ib}]\n")?;
    }
    Ok(-1)
}

/// An operation TLV. print-forces.c, otlv_print.
fn otlv_print(ndo: &mut Netdissect, otlv: &[u8], indent: i32) -> Rc {
    let dp = tlv_data(otlv);
    let ib = indent_pr(indent, false);
    let (type_, length) = tlv_header(otlv)?;
    let tll = u32::from(length) - TLV_HDRL;
    let ops = get_forces_optlv_h(type_);
    if ndo.vflag >= 3 {
        nd_print!(ndo, "{ib}Oper TLV {}(0x{type_:x}) length {length}\n", ops.s)?;
    }
    // The rest of the operation has at least the 12 bytes of the path.
    if tll < OP_MIN_SIZ {
        nd_print!(ndo, "\t\tOper TLV {}(0x{type_:x}) length {length}\n", ops.s)?;
        nd_print!(
            ndo,
            "\t\tTruncated data size {tll} minimum required {OP_MIN_SIZ}\n"
        )?;
        return invoptlv_print(ndo, dp, tll, indent);
    }
    match ops.print {
        Some(printer) => call(ndo, printer, dp, tll, ops.op_msk, indent + 1),
        None => Ok(0),
    }
}

/// The reason of an association teardown. print-forces.c, asttlv_print.
fn asttlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let ib = indent_pr(indent, false);
    let dlen = len - TLV_HDRL;
    if dlen != ASTDLN {
        nd_print!(ndo, "illegal ASTresult-TLV: {dlen} bytes!\n")?;
        return Ok(-1);
    }
    let rescode = get_be_u32(pptr, 0)?;
    if rescode > ASTMCD {
        nd_print!(ndo, "illegal ASTresult result code: {rescode}!\n")?;
        return Ok(-1);
    }
    if ndo.vflag >= 3 {
        nd_print!(ndo, "Teardown reason:\n{ib}")?;
        let reason = match rescode {
            0 => "Normal Teardown",
            1 => "Loss of Heartbeats",
            2 => "Out of bandwidth",
            3 => "Out of Memory",
            4 => "Application Crash",
            _ => "Unknown Teardown reason",
        };
        nd_print!(ndo, "{reason}({rescode:x})\n{ib}")?;
    }
    Ok(0)
}

/// The result of an association setup. print-forces.c, asrtlv_print.
fn asrtlv_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let ib = indent_pr(indent, false);
    let dlen = len - TLV_HDRL;
    if dlen != ASRDLN {
        nd_print!(ndo, "illegal ASRresult-TLV: {dlen} bytes!\n")?;
        return Ok(-1);
    }
    let rescode = get_be_u32(pptr, 0)?;
    if rescode > ASRMCD {
        nd_print!(ndo, "illegal ASRresult result code: {rescode}!\n")?;
        return Ok(-1);
    }
    if ndo.vflag >= 3 {
        let result = match rescode {
            0 => "Success ",
            1 => "FE ID invalid ",
            2 => "permission denied ",
            _ => "Unknown ",
        };
        nd_print!(ndo, "\n{ib}{result}({rescode:x})\n{ib}")?;
    }
    Ok(0)
}

/// One metadata ILV. print-forces.c, print_metailv.
fn print_metailv(ndo: &mut Netdissect, ilv: &[u8], indent: i32) -> PrintResult {
    let ib = indent_pr(indent, false);
    let length = get_be_u32(ilv, 4)?;
    let rlen = length - ILV_HDRL;
    let type_ = get_be_u32(ilv, 0)?;
    nd_print!(ndo, "{ib}MetaID 0x{type_:x} length {length}\n")?;
    if ndo.vflag >= 3 {
        hex_print(ndo, "\t\t[", after(ilv, ILV_HDRL as usize), rlen)?;
        nd_print!(ndo, " ]\n")?;
    }
    Ok(())
}

/// The METADATA TLV of a redirect. print-forces.c, print_metatlv.
fn print_metatlv(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> PrintResult {
    let ib = indent_pr(indent, false);
    let mut rlen = len - TLV_HDRL;
    nd_print!(ndo, "\n{ib} METADATA length {rlen}\n")?;
    let mut ilv = pptr;
    while rlen != 0 {
        if ilv_valid(ilv, rlen)? != 0 {
            break;
        }
        print_metailv(ndo, ilv, indent + 1)?;
        ilv = go_nxt_ilv(ilv, &mut rlen)?;
    }
    Ok(())
}

/// The REDIRECTDATA TLV of a redirect. print-forces.c, print_reddata.
fn print_reddata(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> PrintResult {
    let ib = indent_pr(indent, false);
    let rlen = len - TLV_HDRL;
    nd_print!(ndo, "\n{ib} Redirect Data length {rlen}\n")?;
    if ndo.vflag >= 3 {
        nd_print!(ndo, "\t\t[")?;
        hex_print(ndo, "\n\t\t", pptr, rlen)?;
        nd_print!(ndo, "\n\t\t]")?;
    }
    Ok(())
}

/// A packet redirect. print-forces.c, redirect_print.
fn redirect_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, indent: i32) -> Rc {
    let dlen = len - TLV_HDRL;
    if dlen <= RD_MIN {
        nd_print!(
            ndo,
            "\n\t\ttruncated Redirect TLV: {} bytes missing! ",
            RD_MIN - dlen
        )?;
        return Ok(-1);
    }
    let mut rlen = dlen;
    let indent = indent + 1;
    let mut tlv = pptr;
    while rlen != 0 {
        let (type_, tlvl) = tlv_header(tlv)?;
        if tlv_valid(u32::from(tlvl), rlen) != 0 {
            nd_print!(ndo, "Bad Redirect data\n")?;
            break;
        }
        match type_ {
            F_TLV_METD => print_metatlv(ndo, tlv_data(tlv), u32::from(tlvl), indent)?,
            F_TLV_REDD => print_reddata(ndo, tlv_data(tlv), u32::from(tlvl), indent)?,
            _ => nd_print!(ndo, "Unknown REDIRECT TLV 0x{type_:x} len {tlvl}\n")?,
        }
        tlv = go_nxt_tlv(tlv, &mut rlen)?;
    }
    if rlen != 0 {
        let (type_, tlvl) = tlv_header(tlv)?;
        nd_print!(
            ndo,
            "\n\t\tMessy Redirect TLV header, type (0x{type_:x})\n\t\texcess of {} Bytes ",
            rlen.wrapping_sub(u32::from(tlvl))
        )?;
        return Ok(-1);
    }
    Ok(0)
}

/// An LFB selector with its operations. print-forces.c, lfbselect_print.
fn lfbselect_print(ndo: &mut Netdissect, pptr: &[u8], len: u32, op_msk: u16, indent: i32) -> Rc {
    let ib = indent_pr(indent, false);
    let dlen = len - TLV_HDRL;
    // The ID, the instance and the header of an operation.
    if dlen <= OP_MIN {
        nd_print!(
            ndo,
            "\n\t\ttruncated lfb selector: {} bytes missing! ",
            OP_MIN - dlen
        )?;
        return Ok(-1);
    }
    let mut rlen = dlen - OP_OFF;
    if !ttest_len(pptr, 0, 8) {
        return trunc(ndo);
    }
    if ndo.vflag >= 3 {
        let class = get_be_u32(pptr, 0)?;
        let instance = get_be_u32(pptr, 4)?;
        let name = tok(FORCES_LFBS, class);
        nd_print!(
            ndo,
            "\n{ib}{name}(Classid {class:x}) instance {instance:x}\n"
        )?;
    }
    let mut otlv = after(pptr, 8);
    let indent = indent + 1;
    while rlen != 0 {
        let (type_, tlvl) = tlv_header(otlv)?;
        if tlv_valid(u32::from(tlvl), rlen) != 0 {
            break;
        }
        if op_valid(type_, op_msk) {
            otlv_print(ndo, otlv, indent)?;
        } else {
            if ndo.vflag < 3 {
                nd_print!(ndo, "\n")?;
            }
            nd_print!(
                ndo,
                "\t\tINValid oper-TLV type 0x{type_:x} length {tlvl} for this ForCES message\n"
            )?;
            invoptlv_print(ndo, otlv, rlen, indent)?;
        }
        otlv = go_nxt_tlv(otlv, &mut rlen)?;
    }
    if rlen != 0 {
        let (type_, tlvl) = tlv_header(otlv)?;
        nd_print!(
            ndo,
            "\n\t\tMessy oper TLV header, type (0x{type_:x})\n\t\texcess of {} Bytes ",
            rlen.wrapping_sub(u32::from(tlvl))
        )?;
        return Ok(-1);
    }
    Ok(0)
}

/// The top-level TLVs of a message. print-forces.c, forces_type_print.
fn forces_type_print(ndo: &mut Netdissect, pptr: &[u8], mlen: u32, tops: &TomH) -> Rc {
    let mut rlen = mlen - FORCES_HDRL;
    if rlen > TLV_HLN {
        if tops.flags & ZERO_TTLV != 0 {
            nd_print!(ndo, "<0x{:x}>Illegal Top level TLV!\n", tops.flags)?;
            return Ok(-1);
        }
    } else {
        if tops.flags & ZERO_MORE_TTLV != 0 {
            return Ok(0);
        }
        if tops.flags & ONE_MORE_TTLV != 0 {
            nd_print!(ndo, "\tTop level TLV Data missing!\n")?;
            return Ok(-1);
        }
    }
    if tops.flags & ZERO_TTLV != 0 {
        return Ok(0);
    }
    let mut ttlv = u32::from(tops.flags >> 4);
    let mut tltlv = after(pptr, FORCES_HDRL as usize);
    while rlen != 0 {
        let (type_, tlvl) = tlv_header(tltlv)?;
        if tlv_valid(u32::from(tlvl), rlen) != 0 {
            break;
        }
        if !ttlv_valid(type_) {
            nd_print!(ndo, "\n\tInvalid ForCES Top TLV type=0x{type_:x}")?;
            return Ok(-1);
        }
        if ndo.vflag >= 3 {
            let name = tok(FORCES_TLV, type_);
            let dlen = u32::from(tlvl) - TLV_HDRL;
            nd_print!(ndo, "\t{name}, length {tlvl} (data length {dlen} Bytes)")?;
        }
        if let Some(printer) = tops.print
            && call(
                ndo,
                printer,
                tlv_data(tltlv),
                u32::from(tlvl),
                tops.op_msk,
                9,
            )? < 0
        {
            return Ok(-1);
        }
        tltlv = go_nxt_tlv(tltlv, &mut rlen)?;
        ttlv = ttlv.wrapping_sub(1);
        if ttlv == 0 {
            break;
        }
    }
    if rlen != 0 {
        let tlvl = get_be_u16(tltlv, 2)?;
        nd_print!(
            ndo,
            "\tMess TopTLV header: min {TLV_HDRL}, total {rlen} advertised {tlvl} "
        )?;
        return Ok(-1);
    }
    Ok(0)
}

/// A ForCES message in an SCTP chunk. print-forces.c, forces_print.
pub fn forces_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "forces";
    if !ttest_len(pptr, 0, FORCES_HDRL as usize) {
        return nd_print_trunc(ndo);
    }
    let tom = get_u8(pptr, 1)?;
    if !tom_valid(tom) {
        nd_print!(ndo, "Invalid ForCES message type {tom}\n")?;
        return forces_error(ndo, pptr, len);
    }
    let mlen = u32::from(get_be_u16(pptr, 2)?) << 2;
    let tops = get_forces_tom(tom);
    if tops.v == TOM_RSVD {
        nd_print!(ndo, "\n\tUnknown ForCES message type=0x{tom:x}")?;
        return forces_error(ndo, pptr, len);
    }
    nd_print!(ndo, "\n\tForCES {} ", tops.s)?;
    if !(len >= FORCES_HDRL && mlen >= FORCES_HDRL && mlen == len) {
        nd_print!(
            ndo,
            "Illegal ForCES pkt len - min {FORCES_HDRL}, total recvd {len}, advertised {mlen} "
        )?;
        return forces_error(ndo, pptr, len);
    }
    let flags = get_be_u32(pptr, 20)?;
    if ndo.vflag >= 1 {
        let version = get_u8(pptr, 0)? >> 4;
        nd_print!(
            ndo,
            "\n\tForCES Version {version} len {mlen}B flags 0x{flags:08x} "
        )?;
        let sid = get_be_u32(pptr, 4)?;
        let did = get_be_u32(pptr, 8)?;
        let cor = get_be_u64(pptr, 12)?;
        nd_print!(
            ndo,
            "\n\tSrcID 0x{sid:x}({}) DstID 0x{did:x}({}) Correlator 0x{cor:x}",
            forces_node(sid),
            forces_node(did)
        )?;
    }
    if ndo.vflag >= 2 {
        let ack = (flags & 0xC000_0000) >> 30;
        let pri = (flags & 0x3800_0000) >> 27;
        let rs1 = (flags & 0x0700_0000) >> 24;
        let em = (flags & 0x00C0_0000) >> 22;
        let at = (flags & 0x0020_0000) >> 21;
        let tp = (flags & 0x0018_0000) >> 19;
        let rs2 = flags & 0x0007_FFFF;
        nd_print!(
            ndo,
            "\n\tForCES flags:\n\t  {}(0x{ack:x}), prio={pri}, {}(0x{em:x}),\n\t  {}(0x{at:x}), {}(0x{tp:x})\n",
            tok2str(FORCES_ACKS, ack).unwrap_or("ACKUnknown"),
            tok2str(FORCES_EMS, em).unwrap_or("EMUnknown"),
            tok2str(FORCES_ATS, at).unwrap_or("ATUnknown"),
            tok2str(FORCES_TPS, tp).unwrap_or("TPUnknown"),
        )?;
        nd_print!(
            ndo,
            "\t  Extra flags: rsv(b5-7) 0x{rs1:x} rsv(b13-31) 0x{rs2:x}\n"
        )?;
    }
    if forces_type_print(ndo, pptr, mlen, tops)? < 0 {
        return forces_error(ndo, pptr, len);
    }
    if ndo.vflag >= 4 {
        nd_print!(ndo, "\n\t  Raw ForCES message\n\t [")?;
        hex_print(ndo, "\n\t ", pptr, len)?;
        nd_print!(ndo, "\n\t ]")?;
    }
    Ok(())
}

/// Dumps a rejected message. The `error` label of forces_print in
/// print-forces.c.
fn forces_error(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    hex_print(ndo, "\n\t[", pptr, len)?;
    nd_print!(ndo, "\n\t]")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_eval, c_table, module_constants, read};
    use std::collections::BTreeMap;

    /// The names of the original with their values, from the `#define`
    /// lines and the enum members, in order. An enum member without a value
    /// follows the one before it.
    fn known_values(source: &str) -> BTreeMap<&str, u64> {
        let mut known = BTreeMap::new();
        let mut next_member = None;
        for line in source.lines() {
            let line = line.split("/*").next().unwrap_or("").trim();
            if line == "enum {" {
                next_member = Some(0);
                continue;
            }
            if line.starts_with('}') {
                next_member = None;
                continue;
            }
            let (name, value) = if let Some(define) = line.strip_prefix("#define") {
                let Some((name, value)) = define.trim_start().split_once(char::is_whitespace)
                else {
                    continue;
                };
                (name, value.trim())
            } else if let Some((name, value)) = line.split_once(" = ") {
                (name.trim(), value.trim_end_matches(',').trim())
            } else if let Some(next) = next_member {
                let name = line.trim_end_matches(',');
                if !name.is_empty() && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric()) {
                    known.insert(name, next);
                    next_member = Some(next + 1);
                }
                continue;
            } else {
                continue;
            };
            if let Some(value) = c_eval(&value.replace("0X", "0x"), &known) {
                known.insert(name, value);
                next_member = next_member.map(|_| value + 1);
            }
        }
        known
    }

    /// The fields of the rows of a table of structs that starts with
    /// `start`.
    fn c_rows(source: &str, start: &str) -> Vec<Vec<String>> {
        let at = source.find(start).expect(start) + start.len();
        let body = source.get(at..).expect(start);
        let body = body.get(..body.find("\n};").expect("end")).expect("end");
        let mut text = String::new();
        let mut rest = body;
        while let Some((code, comment)) = rest.split_once("/*") {
            text.push_str(code);
            rest = comment.split_once("*/").expect("comment").1;
        }
        text.push_str(rest);
        text.split('{')
            .skip(1)
            .map(|row| {
                let row = row.split_once('}').expect("row").0;
                row.split(',').map(|f| f.trim().to_string()).collect()
            })
            .collect()
    }

    fn printer_name(printer: Option<Printer>) -> &'static str {
        match printer {
            None => "NULL",
            Some(Printer::Lfbselect) => "lfbselect_print",
            Some(Printer::Redirect) => "redirect_print",
            Some(Printer::Asrtlv) => "asrtlv_print",
            Some(Printer::Asttlv) => "asttlv_print",
            Some(Printer::Recpdoptlv) => "recpdoptlv_print",
            Some(Printer::Genoptlv) => "genoptlv_print",
            Some(Printer::Invoptlv) => "invoptlv_print",
            Some(Printer::Prestlv) => "prestlv_print",
            Some(Printer::Pkeyitlv) => "pkeyitlv_print",
            Some(Printer::Fdatatlv) => "fdatatlv_print",
            Some(Printer::Sdatatlv) => "sdatatlv_print",
        }
    }

    fn text(field: &str) -> &str {
        field.trim_matches('"')
    }

    /// The field `i` of a table row.
    fn f(row: &[String], i: usize) -> &str {
        row.get(i).expect("field")
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-forces.c");
        let known = known_values(&source);
        let constants = module_constants(include_str!("print_forces.rs"));
        assert_eq!(constants.len(), 77);
        for (name, value) in constants {
            let c_name = match name {
                "FORCES_HDRL" => "ForCES_HDRL",
                "FORCES_ALNL" => "ForCES_ALNL",
                _ => name,
            };
            assert_eq!(known.get(c_name), Some(&value), "{name}");
        }
        let eval = |field: &str| c_eval(field, &known).unwrap_or_else(|| panic!("{field}"));
        for (name, value) in [
            ("TTLV_T1", TTLV_T1),
            ("TTLV_T2", TTLV_T2),
            ("F_OP_MAX", F_OP_MAX),
            ("ASSNS_OPS", ASSNS_OPS),
            ("CFG_OPS", CFG_OPS),
            ("CFG_ROPS", CFG_ROPS),
            ("CFG_QY", CFG_QY),
            ("CFG_QYR", CFG_QYR),
            ("CFG_EVN", CFG_EVN),
        ] {
            assert_eq!(eval(name), u64::from(value), "{name}");
        }
        assert_eq!(known.get("E_UNSPECIFIED_ERROR"), Some(&0xFF));
        let c_errs: Vec<_> = c_table(&source, "ForCES_errs")
            .into_iter()
            .map(|(v, s)| (eval(v), s))
            .collect();
        let errs: Vec<_> = FORCES_ERRS
            .iter()
            .map(|&(v, s)| (u64::from(v), s))
            .collect();
        assert_eq!(errs, c_errs);
        let tok_table = |name| -> Vec<(u64, &str)> {
            c_table(&source, name)
                .into_iter()
                .map(|(v, s)| (eval(v), s))
                .collect()
        };
        let widen = |t: &[(u32, &'static str)]| -> Vec<(u64, &'static str)> {
            t.iter().map(|&(v, s)| (u64::from(v), s)).collect()
        };
        assert_eq!(widen(FORCES_ACKS), tok_table("ForCES_ACKs"));
        assert_eq!(widen(FORCES_EMS), tok_table("ForCES_EMs"));
        assert_eq!(widen(FORCES_ATS), tok_table("ForCES_ATs"));
        assert_eq!(widen(FORCES_TPS), tok_table("ForCES_TPs"));
        assert_eq!(widen(FORCES_LFBS), tok_table("ForCES_LFBs"));
        assert_eq!(widen(FORCES_TLV_ERR), tok_table("ForCES_TLV_err"));
        let tlvs: Vec<_> = FORCES_TLV.iter().map(|&(v, s)| (u64::from(v), s)).collect();
        assert_eq!(tlvs, tok_table("ForCES_TLV"));

        let rows = c_rows(&source, "ForCES_msg[TOM_MAX_IND + 1] = {");
        assert_eq!(rows.len(), FORCES_MSG.len());
        for (row, th) in rows.iter().zip(&FORCES_MSG) {
            assert_eq!(eval(f(row, 0)), u64::from(th.v));
            assert_eq!(eval(f(row, 1)), u64::from(th.flags), "{}", th.s);
            assert_eq!(eval(f(row, 2)), u64::from(th.op_msk), "{}", th.s);
            assert_eq!(text(f(row, 3)), th.s);
            assert_eq!(f(row, 4), printer_name(th.print));
        }
        let rows = c_rows(&source, "OPTLV_msg[F_OP_MAX + 1] = {");
        assert_eq!(rows.len(), OPTLV_MSG.len());
        for (row, op) in rows.iter().zip(&OPTLV_MSG) {
            assert_eq!(eval(f(row, 1)), u64::from(op.op_msk), "{}", op.s);
            assert_eq!(text(f(row, 2)), op.s);
            assert_eq!(f(row, 3), printer_name(op.print));
        }
        let rows = c_rows(&source, "ForCES_pdata[PD_MAX_IND + 1] = {");
        assert_eq!(rows.len(), FORCES_PDATA.len());
        for (row, pd) in rows.iter().zip(&FORCES_PDATA) {
            assert_eq!(eval(f(row, 0)), u64::from(pd.v));
            assert_eq!(eval(f(row, 1)), 0);
            assert_eq!(eval(f(row, 2)), u64::from(pd.op_msk), "{}", pd.s);
            assert_eq!(text(f(row, 3)), pd.s);
            assert_eq!(f(row, 4), printer_name(pd.print));
        }
    }

    /// Runs a printer with the verbosity `vflag` and returns its text and
    /// result.
    fn run(vflag: u32, f: impl FnOnce(&mut Netdissect) -> Rc) -> (String, i32) {
        let mut out = Vec::new();
        let rc = {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.protocol = "forces";
            f(&mut ndo).expect("printed")
        };
        (String::from_utf8(out).expect("text"), rc)
    }

    fn sp(n: usize) -> String {
        " ".repeat(n)
    }

    /// A TLV with its data padded to 4 bytes.
    fn tlv(type_: u16, data: &[u8]) -> Vec<u8> {
        let len = u16::try_from(data.len() + 4).expect("length");
        let mut tlv = [type_.to_be_bytes(), len.to_be_bytes()].concat();
        tlv.extend(data);
        tlv.resize(tlv.len().next_multiple_of(4), 0);
        tlv
    }

    /// A message from the CE 0x40000001 to the FE 0x2.
    fn message(tom: u8, body: &[u8]) -> Vec<u8> {
        let words = u16::try_from((24 + body.len()) / 4).expect("length");
        let mut msg = vec![0x10, tom];
        msg.extend(words.to_be_bytes());
        msg.extend([0x40, 0, 0, 1, 0, 0, 0, 2]);
        msg.extend([0; 12]);
        msg.extend(body);
        msg
    }

    fn print_message(vflag: u32, data: &[u8], len: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            forces_print(&mut ndo, data, len).expect("printed");
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn indentation_is_limited_like_the_static_buffer() {
        assert_eq!(indent_pr(3, false), "   ");
        assert_eq!(indent_pr(3, true), "\n  ");
        assert_eq!(indent_pr(0, true), "\n");
        assert_eq!(indent_pr(300, false), sp(255));
        assert_eq!(indent_pr(300, true), format!("\n{}", sp(254)));
        assert_eq!(skip_nl("\n  "), "  ");
    }

    #[test]
    fn validity_checks_follow_the_original() {
        let toms: Vec<u8> = (0..=0x15).filter(|&t| tom_valid(t)).collect();
        assert_eq!(toms, [1, 2, 3, 4, 5, 6, 0xf, 0x11, 0x12, 0x13, 0x14]);
        assert_eq!(forces_node(0x3FFF_FFFF), "FE");
        assert_eq!(forces_node(0x4000_0000), "CE");
        assert_eq!(forces_node(0x8000_0000), "ForCESreserved");
        assert_eq!(forces_node(0xC000_0000), "AllMulticast");
        assert_eq!(forces_node(0xFFFF_FFF0), "ForCESreserved");
        assert_eq!(forces_node(0xFFFF_FFFD), "AllCEsBroadcast");
        let ttlvs = [0, 1, 2, 0x10, 0x12, 0x116, 0x117, 0x1000, 0x8000];
        let valid: Vec<bool> = ttlvs.iter().map(|&t| ttlv_valid(t)).collect();
        assert_eq!(
            valid,
            [false, true, false, true, false, true, false, true, false]
        );
        assert!(!op_valid(0, 0xFFFF));
        assert!(op_valid(F_OP_GET, CFG_QY));
        assert!(!op_valid(F_OP_SET, CFG_QY));
        assert!(!op_valid(15, 0xFFFF));
        assert!(op_valid(0x8000, 0));
        assert_eq!(tlv_valid(4, 3), INVALID_RLEN);
        assert_eq!(tlv_valid(3, 8), INVALID_STLN);
        assert_eq!(tlv_valid(9, 8), INVALID_LTLN);
        assert_eq!(tlv_valid(5, 6), INVALID_ALEN);
        assert_eq!(tlv_valid(5, 8), 0);
    }

    #[test]
    fn rejected_messages_are_dumped() {
        let mut bad_type = message(7, &[]);
        let dump = |first: &str| {
            format!(
                "\n\t[0x0000:  {first} 4000 0001 0000 0002 0000 0000\n\t[0x0010:  0000 0000 0000 0000\n\t]"
            )
        };
        assert_eq!(
            print_message(0, &bad_type, 24),
            format!("Invalid ForCES message type 7\n{}", dump("1007 0006"))
        );
        bad_type.splice(1..2, [0x0F]);
        assert_eq!(print_message(0, &bad_type, 24), "\n\tForCES HeartBeat ");
        bad_type.splice(3..4, [7]);
        assert_eq!(
            print_message(0, &bad_type, 24),
            format!(
                "\n\tForCES HeartBeat Illegal ForCES pkt len - min 24, total recvd 24, advertised 28 {}",
                dump("100f 0007")
            )
        );
        let config = message(3, &[]);
        assert_eq!(
            print_message(0, &config, 24),
            format!(
                "\n\tForCES Config \tTop level TLV Data missing!\n{}",
                dump("1003 0006")
            )
        );
        let bad_top = message(3, &tlv(2, &[0; 4]));
        assert_eq!(
            print_message(0, &bad_top, 32),
            "\n\tForCES Config \n\tInvalid ForCES Top TLV type=0x2\n\t[0x0000:  1003 0008 4000 0001 \
             0000 0002 0000 0000\n\t[0x0010:  0000 0000 0000 0000 0002 0008 0000 0000\n\t]"
        );
        assert_eq!(print_message(0, &[0x10, 0x0F], 2), " [|forces]");
    }

    #[test]
    fn teardown_reason_is_printed() {
        let teardown = message(2, &tlv(F_TLV_ASRT, &[0, 0, 0, 1]));
        let ib = sp(9);
        assert_eq!(
            print_message(3, &teardown, 32),
            format!(
                "\n\tForCES Association TearDown \n\tForCES Version 1 len 32B flags 0x00000000 \
                 \n\tSrcID 0x40000001(CE) DstID 0x2(FE) Correlator 0x0\n\tForCES flags:\
                 \n\t  NoACK(0x0), prio=0, EMReserved(0x0),\n\t  Standalone(0x0), \
                 StartofTransaction(0x0)\n\t  Extra flags: rsv(b5-7) 0x0 rsv(b13-31) 0x0\
                 \n\tASTreason TLV, length 8 (data length 4 Bytes)Teardown reason:\
                 \n{ib}Loss of Heartbeats(1)\n{ib}"
            )
        );
        let (text, rc) = run(3, |ndo| asttlv_print(ndo, &[0, 0, 0, 9], 9, 9));
        assert_eq!(
            (text.as_str(), rc),
            ("illegal ASTresult-TLV: 5 bytes!\n", -1)
        );
        let (text, rc) = run(3, |ndo| asttlv_print(ndo, &[0, 0, 1, 0], 8, 9));
        assert_eq!(
            (text.as_str(), rc),
            ("illegal ASTresult result code: 256!\n", -1)
        );
    }

    #[test]
    fn association_result_is_printed() {
        let (text, rc) = run(3, |ndo| asrtlv_print(ndo, &[0, 0, 0, 2], 8, 9));
        assert_eq!(rc, 0);
        assert_eq!(text, format!("\n{0}permission denied (2)\n{0}", sp(9)));
        let (text, rc) = run(3, |ndo| asrtlv_print(ndo, &[0, 0, 0, 4], 8, 9));
        assert_eq!(
            (text.as_str(), rc),
            ("illegal ASRresult result code: 4!\n", -1)
        );
    }

    #[test]
    fn redirect_prints_metadata_and_data() {
        let mut ilv = [7u32.to_be_bytes(), 12u32.to_be_bytes()].concat();
        ilv.extend([1, 2, 3, 4]);
        let data = [tlv(F_TLV_METD, &ilv), tlv(F_TLV_REDD, &[0xaa, 0xbb])].concat();
        let (text, rc) = run(3, |ndo| redirect_print(ndo, &data, 28, 9));
        assert_eq!(rc, 0);
        assert_eq!(
            text,
            format!(
                "\n{} METADATA length 12\n{}MetaID 0x7 length 12\n\t\t[0x0000:  0102 0304 ]\n\
                 \n{} Redirect Data length 2\n\t\t[\n\t\t0x0000:  aabb\n\t\t]",
                sp(10),
                sp(11),
                sp(10)
            )
        );
        let (text, rc) = run(3, |ndo| redirect_print(ndo, &[0; 8], 12, 9));
        assert_eq!(rc, -1);
        assert_eq!(text, "\n\t\ttruncated Redirect TLV: 0 bytes missing! ");
        let data = [tlv(0x999, &[0; 4]), vec![0, 1, 0, 32]].concat();
        let (text, rc) = run(3, |ndo| redirect_print(ndo, &data, 16, 9));
        assert_eq!(rc, -1);
        assert_eq!(
            text,
            "Unknown REDIRECT TLV 0x999 len 8\nBad Redirect data\n\
             \n\t\tMessy Redirect TLV header, type (0x1)\n\t\texcess of 4294967268 Bytes "
        );
    }

    /// A path data header with its flags and IDs.
    fn path(flags: u16, ids: &[u32]) -> Vec<u8> {
        let count = u16::try_from(ids.len()).expect("count");
        let mut p = [flags.to_be_bytes(), count.to_be_bytes()].concat();
        for id in ids {
            p.extend(id.to_be_bytes());
        }
        p
    }

    fn pdata(data: &[u8], len: usize, op_msk: u16) -> (String, i32) {
        let len = u32::try_from(len).expect("length");
        run(3, |ndo| pdata_print(ndo, data, len, op_msk, 2))
    }

    #[test]
    fn path_data_prints_append_ids_and_full_data() {
        let data = [path(F_TABAPPEND, &[5, 6]), tlv(F_TLV_FULD, &[0xab, 0xcd])].concat();
        let (text, rc) = pdata(&data, data.len(), B_FULLD);
        assert_eq!(rc, 0);
        assert_eq!(
            text,
            "\n  Pathdata: Flags 0x4 ID count 2\n  TABLE APPEND\n  ID#01: 5\n  ID#02: 6\
             \n    FULLDATA TLV (Length 6 DataLen 2 pad 2 Bytes)\n     [\
             \n     0x0000:  abcd 0000\n     ]"
        );
    }

    #[test]
    fn path_data_prints_a_range_and_a_result() {
        let range = [[0; 4], 3u32.to_be_bytes(), 9u32.to_be_bytes()].concat();
        let data = [
            path(F_SELTABRANGE, &[1]),
            range,
            tlv(F_TLV_REST, &[3, 0, 0, 0]),
        ]
        .concat();
        let (text, rc) = pdata(&data, data.len(), B_RESTV);
        assert_eq!(rc, 0);
        assert_eq!(
            text,
            "\n  Pathdata: Flags 0x2 ID count 1\n  ID#01: 1\n  Table range: [3,9]\
             \n    RESULT TLV (Length 8 DataLen 4 Bytes)\n      Result: VERSION MISMATCH (code 0x3)\n"
        );
    }

    #[test]
    fn path_data_skips_a_key_and_prints_sparse_data() {
        let mut ilv = [0x21u32.to_be_bytes(), 12u32.to_be_bytes()].concat();
        ilv.extend([1, 2, 3, 4]);
        let key = [vec![0; 4], tlv(0x111, &[9; 4])].concat();
        let data = [path(F_SELKEY, &[]), key, tlv(F_TLV_SPAD, &ilv)].concat();
        let (text, rc) = pdata(&data, data.len(), B_SPARD);
        assert_eq!(rc, 0);
        assert_eq!(
            text,
            "\n  Pathdata: Flags 0x1 ID count 0\n    SPARSEDATA TLV (Length 16 DataLen 12 Bytes)\
             \nBased on flags expected KEYINFO TLV!\n\n     ILV: type 21 length 12\
             \n\t\t[0x0000:  0102 0304"
        );
    }

    #[test]
    fn key_info_dumps_past_the_key_like_the_original() {
        // The original reads the data of the key TLV as a FULLDATA TLV and
        // dumps 4 bytes after the key TLV.
        let inner = tlv(F_TLV_FULD, &[0xde, 0xad, 0xbe, 0xef]);
        let kdtlv = tlv(5, inner.get(..8).expect("inner"));
        let keyinfo = tlv(F_TLV_KEYI, &[[0, 0, 0, 0x77].as_slice(), &kdtlv].concat());
        let data = [path(0, &[]), keyinfo, vec![0x11, 0x22, 0x33, 0x44]].concat();
        let (text, rc) = pdata(&data, 24, B_FULLD);
        assert_eq!(rc, 0);
        assert_eq!(
            text,
            "\n  Pathdata: Flags 0x0 ID count 0\n    KEYINFO TLV (Length 20 DataLen 16 Bytes)\
             \nIllegal DATA encoding for type 0x111 programmed 0 got 1\n    Keyinfo: Key 0x77\
             \n     [\n     0x0000:  dead beef 1122 3344\n     ]"
        );
    }

    #[test]
    fn bad_path_data_is_reported() {
        let head = "\n  Pathdata: Flags 0x0 ID count 3\n";
        let data = path(0, &[9]);
        let data = [
            data.get(..2).expect("flags"),
            &[0, 3],
            data.get(4..).expect("id"),
        ]
        .concat();
        assert_eq!(
            pdata(&data, 8, 0),
            (
                format!(
                    "{head}\t\t\ttruncated IDs expected 12B got 4B\n\t\t\tID Data[0x0000:  0000 0009]\n"
                ),
                -1
            )
        );
        let data = path(F_SELKEY | F_SELTABRANGE, &[]);
        assert_eq!(
            pdata(&data, 4, 0),
            (
                "\n  Pathdata: Flags 0x3 ID count 0\n\t\t\tIllegal to have both Table ranges and keys\n"
                    .to_string(),
                -1
            )
        );
        // pdata_print returns 0 when pdatacnt_print fails, as in the original.
        let data = [path(0, &[]), tlv(0x200, &[])].concat();
        assert_eq!(
            pdata(&data, 8, 0),
            (
                "\n  Pathdata: Flags 0x0 ID count 0\nInvalid path data content type 0x200 len 4\
                 \nBad Data val\n\t  [0x0000:  0200 0004]\n"
                    .to_string(),
                0
            )
        );
        let data = [path(0, &[]), vec![2, 0, 0, 0]].concat();
        assert_eq!(
            pdata(&data, 8, 0),
            (
                "\n  Pathdata: Flags 0x0 ID count 0\nxLV too short Outstanding bytes 4 for TLV \
                 type 0x200 TLV len 0\n\n\t\tMessy PATHDATA TLV header, type (0x200)\
                 \n\t\texcess of 4 Bytes "
                    .to_string(),
                -1
            )
        );
        assert_eq!(pdata(&[0, 0], 4, 0), (" [|forces]".to_string(), -1));
    }

    #[test]
    fn lfb_selector_reports_bad_operations() {
        let ops = [
            tlv(F_OP_COMMIT, &[]),
            tlv(F_OP_GET, &[0xaa, 0xbb, 0xcc, 0xdd]),
        ]
        .concat();
        let data = [[0, 0, 0, 1, 0, 0, 0, 2].as_slice(), &ops].concat();
        let (text, rc) = run(3, |ndo| lfbselect_print(ndo, &data, 24, CFG_QY, 9));
        assert_eq!(rc, 0);
        let ib = sp(9);
        assert_eq!(
            text,
            format!(
                "\n{ib}FEObj LFB(Classid 1) instance 2\n\t\tINValid oper-TLV type 0xc length 4 \
                 for this ForCES message\n{ib}Data[\n{ib}0x0000:  000c 0004 0007 0008 aabb ccdd\
                 \n{ib}]\n{}Oper TLV  Get(0x7) length 8\n\t\tOper TLV  Get(0x7) length 8\
                 \n\t\tTruncated data size 4 minimum required 8\n{ib}Data[\n{ib}0x0000:  aabb ccdd\
                 \n{ib}]\n",
                sp(10)
            )
        );
        // An unknown class above 0x7fffffff has a negative number.
        let data = [[0xff, 0, 0, 1, 0, 0, 0, 2].as_slice(), &ops].concat();
        let (text, _) = run(3, |ndo| lfbselect_print(ndo, &data, 24, CFG_QY, 9));
        assert!(text.starts_with(&format!("\n{ib}#-16777215(Classid ff000001) instance 2\n")));
        let (text, rc) = run(3, |ndo| lfbselect_print(ndo, &[], 16, CFG_QY, 9));
        assert_eq!(rc, -1);
        assert_eq!(text, "\n\t\ttruncated lfb selector: 0 bytes missing! ");
    }

    #[test]
    fn rcommit_prints_its_path_data() {
        let otlv = tlv(F_OP_RCOMMIT, &tlv(F_TLV_PDAT, &path(0, &[7])));
        let (text, rc) = run(3, |ndo| otlv_print(ndo, &otlv, 10));
        assert_eq!(rc, 0);
        assert_eq!(
            text,
            format!(
                "{}Oper TLV  RCommit(0xd) length 16\ngenoptlvprint - PATH-DATA TLV TLV type 0x110 \
                 len 12\n{}PATH-DATA TLV, length 12 (data length 8 Bytes)\n{}Pathdata: Flags 0x0 \
                 ID count 1\n{}ID#01: 7\n",
                sp(10),
                sp(11),
                sp(12),
                sp(12)
            )
        );
    }
}
