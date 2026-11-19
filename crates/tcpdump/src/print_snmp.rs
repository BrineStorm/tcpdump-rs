// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996, 1997
//     John Robert LoVerso. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
// IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
// NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//
// This implementation has been influenced by the CMU SNMP release,
// by Steve Waldbusser.  However, this shares no code with that system.
// Additional ASN.1 insight gained from Marshall T. Rose's _The_Open_Book_.
// Earlier forms of this implementation were derived and/or inspired by an
// awk script originally written by C. Philip Wood of LANL (but later
// heavily modified by John Robert LoVerso).  The copyright notice for
// that work is preserved below, even though it may not rightly apply
// to this file.
//
// Support for SNMPv2c/SNMPv3 and the ability to link the module against
// the libsmi was added by J. Schoenwaelder, Copyright (c) 1999.
//
// This started out as a very simple program, but the incremental decoding
// (into the BE structure) complicated things.
//
// #			Los Alamos National Laboratory
// #
// #	Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996, 1997
// #	This software was produced under a U.S. Government contract
// #	(W-7405-ENG-36) by Los Alamos National Laboratory, which is
// #	operated by the	University of California for the U.S. Department
// #	of Energy.  The U.S. Government is licensed to use, reproduce,
// #	and distribute this software.  Permission is granted to the
// #	public to copy and use this software without charge, provided
// #	that this Notice and any statement of authorship are reproduced
// #	on all copies.  Neither the Government nor the University makes
// #	any warranty, express or implied, or assumes any liability or
// #	responsibility for the use of this software.
// #	@(#)snmp.awk.x	1.1 (LANL) 1/15/90
//! The Simple Network Management Protocol, versions 1, 2c and 3, with
//! its own decoder of ASN.1 BER. print-snmp.c, without libsmi.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_u8, tcheck_len};
use crate::mib::{ENTERPRISES, EXPERIMENTAL, MIB, MIBROOT, NIL, OBJECTS, SNMP_MODULES};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{nd_ascii_isprint, nd_print_trunc, nd_printn};

// The universal tags.
const INTEGER: u8 = 2;
const STRING: u8 = 4;
const ASN_NULL: u8 = 5;
const OBJECTID: u8 = 6;
const SEQUENCE: u8 = 16;

const UNIVERSAL_IDS: &[&str] = &[
    "U-0",
    "Boolean",
    "Integer",
    "Bitstring",
    "String",
    "Null",
    "ObjID",
    "ObjectDes",
    "U-8",
    "U-9",
    "U-10",
    "U-11",
    "U-12",
    "U-13",
    "U-14",
    "U-15",
    "Sequence",
    "Set",
];

// The application tags.
const IPADDR: u8 = 0;
const COUNTER: u8 = 1;
const GAUGE: u8 = 2;
const TIMETICKS: u8 = 3;
const COUNTER64: u8 = 6;

const APPLICATION_IDS: &[&str] = &[
    "IpAddress",
    "Counter",
    "Gauge",
    "TimeTicks",
    "Opaque",
    "C-5",
    "Counter64",
];

// The context tags, which are the PDU types.
const GETREQ: u8 = 0;
const GETNEXTREQ: u8 = 1;
const GETRESP: u8 = 2;
const SETREQ: u8 = 3;
const TRAP: u8 = 4;
const GETBULKREQ: u8 = 5;
const INFORMREQ: u8 = 6;
const V2TRAP: u8 = 7;
const REPORT: u8 = 8;

const CONTEXT_IDS: &[&str] = &[
    "GetRequest",
    "GetNextRequest",
    "GetResponse",
    "SetRequest",
    "Trap",
    "GetBulk",
    "Inform",
    "V2Trap",
    "Report",
];

// The exceptions of SNMPv2, context tags of primitive values.
const NOSUCHOBJECT: u8 = 0;
const NOSUCHINSTANCE: u8 = 1;
const ENDOFMIBVIEW: u8 = 2;

const EXCEPTIONS_IDS: &[&str] = &["noSuchObject", "noSuchInstance", "endOfMibView"];

const PRIVATE_IDS: &[&str] = &["P-0"];

const ERROR_STATUS: &[&str] = &[
    "noError",
    "tooBig",
    "noSuchName",
    "badValue",
    "readOnly",
    "genErr",
    "noAccess",
    "wrongType",
    "wrongLength",
    "wrongEncoding",
    "wrongValue",
    "noCreation",
    "inconsistentValue",
    "resourceUnavailable",
    "commitFailed",
    "undoFailed",
    "authorizationError",
    "notWritable",
    "inconsistentName",
];

const GT_ENTERPRISE: i32 = 6;

const GENERIC_TRAP: &[&str] = &[
    "coldStart",
    "warmStart",
    "linkDown",
    "linkUp",
    "authenticationFailure",
    "egpNeighborLoss",
    "enterpriseSpecific",
];

// The classes of tags.
const UNIVERSAL: u8 = 0;
const APPLICATION: u8 = 1;
const CONTEXT: u8 = 2;
const EXCEPTIONS: u8 = 4;

/// The classes with their tags. The macro defineCLASS of the original
/// puts the letter x in place of each name, and the original prints it.
const CLASS: &[(&str, &[&str])] = &[
    ("x", UNIVERSAL_IDS),
    ("x", APPLICATION_IDS),
    ("x", CONTEXT_IDS),
    ("x", PRIVATE_IDS),
    ("x", EXCEPTIONS_IDS),
];

const PRIMITIVE: u8 = 0;
const CONSTRUCTED: u8 = 1;

const FORM: &[&str] = &["Primitive", "Constructed"];

// The kinds of decoded objects. print-snmp.c, struct be.
const BE_ANY: u8 = 255;
const BE_NULL: u8 = 1;
const BE_OCTET: u8 = 2;
const BE_OID: u8 = 3;
const BE_INT: u8 = 4;
const BE_UNS: u8 = 5;
const BE_STR: u8 = 6;
const BE_SEQ: u8 = 7;
const BE_INETADDR: u8 = 8;
const BE_PDU: u8 = 9;
const BE_UNS64: u8 = 10;
const BE_NOSUCHOBJECT: u8 = 128;
const BE_NOSUCHINST: u8 = 129;
const BE_ENDOFMIBVIEW: u8 = 130;

const SNMP_VERSION_1: i32 = 0;
const SNMP_VERSION_2: i32 = 1;
const SNMP_VERSION_3: i32 = 3;

const SNMP_VERSION: &[&str] = &["SNMPv1", "SNMPv2c", "SNMPv2u", "SNMPv3"];

// The constants of the decoder.
const OIDMUX: u32 = 40;
const ASNLEN_INETADDR: u32 = 4;
const ASN_SHIFT7: u32 = 7;
const ASN_SHIFT8: u32 = 8;
const ASN_BIT8: u8 = 0x80;
const ASN_LONGLEN: u8 = 0x80;
const ASN_ID_BITS: u8 = 0x1f;
const ASN_FORM_BITS: u8 = 0x20;
const ASN_FORM_SHIFT: u8 = 5;
const ASN_CLASS_BITS: u8 = 0xc0;
const ASN_CLASS_SHIFT: u8 = 6;
const ASN_ID_EXT: u8 = 0x1f;

/// The prefixes that stand for common starts of object identifiers when
/// names are on, with the object of the last sub-id and the encoded start.
/// print-snmp.c, obj_abrev_list.
const OBJ_ABREV_LIST: &[(&str, u16, &[u8])] = &[
    ("", MIB, &[43, 6, 1, 2, 1]),
    ("E:", ENTERPRISES, &[43, 6, 1, 4, 1]),
    ("X:", EXPERIMENTAL, &[43, 6, 1, 3]),
    ("S:", SNMP_MODULES, &[43, 6, 1, 6, 3]),
];

/// A decoded object. The original keeps the values in a union, here each
/// kind has its field. print-snmp.c, struct be.
#[derive(Debug, Clone, Copy)]
struct Be {
    asnlen: u32,
    /// The offset of the contents in the data of the message.
    raw: usize,
    integer: i32,
    uns: u32,
    uns64: u64,
    id: u8,
    form: u8,
    class: u8,
    kind: u8,
}

impl Be {
    fn new() -> Self {
        Be {
            asnlen: 0,
            raw: 0,
            integer: 0,
            uns: 0,
            uns64: 0,
            id: 0,
            form: 0,
            class: 0,
            kind: BE_ANY,
        }
    }
}

/// The name of tag `id` of `class`. The callers have checked both.
fn class_id(class: u8, id: u8) -> &'static str {
    CLASS
        .get(usize::from(class))
        .and_then(|(_, ids)| ids.get(usize::from(id)))
        .copied()
        .unwrap_or_default()
}

/// The name of class `class`.
fn class_name(class: u8) -> &'static str {
    CLASS
        .get(usize::from(class))
        .map(|c| c.0)
        .unwrap_or_default()
}

/// Decodes the object at `p` in `data`, with `len` bytes left in the
/// message. Returns the length of the object with its header, or `None`
/// where the original returns -1 after a message.
/// print-snmp.c, asn1_parse.
fn asn1_parse(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    len: u32,
    elem: &mut Be,
) -> Result<Option<u32>, Stop> {
    elem.asnlen = 0;
    elem.kind = BE_ANY;
    if len < 1 {
        nd_print!(ndo, "[nothing to parse]")?;
        return Ok(None);
    }
    let mut p = p;
    let mut len = len;

    let first = get_u8(data, p)?;
    let mut id = first & ASN_ID_BITS;
    let form = (first & ASN_FORM_BITS) >> ASN_FORM_SHIFT;
    let class = (first & ASN_CLASS_BITS) >> ASN_CLASS_SHIFT;
    elem.form = form;
    elem.class = class;
    elem.id = id;
    p += 1;
    len -= 1;
    let mut hdr: u32 = 1;
    if id == ASN_ID_EXT {
        // The tag follows in groups of 7 bits. The original keeps it in
        // an unsigned char, so only the last 8 bits stay.
        id = 0;
        while get_u8(data, p)? & ASN_BIT8 != 0 {
            if len < 1 {
                nd_print!(ndo, "[Xtagfield?]")?;
                return Ok(None);
            }
            id = (id << 7) | (get_u8(data, p)? & !ASN_BIT8);
            len -= 1;
            hdr += 1;
            p += 1;
        }
        if len < 1 {
            nd_print!(ndo, "[Xtagfield?]")?;
            return Ok(None);
        }
        id = (id << 7) | get_u8(data, p)?;
        elem.id = id;
        len -= 1;
        hdr += 1;
        p += 1;
    }
    if len < 1 {
        nd_print!(ndo, "[no asnlen]")?;
        return Ok(None);
    }
    elem.asnlen = u32::from(get_u8(data, p)?);
    p += 1;
    len -= 1;
    hdr += 1;
    if elem.asnlen & u32::from(ASN_BIT8) != 0 {
        let mut noct = elem.asnlen % u32::from(ASN_BIT8);
        elem.asnlen = 0;
        if len < noct {
            // The original prints both as signed numbers.
            return nd_print!(ndo, "[asnlen? {}<{}]", len as i32, noct as i32).map(|()| None);
        }
        if tcheck_len(data, p, noct as usize).is_err() {
            return nd_print_trunc(ndo).map(|()| None);
        }
        while noct != 0 {
            elem.asnlen = (elem.asnlen << ASN_SHIFT8) | u32::from(get_u8(data, p)?);
            p += 1;
            len -= 1;
            hdr += 1;
            noct -= 1;
        }
    }
    if len < elem.asnlen {
        return nd_print!(ndo, "[len{}<asnlen{}]", len as i32, elem.asnlen).map(|()| None);
    }
    // The form has one bit and the class two, so these checks of the
    // original never fail.
    let Some(form_name) = FORM.get(usize::from(form)) else {
        return nd_print!(ndo, "[form?{form}]").map(|()| None);
    };
    let form_letter = form_name.chars().next().unwrap_or_default();
    let Some((_, ids)) = CLASS.get(usize::from(class)) else {
        return nd_print!(ndo, "[class?{form_letter}/{class}]").map(|()| None);
    };
    if usize::from(id) >= ids.len() {
        return nd_print!(ndo, "[id?{form_letter}/{}/{id}]", class_name(class)).map(|()| None);
    }
    if tcheck_len(data, p, elem.asnlen as usize).is_err() {
        return nd_print_trunc(ndo).map(|()| None);
    }

    elem.raw = p;
    match (form, class) {
        (PRIMITIVE, UNIVERSAL) => match id {
            STRING => elem.kind = BE_STR,
            INTEGER => {
                elem.kind = BE_INT;
                if elem.asnlen == 0 {
                    return nd_print!(ndo, "[asnlen=0]").map(|()| None);
                }
                let mut value: u32 = 0;
                if get_u8(data, p)? & ASN_BIT8 != 0 {
                    // A negative number.
                    value = u32::MAX;
                }
                for i in 0..elem.asnlen as usize {
                    value = (value << ASN_SHIFT8) | u32::from(get_u8(data, p + i)?);
                }
                elem.integer = value as i32;
            }
            OBJECTID => elem.kind = BE_OID,
            ASN_NULL => elem.kind = BE_NULL,
            _ => {
                elem.kind = BE_OCTET;
                nd_print!(ndo, "[P/U/{}]", class_id(class, id))?;
            }
        },
        (PRIMITIVE, APPLICATION) => match id {
            IPADDR => elem.kind = BE_INETADDR,
            COUNTER | GAUGE | TIMETICKS => {
                elem.kind = BE_UNS;
                let mut value: u32 = 0;
                for i in 0..elem.asnlen as usize {
                    value = (value << 8) | u32::from(get_u8(data, p + i)?);
                }
                elem.uns = value;
            }
            COUNTER64 => {
                elem.kind = BE_UNS64;
                let mut value: u64 = 0;
                for i in 0..elem.asnlen as usize {
                    value = (value << 8) | u64::from(get_u8(data, p + i)?);
                }
                elem.uns64 = value;
            }
            _ => {
                elem.kind = BE_OCTET;
                nd_print!(ndo, "[P/A/{}]", class_id(class, id))?;
            }
        },
        (PRIMITIVE, CONTEXT) => match id {
            NOSUCHOBJECT => elem.kind = BE_NOSUCHOBJECT,
            NOSUCHINSTANCE => elem.kind = BE_NOSUCHINST,
            ENDOFMIBVIEW => elem.kind = BE_ENDOFMIBVIEW,
            // The other tags keep the kind BE_ANY.
            _ => {}
        },
        (PRIMITIVE, _) => {
            nd_print!(ndo, "[P/{}/{}]", class_name(class), class_id(class, id))?;
            elem.kind = BE_OCTET;
        }
        (CONSTRUCTED, UNIVERSAL) => {
            if id == SEQUENCE {
                elem.kind = BE_SEQ;
            } else {
                elem.kind = BE_OCTET;
                nd_print!(ndo, "C/U/{}", class_id(class, id))?;
            }
        }
        (CONSTRUCTED, CONTEXT) => elem.kind = BE_PDU,
        _ => {
            elem.kind = BE_OCTET;
            nd_print!(ndo, "C/{}/{}", class_name(class), class_id(class, id))?;
        }
    }
    Ok(Some(elem.asnlen + hdr))
}

/// Prints the contents of `elem` as bytes in hexadecimal. Returns false
/// where the original returns -1. print-snmp.c, asn1_print_octets.
fn asn1_print_octets(ndo: &mut Netdissect, data: &[u8], elem: &Be) -> Result<bool, Stop> {
    if tcheck_len(data, elem.raw, elem.asnlen as usize).is_err() {
        return nd_print_trunc(ndo).map(|()| false);
    }
    for i in 0..elem.asnlen as usize {
        nd_print!(ndo, "_{:02x}", get_u8(data, elem.raw + i)?)?;
    }
    Ok(true)
}

/// Prints the string of `elem` in quotes, or in hexadecimal when it has
/// a byte that does not print. print-snmp.c, asn1_print_string.
fn asn1_print_string(ndo: &mut Netdissect, data: &[u8], elem: &Be) -> Result<bool, Stop> {
    let p = elem.raw;
    let asnlen = elem.asnlen as usize;
    if tcheck_len(data, p, asnlen).is_err() {
        return nd_print_trunc(ndo).map(|()| false);
    }
    let mut printable = true;
    for i in 0..asnlen {
        if !nd_ascii_isprint(get_u8(data, p + i)?) {
            printable = false;
            break;
        }
    }
    if printable {
        nd_print!(ndo, "\"")?;
        if !nd_printn(ndo, data, p, elem.asnlen)? {
            nd_print!(ndo, "\"")?;
            return nd_print_trunc(ndo).map(|()| false);
        }
        nd_print!(ndo, "\"")?;
    } else {
        for i in 0..asnlen {
            let separator = if i == 0 { "" } else { "_" };
            nd_print!(ndo, "{separator}{:02x}", get_u8(data, p + i)?)?;
        }
    }
    Ok(true)
}

/// Prints sub-id `o` of an object identifier, by name when the walk
/// through the MIB at `objp` finds it. print-snmp.c, OBJ_PRINT.
fn obj_print(
    ndo: &mut Netdissect,
    objp: &mut Option<u16>,
    o: u32,
    suppressdot: bool,
) -> PrintResult {
    let dot = if suppressdot { "" } else { "." };
    let mut found = None;
    let mut next = *objp;
    while let Some(index) = next {
        let Some(&(desc, oid, child, sibling)) = OBJECTS.get(usize::from(index)) else {
            break;
        };
        if o == u32::from(oid) {
            found = Some((desc, child));
            break;
        }
        next = (sibling != NIL).then_some(sibling);
    }
    match found {
        Some((desc, child)) => {
            *objp = (child != NIL).then_some(child);
            nd_print!(ndo, "{dot}{desc}")
        }
        None => {
            *objp = None;
            nd_print!(ndo, "{dot}{o}")
        }
    }
}

/// Prints an object identifier. print-snmp.c, asn1_print, case BE_OID.
fn oid_print(ndo: &mut Netdissect, data: &[u8], elem: &Be) -> PrintResult {
    let mut first: i32 = -1;
    let mut o: u32 = 0;
    let mut p = elem.raw;
    let mut i = elem.asnlen as usize;
    // The original keeps the place in the MIB in a static variable, and
    // sets it before the first sub-id is printed by name.
    let mut objp: Option<u16> = None;
    if ndo.nflag == 0 && elem.asnlen > 2 {
        for &(prefix, node, oid) in OBJ_ABREV_LIST {
            if i < oid.len() {
                continue;
            }
            let Some(start) = data.get(p..p + oid.len()) else {
                continue;
            };
            if start == oid {
                objp = OBJECTS
                    .get(usize::from(node))
                    .map(|object| object.2)
                    .filter(|&child| child != NIL);
                i -= oid.len();
                p += oid.len();
                nd_print!(ndo, "{prefix}")?;
                first = 1;
                break;
            }
        }
    }
    while i != 0 {
        let byte = get_u8(data, p)?;
        p += 1;
        i -= 1;
        o = (o << ASN_SHIFT7) | u32::from(byte & !ASN_BIT8);
        if byte & ASN_LONGLEN != 0 {
            continue;
        }
        // The first sub-id has the first two items as 40 times the first
        // plus the second. X.690, clause 8.19.
        if first < 0 {
            if ndo.nflag == 0 {
                objp = Some(MIBROOT);
            }
            first = 0;
            let s = (o / OIDMUX).min(2);
            obj_print(ndo, &mut objp, s, false)?;
            o -= s * OIDMUX;
        }
        obj_print(ndo, &mut objp, o, first != 0)?;
        first = (first - 1).max(0);
        o = 0;
    }
    Ok(())
}

/// Prints a decoded object. Returns false where the original returns -1.
/// print-snmp.c, asn1_print.
fn asn1_print(ndo: &mut Netdissect, data: &[u8], elem: &Be) -> Result<bool, Stop> {
    match elem.kind {
        BE_OCTET => return asn1_print_octets(ndo, data, elem),
        BE_NULL => {}
        BE_OID => oid_print(ndo, data, elem)?,
        BE_INT => nd_print!(ndo, "{}", elem.integer)?,
        BE_UNS => nd_print!(ndo, "{}", elem.uns)?,
        BE_UNS64 => nd_print!(ndo, "{}", elem.uns64)?,
        BE_STR => return asn1_print_string(ndo, data, elem),
        BE_SEQ => nd_print!(ndo, "Seq({})", elem.asnlen)?,
        BE_INETADDR => {
            if elem.asnlen != ASNLEN_INETADDR {
                nd_print!(ndo, "[inetaddr len!={ASNLEN_INETADDR}]")?;
            }
            if tcheck_len(data, elem.raw, elem.asnlen as usize).is_err() {
                return nd_print_trunc(ndo).map(|()| false);
            }
            for i in 0..elem.asnlen as usize {
                let dot = if i == 0 { "" } else { "." };
                nd_print!(ndo, "{dot}{}", get_u8(data, elem.raw + i)?)?;
            }
        }
        BE_NOSUCHOBJECT | BE_NOSUCHINST | BE_ENDOFMIBVIEW => {
            nd_print!(ndo, "[{}]", class_id(EXCEPTIONS, elem.id))?;
        }
        BE_PDU => nd_print!(ndo, "{}({})", class_id(CONTEXT, elem.id), elem.asnlen)?,
        BE_ANY => nd_print!(ndo, "[BE_ANY!?]")?,
        _ => nd_print!(ndo, "[be!?]")?,
    }
    Ok(true)
}

/// Decodes the object at `np` and checks that it is of `kind`. When it is
/// another kind, prints `message` and the object as the original does.
/// Returns the length of the object, or `None` where the original
/// returns.
fn parse_as(
    ndo: &mut Netdissect,
    data: &[u8],
    np: usize,
    length: u32,
    elem: &mut Be,
    kind: u8,
    message: &str,
) -> Result<Option<u32>, Stop> {
    let Some(count) = asn1_parse(ndo, data, np, length, elem)? else {
        return Ok(None);
    };
    if elem.kind != kind {
        nd_print!(ndo, "{message}")?;
        asn1_print(ndo, data, elem)?;
        return Ok(None);
    }
    Ok(Some(count))
}

/// The PDU types that read values and so have none in their bindings.
fn read_class(pduid: u8) -> bool {
    matches!(pduid, GETREQ | GETNEXTREQ | GETBULKREQ)
}

/// The PDU types whose error fields have to be zero.
fn zero_errors(pduid: u8) -> bool {
    matches!(
        pduid,
        GETREQ | GETNEXTREQ | SETREQ | INFORMREQ | V2TRAP | REPORT
    )
}

/// print-snmp.c, DECODE_ErrorStatus.
fn decode_error_status(e: i32) -> String {
    match usize::try_from(e).ok().and_then(|e| ERROR_STATUS.get(e)) {
        Some(name) => (*name).to_string(),
        None => format!("err={}", e as u32),
    }
}

/// print-snmp.c, DECODE_GenericTrap.
fn decode_generic_trap(t: i32) -> String {
    match usize::try_from(t).ok().and_then(|t| GENERIC_TRAP.get(t)) {
        Some(name) => (*name).to_string(),
        None => format!("gt={t}"),
    }
}

/// Prints the variable bindings. print-snmp.c, varbind_print.
fn varbind_print(
    ndo: &mut Netdissect,
    data: &[u8],
    pduid: u8,
    np: usize,
    length: u32,
) -> PrintResult {
    let mut elem = Be::new();
    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_SEQ,
        "[!SEQ of varbind]",
    )?
    else {
        return Ok(());
    };
    if count < length {
        nd_print!(
            ndo,
            "[{} extra after SEQ of varbind]",
            (length - count) as i32
        )?;
    }
    let mut length = elem.asnlen;
    let mut np = elem.raw;
    while length != 0 {
        nd_print!(ndo, " ")?;
        let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_SEQ, "[!varbind]")? else {
            return Ok(());
        };
        let vbend = np + count as usize;
        let vblength = length - count;
        length = elem.asnlen;
        np = elem.raw;

        // The name of the object.
        let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_OID, "[objName!=OID]")?
        else {
            return Ok(());
        };
        let mut status = asn1_print(ndo, data, &elem)?;
        if !status {
            return Ok(());
        }
        length -= count;
        np += count as usize;

        if !read_class(pduid) {
            nd_print!(ndo, "=")?;
        }

        // The value, of any type.
        if asn1_parse(ndo, data, np, length, &mut elem)?.is_none() {
            return Ok(());
        }
        if read_class(pduid) {
            if elem.kind != BE_NULL {
                nd_print!(ndo, "[objVal!=NULL]")?;
                if !asn1_print(ndo, data, &elem)? {
                    return Ok(());
                }
            }
        } else {
            if elem.kind != BE_NULL {
                status = asn1_print(ndo, data, &elem)?;
            }
            if !status {
                return Ok(());
            }
        }
        length = vblength;
        np = vbend;
    }
    Ok(())
}

/// Prints the PDUs other than the trap of SNMPv1.
/// print-snmp.c, snmppdu_print.
fn snmppdu_print(
    ndo: &mut Netdissect,
    data: &[u8],
    pduid: u8,
    np: usize,
    length: u32,
) -> PrintResult {
    let mut elem = Be::new();
    let mut np = np;
    let mut length = length;

    let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_INT, "[reqId!=INT]")? else {
        return Ok(());
    };
    if ndo.vflag != 0 {
        nd_print!(ndo, "R={} ", elem.integer)?;
    }
    length -= count;
    np += count as usize;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INT,
        "[errorStatus!=INT]",
    )?
    else {
        return Ok(());
    };
    let mut error_status = 0;
    if zero_errors(pduid) && elem.integer != 0 {
        nd_print!(
            ndo,
            "[errorStatus({})!=0]",
            decode_error_status(elem.integer)
        )?;
    } else if pduid == GETBULKREQ {
        nd_print!(ndo, " N={}", elem.integer)?;
    } else if elem.integer != 0 {
        nd_print!(ndo, " {}", decode_error_status(elem.integer))?;
        error_status = elem.integer;
    }
    length -= count;
    np += count as usize;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INT,
        "[errorIndex!=INT]",
    )?
    else {
        return Ok(());
    };
    if zero_errors(pduid) && elem.integer != 0 {
        nd_print!(ndo, "[errorIndex({})!=0]", elem.integer)?;
    } else if pduid == GETBULKREQ {
        nd_print!(ndo, " M={}", elem.integer)?;
    } else if elem.integer != 0 {
        if error_status == 0 {
            nd_print!(ndo, "[errorIndex({}) w/o errorStatus]", elem.integer)?;
        } else {
            nd_print!(ndo, "@{}", elem.integer)?;
        }
    } else if error_status != 0 {
        nd_print!(ndo, "[errorIndex==0]")?;
    }
    length -= count;
    np += count as usize;

    varbind_print(ndo, data, pduid, np, length)
}

/// Prints the trap PDU of SNMPv1. print-snmp.c, trappdu_print.
fn trappdu_print(ndo: &mut Netdissect, data: &[u8], np: usize, length: u32) -> PrintResult {
    let mut elem = Be::new();
    let mut np = np;
    let mut length = length;

    nd_print!(ndo, " ")?;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_OID,
        "[enterprise!=OID]",
    )?
    else {
        return Ok(());
    };
    if !asn1_print(ndo, data, &elem)? {
        return Ok(());
    }
    length -= count;
    np += count as usize;

    nd_print!(ndo, " ")?;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INETADDR,
        "[agent-addr!=INETADDR]",
    )?
    else {
        return Ok(());
    };
    if !asn1_print(ndo, data, &elem)? {
        return Ok(());
    }
    length -= count;
    np += count as usize;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INT,
        "[generic-trap!=INT]",
    )?
    else {
        return Ok(());
    };
    let generic = elem.integer;
    nd_print!(ndo, " {}", decode_generic_trap(generic))?;
    length -= count;
    np += count as usize;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INT,
        "[specific-trap!=INT]",
    )?
    else {
        return Ok(());
    };
    if generic != GT_ENTERPRISE {
        if elem.integer != 0 {
            nd_print!(ndo, "[specific-trap({})!=0]", elem.integer)?;
        }
    } else {
        nd_print!(ndo, " s={}", elem.integer)?;
    }
    length -= count;
    np += count as usize;

    nd_print!(ndo, " ")?;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_UNS,
        "[time-stamp!=TIMETICKS]",
    )?
    else {
        return Ok(());
    };
    if !asn1_print(ndo, data, &elem)? {
        return Ok(());
    }
    length -= count;
    np += count as usize;

    varbind_print(ndo, data, TRAP, np, length)
}

/// Prints any PDU. print-snmp.c, pdu_print.
fn pdu_print(
    ndo: &mut Netdissect,
    data: &[u8],
    np: usize,
    length: u32,
    version: i32,
) -> PrintResult {
    let mut pdu = Be::new();
    let Some(count) = asn1_parse(ndo, data, np, length, &mut pdu)? else {
        return Ok(());
    };
    if pdu.kind != BE_PDU {
        return nd_print!(ndo, "[no PDU]");
    }
    if count < length {
        nd_print!(ndo, "[{} extra after PDU]", (length - count) as i32)?;
    }
    if ndo.vflag != 0 {
        nd_print!(ndo, "{{ ")?;
    }
    if !asn1_print(ndo, data, &pdu)? {
        return Ok(());
    }
    nd_print!(ndo, " ")?;
    let length = pdu.asnlen;
    let np = pdu.raw;

    if version == SNMP_VERSION_1 && matches!(pdu.id, GETBULKREQ | INFORMREQ | V2TRAP | REPORT) {
        return nd_print!(ndo, "[v2 PDU in v1 message]");
    }
    if version == SNMP_VERSION_2 && pdu.id == TRAP {
        return nd_print!(ndo, "[v1 PDU in v2 message]");
    }

    match pdu.id {
        TRAP => trappdu_print(ndo, data, np, length)?,
        GETREQ | GETNEXTREQ | GETRESP | SETREQ | GETBULKREQ | INFORMREQ | V2TRAP | REPORT => {
            snmppdu_print(ndo, data, pdu.id, np, length)?;
        }
        _ => {}
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, " }} ")?;
    }
    Ok(())
}

/// Prints the scoped PDU of SNMPv3. print-snmp.c, scopedpdu_print.
fn scopedpdu_print(
    ndo: &mut Netdissect,
    data: &[u8],
    np: usize,
    length: u32,
    version: i32,
) -> PrintResult {
    let mut elem = Be::new();

    if parse_as(ndo, data, np, length, &mut elem, BE_SEQ, "[!scoped PDU]")?.is_none() {
        return Ok(());
    }
    let mut length = elem.asnlen;
    let mut np = elem.raw;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_STR,
        "[contextEngineID!=STR]",
    )?
    else {
        return Ok(());
    };
    length -= count;
    np += count as usize;

    nd_print!(ndo, "E=")?;
    if !asn1_print_octets(ndo, data, &elem)? {
        return Ok(());
    }
    nd_print!(ndo, " ")?;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_STR,
        "[contextName!=STR]",
    )?
    else {
        return Ok(());
    };
    length -= count;
    np += count as usize;

    nd_print!(ndo, "C=")?;
    if !asn1_print_string(ndo, data, &elem)? {
        return Ok(());
    }
    nd_print!(ndo, " ")?;

    pdu_print(ndo, data, np, length, version)
}

/// Prints the community and the PDU of SNMPv1 and SNMPv2c.
/// print-snmp.c, community_print.
fn community_print(
    ndo: &mut Netdissect,
    data: &[u8],
    np: usize,
    length: u32,
    version: i32,
) -> PrintResult {
    // print-snmp.c, DEF_COMMUNITY.
    const DEF_COMMUNITY: &[u8] = b"public";

    let mut elem = Be::new();
    let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_STR, "[comm!=STR]")? else {
        return Ok(());
    };
    // The default community is left out.
    let community = data.get(elem.raw..elem.raw + elem.asnlen as usize);
    if community != Some(DEF_COMMUNITY) {
        nd_print!(ndo, "C=")?;
        if !asn1_print_string(ndo, data, &elem)? {
            return Ok(());
        }
        nd_print!(ndo, " ")?;
    }
    pdu_print(ndo, data, np + count as usize, length - count, version)
}

/// Prints the header of the user-based security model of SNMPv3.
/// print-snmp.c, usm_print.
fn usm_print(ndo: &mut Netdissect, data: &[u8], np: usize, length: u32) -> PrintResult {
    let mut elem = Be::new();

    if parse_as(ndo, data, np, length, &mut elem, BE_SEQ, "[!usm]")?.is_none() {
        return Ok(());
    }
    let mut length = elem.asnlen;
    let mut np = elem.raw;

    let fields: [(u8, &str); 6] = [
        (BE_STR, "[msgAuthoritativeEngineID!=STR]"),
        (BE_INT, "[msgAuthoritativeEngineBoots!=INT]"),
        (BE_INT, "[msgAuthoritativeEngineTime!=INT]"),
        (BE_STR, "[msgUserName!=STR]"),
        (BE_STR, "[msgAuthenticationParameters!=STR]"),
        (BE_STR, "[msgPrivacyParameters!=STR]"),
    ];
    let mut count = 0;
    for (field, (kind, message)) in fields.into_iter().enumerate() {
        let Some(n) = parse_as(ndo, data, np, length, &mut elem, kind, message)? else {
            return Ok(());
        };
        count = n;
        length -= count;
        np += count as usize;
        match field {
            1 if ndo.vflag != 0 => nd_print!(ndo, "B={} ", elem.integer)?,
            2 if ndo.vflag != 0 => nd_print!(ndo, "T={} ", elem.integer)?,
            3 => {
                nd_print!(ndo, "U=")?;
                if !asn1_print_string(ndo, data, &elem)? {
                    return Ok(());
                }
                nd_print!(ndo, " ")?;
            }
            _ => {}
        }
    }
    // The original compares the length of the last field with what is
    // left after it.
    if count < length {
        nd_print!(ndo, "[{} extra after usm SEQ]", (length - count) as i32)?;
    }
    Ok(())
}

/// Prints a message of SNMPv3. print-snmp.c, v3msg_print.
fn v3msg_print(ndo: &mut Netdissect, data: &[u8], np: usize, length: u32) -> PrintResult {
    let mut elem = Be::new();
    let xnp = np;
    let xlength = length;

    if parse_as(ndo, data, np, length, &mut elem, BE_SEQ, "[!message]")?.is_none() {
        return Ok(());
    }
    let mut length = elem.asnlen;
    let mut np = elem.raw;

    if ndo.vflag != 0 {
        nd_print!(ndo, "{{ ")?;
    }

    let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_INT, "[msgID!=INT]")? else {
        return Ok(());
    };
    length -= count;
    np += count as usize;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INT,
        "[msgMaxSize!=INT]",
    )?
    else {
        return Ok(());
    };
    length -= count;
    np += count as usize;

    let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_STR, "[msgFlags!=STR]")? else {
        return Ok(());
    };
    if elem.asnlen != 1 {
        return nd_print!(ndo, "[msgFlags size {}]", elem.asnlen as i32);
    }
    let flags = get_u8(data, elem.raw)?;
    if !matches!(flags, 0x00 | 0x01 | 0x03 | 0x04 | 0x05 | 0x07) {
        return nd_print!(ndo, "[msgFlags=0x{flags:02X}]");
    }
    length -= count;
    np += count as usize;

    nd_print!(
        ndo,
        "F={}{}{} ",
        if flags & 0x01 != 0 { "a" } else { "" },
        if flags & 0x02 != 0 { "p" } else { "" },
        if flags & 0x04 != 0 { "r" } else { "" }
    )?;

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_INT,
        "[msgSecurityModel!=INT]",
    )?
    else {
        return Ok(());
    };
    let model = elem.integer;
    length -= count;
    np += count as usize;

    if count < length {
        nd_print!(ndo, "[{} extra after message SEQ]", (length - count) as i32)?;
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, "}} ")?;
    }

    if model == 3 {
        if ndo.vflag != 0 {
            nd_print!(ndo, "{{ USM ")?;
        }
    } else {
        return nd_print!(ndo, "[security model {model}]");
    }

    // The fields after the header continue from where the header ends,
    // with what is left of the whole message.
    let mut length = xlength.wrapping_sub((np - xnp) as u32);

    let Some(count) = parse_as(
        ndo,
        data,
        np,
        length,
        &mut elem,
        BE_STR,
        "[msgSecurityParameters!=STR]",
    )?
    else {
        return Ok(());
    };
    length -= count;
    np += count as usize;

    if model == 3 {
        usm_print(ndo, data, elem.raw, elem.asnlen)?;
        if ndo.vflag != 0 {
            nd_print!(ndo, "}} ")?;
        }
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, "{{ ScopedPDU ")?;
    }

    scopedpdu_print(ndo, data, np, length, 3)?;

    if ndo.vflag != 0 {
        nd_print!(ndo, "}} ")?;
    }
    Ok(())
}

/// Prints an SNMP message `np` of `length` bytes. print-snmp.c, snmp_print.
pub fn snmp_print(ndo: &mut Netdissect, np: &[u8], length: u32) -> PrintResult {
    let data = np;
    let mut elem = Be::new();
    ndo.protocol = "snmp";

    nd_print!(ndo, " ")?;

    let Some(count) = parse_as(ndo, data, 0, length, &mut elem, BE_SEQ, "[!init SEQ]")? else {
        return Ok(());
    };
    if count < length {
        nd_print!(ndo, "[{} extra after iSEQ]", (length - count) as i32)?;
    }
    let mut length = elem.asnlen;
    let mut np = elem.raw;

    let Some(count) = parse_as(ndo, data, np, length, &mut elem, BE_INT, "[version!=INT]")? else {
        return Ok(());
    };
    let version = elem.integer;
    match version {
        SNMP_VERSION_1 | SNMP_VERSION_2 | SNMP_VERSION_3 => {
            if ndo.vflag != 0 {
                let name = usize::try_from(version)
                    .ok()
                    .and_then(|v| SNMP_VERSION.get(v))
                    .copied()
                    .unwrap_or_default();
                nd_print!(ndo, "{{ {name} ")?;
            }
        }
        _ => return nd_print!(ndo, "SNMP [version = {version}]"),
    }
    length -= count;
    np += count as usize;

    if version == SNMP_VERSION_3 {
        v3msg_print(ndo, data, np, length)?;
    } else {
        community_print(ndo, data, np, length, version)?;
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, "}} ")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, module_constants, read};

    fn print_with(data: &[u8], length: u32, nflag: u32, vflag: u32) -> (String, bool) {
        let mut out = Vec::new();
        let ok;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = nflag;
            ndo.vflag = vflag;
            ok = snmp_print(&mut ndo, data, length).is_ok();
            assert_eq!(ndo.protocol, "snmp");
        }
        (String::from_utf8(out).expect("text"), ok)
    }

    /// Prints a whole message with -n.
    fn print(data: &[u8]) -> String {
        let (out, ok) = print_with(data, data.len() as u32, 1, 0);
        assert!(ok, "{out}");
        out
    }

    /// An object with a short length.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut data = vec![tag, contents.len() as u8];
        data.extend(contents);
        data
    }

    fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &items.concat())
    }

    fn int(value: u8) -> Vec<u8> {
        tlv(0x02, &[value])
    }

    fn string(text: &[u8]) -> Vec<u8> {
        tlv(0x04, text)
    }

    /// The object identifier of sysDescr.0, 1.3.6.1.2.1.1.1.0.
    fn sys_descr() -> Vec<u8> {
        tlv(0x06, &[43, 6, 1, 2, 1, 1, 1, 0])
    }

    /// A PDU of type `tag` with a request id of 1, the error fields and the
    /// bindings.
    fn pdu(tag: u8, status: u8, index: u8, bindings: &[Vec<u8>]) -> Vec<u8> {
        tlv(
            tag,
            &[int(1), int(status), int(index), seq(bindings)].concat(),
        )
    }

    fn message(version: u8, community: &[u8], pdu: Vec<u8>) -> Vec<u8> {
        seq(&[int(version), string(community), pdu])
    }

    fn get_request() -> Vec<u8> {
        pdu(0xa0, 0, 0, &[seq(&[sys_descr(), tlv(0x05, &[])])])
    }

    #[test]
    fn prints_a_get_request() {
        // The PDU has 25 bytes, and the default community is left out.
        let m = message(0, b"public", get_request());
        assert_eq!(print(&m), " GetRequest(25)  .1.3.6.1.2.1.1.1.0");
        let (out, _) = print_with(&m, m.len() as u32, 1, 1);
        assert_eq!(
            out,
            " { SNMPv1 { GetRequest(25) R=1  .1.3.6.1.2.1.1.1.0 } } "
        );
        // Names come from the MIB without -n.
        let (out, _) = print_with(&m, m.len() as u32, 0, 0);
        assert_eq!(out, " GetRequest(25)  system.sysDescr.0");
        // A value in a request.
        let p = pdu(0xa1, 0, 0, &[seq(&[sys_descr(), int(7)])]);
        let out = print(&message(0, b"public", p));
        assert_eq!(
            out,
            " GetNextRequest(26)  .1.3.6.1.2.1.1.1.0[objVal!=NULL]7"
        );
    }

    #[test]
    fn prints_a_response_with_an_error() {
        let sys_name = tlv(0x06, &[43, 6, 1, 2, 1, 1, 5, 0]);
        let p = pdu(
            0xa2,
            1,
            2,
            &[
                seq(&[sys_descr(), tlv(0x02, &[0xff])]),
                seq(&[sys_name, string(b"ab\x01")]),
            ],
        );
        let m = message(0, b"private", p);
        assert_eq!(
            print(&m),
            " C=\"private\" GetResponse(43)  tooBig@2 \
            .1.3.6.1.2.1.1.1.0=-1 .1.3.6.1.2.1.1.5.0=61_62_01"
        );
        // An index without a status, and a status without an index.
        let m = message(0, b"public", pdu(0xa2, 0, 3, &[]));
        assert_eq!(
            print(&m),
            " GetResponse(11) [errorIndex(3) w/o errorStatus]"
        );
        let m = message(0, b"public", pdu(0xa2, 25, 0, &[]));
        assert_eq!(print(&m), " GetResponse(11)  err=25[errorIndex==0]");
        // Requests have no errors.
        let m = message(0, b"public", pdu(0xa3, 5, 1, &[]));
        assert_eq!(
            print(&m),
            " SetRequest(11) [errorStatus(genErr)!=0][errorIndex(1)!=0]"
        );
    }

    #[test]
    fn checks_the_version_of_the_pdu() {
        let bulk = pdu(0xa5, 0, 10, &[seq(&[sys_descr(), tlv(0x05, &[])])]);
        let m = message(1, b"public", bulk.clone());
        assert_eq!(print(&m), " GetBulk(25)  N=0 M=10 .1.3.6.1.2.1.1.1.0");
        let m = message(0, b"public", bulk);
        assert_eq!(print(&m), " GetBulk(25) [v2 PDU in v1 message]");
        let m = message(1, b"public", tlv(0xa4, &[]));
        assert_eq!(print(&m), " Trap(0) [v1 PDU in v2 message]");
        let m = seq(&[int(5)]);
        assert_eq!(print(&m), " SNMP [version = 5]");
    }

    fn trap(generic: u8, specific: u8) -> Vec<u8> {
        let fields = [
            tlv(0x06, &[43, 6, 1, 4, 1, 9]),
            tlv(0x40, &[10, 0, 0, 1]),
            int(generic),
            int(specific),
            tlv(0x43, &[0x04, 0xd2]),
            seq(&[]),
        ];
        tlv(0xa4, &fields.concat())
    }

    #[test]
    fn prints_a_trap() {
        let m = message(0, b"public", trap(6, 52));
        assert_eq!(
            print(&m),
            " Trap(26)  .1.3.6.1.4.1.9 10.0.0.1 enterpriseSpecific s=52 1234"
        );
        let (out, _) = print_with(&m, m.len() as u32, 0, 0);
        assert_eq!(
            out,
            " Trap(26)  E:cisco 10.0.0.1 enterpriseSpecific s=52 1234"
        );
        let m = message(0, b"public", trap(0, 3));
        assert_eq!(
            print(&m),
            " Trap(26)  .1.3.6.1.4.1.9 10.0.0.1 coldStart[specific-trap(3)!=0] 1234"
        );
        let m = message(0, b"public", trap(9, 0));
        assert_eq!(print(&m), " Trap(26)  .1.3.6.1.4.1.9 10.0.0.1 gt=9 1234");
    }

    fn v3(flags: u8, model: u8) -> Vec<u8> {
        let header = seq(&[
            int(7),
            tlv(0x02, &[0x05, 0xdc]),
            string(&[flags]),
            int(model),
        ]);
        let usm = seq(&[
            string(&[0x80, 0x01]),
            int(2),
            int(3),
            string(b"bob"),
            string(&[]),
            string(&[]),
        ]);
        let scoped = seq(&[string(&[0x80, 0x01]), string(&[]), get_request()]);
        seq(&[int(3), header, string(&usm), scoped])
    }

    #[test]
    fn prints_a_message_of_version_3() {
        let m = v3(0x05, 3);
        assert_eq!(
            print(&m),
            " F=ar U=\"bob\" E=_80_01 C=\"\" GetRequest(25)  .1.3.6.1.2.1.1.1.0"
        );
        let (out, _) = print_with(&m, m.len() as u32, 1, 1);
        assert_eq!(
            out,
            " { SNMPv3 { F=ar } { USM B=2 T=3 U=\"bob\" } { ScopedPDU E=_80_01 C=\"\" \
            { GetRequest(25) R=1  .1.3.6.1.2.1.1.1.0 } } } "
        );
        assert_eq!(print(&v3(0x02, 3)), " [msgFlags=0x02]");
        assert_eq!(print(&v3(0x00, 1)), " F= [security model 1]");
    }

    #[test]
    fn prints_values_of_each_kind() {
        // An object other than a sequence at the start is printed after
        // the message.
        let cases: &[(&[u8], &str)] = &[
            (&[0x02, 0x02, 0xff, 0x00], " [!init SEQ]-256"),
            (&[0x02, 0x00], " [asnlen=0]"),
            (
                &[0x41, 0x04, 0xff, 0xff, 0xff, 0xff],
                " [!init SEQ]4294967295",
            ),
            (&[0x46, 0x09, 1, 0, 0, 0, 0, 0, 0, 0, 1], " [!init SEQ]1"),
            (&[0x40, 0x03, 1, 2, 3], " [!init SEQ][inetaddr len!=4]1.2.3"),
            (&[0x80, 0x00], " [!init SEQ][noSuchObject]"),
            (&[0x82, 0x00], " [!init SEQ][endOfMibView]"),
            (&[0x83, 0x00], " [!init SEQ][BE_ANY!?]"),
            (&[0x31, 0x00], " C/U/Set[!init SEQ]"),
            (&[0xc0, 0x00], " [P/x/P-0][!init SEQ]"),
            (&[0xe0, 0x00], " C/x/P-0[!init SEQ]"),
            (&[0x44, 0x01, 0xaa], " [P/A/Opaque][!init SEQ]_aa"),
            (&[0x01, 0x01, 0xff], " [P/U/Boolean][!init SEQ]_ff"),
            (&[0x05, 0x00], " [!init SEQ]"),
            (&[0x04, 0x02, b'h', b'i'], " [!init SEQ]\"hi\""),
            (&[0x04, 0x02, b'h', 0x7f], " [!init SEQ]68_7f"),
            (&[0xa7, 0x00], " [!init SEQ]V2Trap(0)"),
        ];
        for (data, expected) in cases {
            assert_eq!(print(data), *expected, "{data:02x?}");
        }
    }

    #[test]
    fn walks_the_mib_for_names() {
        let names = |oid: &[u8]| print_with(&tlv(0x06, oid), oid.len() as u32 + 2, 0, 0).0;
        assert_eq!(names(&[43, 6]), " [!init SEQ].iso.org.dod");
        assert_eq!(names(&[43, 6, 1]), " [!init SEQ].iso.org.dod.internet");
        // A number that the MIB lacks ends the names.
        assert_eq!(names(&[43, 7, 1]), " [!init SEQ].iso.org.7.1");
        // The first sub-id of 2 has the rest in the second number.
        assert_eq!(names(&[0x81, 0x00]), " [!init SEQ].2.48");
        assert_eq!(names(&[43, 6, 1, 3, 5]), " [!init SEQ]X:5");
        assert_eq!(names(&[43, 6, 1, 6, 3, 15]), " [!init SEQ]S:snmpUsmMIB");
        // Sub-ids that do not fit in 32 bits wrap.
        let (out, _) = print_with(&tlv(0x06, &[0x90, 0x80, 0x80, 0x80, 0x80, 0x01]), 8, 1, 0);
        assert_eq!(out, " [!init SEQ].0.1");
    }

    #[test]
    fn stops_on_bad_lengths() {
        let cases: &[(&[u8], u32, &str)] = &[
            (&[], 0, " [nothing to parse]"),
            (&[0x30], 1, " [no asnlen]"),
            (&[0x30, 0x03, 0x02, 0x01], 4, " [len2<asnlen3]"),
            (&[0x30, 0x84, 0x00], 3, " [asnlen? 1<4]"),
            (
                &[0x30, 0x82, 0x00, 0x03, 0x02, 0x01, 0x05],
                7,
                " SNMP [version = 5]",
            ),
            (&[0x1f, 0x85, 0x85], 2, " [Xtagfield?]"),
            // The tag of 643 keeps its last 8 bits.
            (&[0x1f, 0x85, 0x03, 0x00], 4, " [id?P/x/131]"),
            (&[0xa9, 0x00], 2, " [id?C/x/9]"),
            // The capture ends before the contents.
            (&[0x30, 0x10, 0x02, 0x01], 18, "  [|snmp]"),
            (&[0x30, 0x82, 0x00], 20, "  [|snmp]"),
        ];
        for &(data, length, expected) in cases {
            let (out, ok) = print_with(data, length, 1, 0);
            assert!(ok, "{data:02x?}");
            assert_eq!(out, expected, "{data:02x?}");
        }
        // The capture ends in the tag, which is read without a check.
        let (out, ok) = print_with(&[0x1f], 3, 1, 0);
        assert!(!ok && out == " ", "{out}");
    }

    /// The strings of the C array `name`.
    fn c_strings<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        let start = source.find(&format!("*{name}[] = {{")).expect(name);
        let body = source.get(start..).expect("array");
        let body = body.get(..body.find("};").expect("end")).expect("end");
        body.split('"').skip(1).step_by(2).collect()
    }

    #[test]
    fn tables_match_the_original() {
        let source = read("print-snmp.c");
        let tables: [(&str, &[&str]); 9] = [
            ("Universal", UNIVERSAL_IDS),
            ("Application", APPLICATION_IDS),
            ("Context", CONTEXT_IDS),
            ("Exceptions", EXCEPTIONS_IDS),
            ("Private", PRIVATE_IDS),
            ("ErrorStatus", ERROR_STATUS),
            ("GenericTrap", GENERIC_TRAP),
            ("Form", FORM),
            ("SnmpVersion", SNMP_VERSION),
        ];
        for (name, table) in tables {
            assert_eq!(c_strings(&source, name), table, "{name}");
        }
        // The classes in their order, all named x.
        assert!(source.contains("#define defineCLASS(x) { \"x\","));
        let classes: Vec<&str> = source
            .lines()
            .filter_map(|line| line.trim().strip_prefix("defineCLASS(")?.strip_suffix("),"))
            .collect();
        assert_eq!(
            classes,
            [
                "Universal",
                "Application",
                "Context",
                "Private",
                "Exceptions"
            ]
        );
        let ports: Vec<&[&str]> = CLASS.iter().map(|c| c.1).collect();
        assert_eq!(
            ports,
            [
                UNIVERSAL_IDS,
                APPLICATION_IDS,
                CONTEXT_IDS,
                PRIVATE_IDS,
                EXCEPTIONS_IDS
            ]
        );
        assert!(CLASS.iter().all(|c| c.0 == "x"));
        assert!(source.contains("#define DEF_COMMUNITY \"public\""));

        // The abbreviations with their objects and encoded starts.
        let entries: Vec<(&str, &str)> = source
            .lines()
            .filter_map(|line| {
                let args = line.trim().strip_prefix("OBJ_ABBREV_ENTRY(\"")?;
                let (prefix, object) = args.strip_suffix("),")?.split_once("\",")?;
                Some((prefix, object.trim()))
            })
            .collect();
        let port: Vec<(&str, &str)> = OBJ_ABREV_LIST
            .iter()
            .map(|&(prefix, node, _)| {
                let name = OBJECTS.get(usize::from(node)).expect("node").0;
                (prefix, name)
            })
            .collect();
        assert_eq!(entries, port);
        for &(_, node, oid) in OBJ_ABREV_LIST {
            let name = OBJECTS.get(usize::from(node)).expect("node").0;
            let line = format!("{name}_oid[] = {{ OID_FIRST_OCTET(1, 3), ");
            let start = source.find(&line).expect("oid") + line.len();
            let rest = source.get(start..).expect("oid");
            let rest = rest.get(..rest.find(" };").expect("end")).expect("end");
            let mut c: Vec<u8> = vec![43];
            c.extend(rest.split(", ").map(|n| n.parse::<u8>().expect("number")));
            assert_eq!(c, oid, "{name}");
        }
    }

    #[test]
    fn constants_match_the_original() {
        let source = read("print-snmp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_snmp.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 58);
    }
}
