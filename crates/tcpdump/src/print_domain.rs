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

//! DNS and multicast DNS, after print-domain.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{addrtostr, addrtostr6};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, ttest_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{
    nd_print_invalid, nd_print_protocol, nd_print_trunc, nd_printn, tok2str, unsigned_relts_print,
};

// The values below are defines of nameser.h, a test compares them.
pub const MAXCDNAME: u32 = 255;
pub const IQUERY: u16 = 0x1;
pub const T_A: u16 = 1;
pub const T_NS: u16 = 2;
pub const T_CNAME: u16 = 5;
pub const T_SOA: u16 = 6;
pub const T_PTR: u16 = 12;
pub const T_MX: u16 = 15;
pub const T_TXT: u16 = 16;
pub const T_AAAA: u16 = 28;
pub const T_SRV: u16 = 33;
pub const T_A6: u16 = 38;
pub const T_DNAME: u16 = 39;
pub const T_OPT: u16 = 41;
pub const T_TSIG: u16 = 250;
pub const T_URI: u16 = 256;
pub const C_IN: u16 = 1;
pub const C_QU: u16 = 0x8000;
pub const C_CACHE_FLUSH: u16 = 0x8000;
pub const E_DAU: u16 = 5;
pub const E_DHU: u16 = 6;
pub const E_N3U: u16 = 7;
pub const E_ECS: u16 = 8;
pub const E_EXPIRE: u16 = 9;
pub const E_COOKIE: u16 = 10;
pub const E_KEEPALIVE: u16 = 11;
pub const E_PADDING: u16 = 12;
pub const E_CHAIN: u16 = 13;
pub const E_KEYTAG: u16 = 14;
pub const TYPE_MASK: u8 = 0xc0;
pub const TYPE_INDIR: u8 = 0xc0;
pub const TYPE_EDNS0: u8 = 0x40;
pub const TYPE_LABEL: u8 = 0x00;
pub const EDNS0_ELT_BITLABEL: u8 = 0x01;

/// The length of `dns_header_t` in nameser.h.
const HEADER_LEN: usize = 12;

/// The names of the operation codes, with their leading spaces.
const NS_OPS: [&str; 16] = [
    "",
    " inv_q",
    " stat",
    " op3",
    " notify",
    " update",
    " op6",
    " op7",
    " op8",
    " updateA",
    " updateD",
    " updateDA",
    " updateM",
    " updateMA",
    " zoneInit",
    " zoneRef",
];

/// The names of the response codes. Two of them have no space in the
/// original.
const NS_RESP: [&str; 24] = [
    "",
    " FormErr",
    " ServFail",
    " NXDomain",
    " NotImp",
    " Refused",
    " YXDomain",
    " YXRRSet",
    " NXRRSet",
    " NotAuth",
    " NotZone",
    " Resp11",
    " Resp12",
    " Resp13",
    " Resp14",
    " NoChange",
    " BadVers",
    "Resp17",
    " Resp18",
    " Resp19",
    " Resp20",
    "Resp21",
    " Resp22",
    " BadCookie",
];

/// The record types, after `ns_type2str`.
pub const NS_TYPE2STR: &[(u16, &str)] = &[
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (11, "WKS"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (22, "NSAP"),
    (23, "NSAP_PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (38, "A6"),
    (39, "DNAME"),
    (40, "SINK"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (56, "NINFO"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (259, "DOA"),
    (260, "AMTRELAY"),
    (32768, "TA"),
    (32769, "DLV"),
];

/// The classes, after `ns_class2str`.
pub const NS_CLASS2STR: &[(u16, &str)] = &[(1, "IN"), (3, "CHAOS"), (4, "HS"), (255, "ANY")];

/// The EDNS options, after `edns_opt2str`.
const EDNS_OPT2STR: &[(u16, &str)] = &[
    (1, "LLQ"),
    (2, "UL"),
    (3, "NSID"),
    (5, "DAU"),
    (6, "DHU"),
    (7, "N3U"),
    (8, "ECS"),
    (9, "EXPIRE"),
    (10, "COOKIE"),
    (11, "KEEPALIVE"),
    (12, "PADDING"),
    (13, "CHAIN"),
    (14, "KEY-TAG"),
    (16, "CLIENT-TAG"),
    (17, "SERVER-TAG"),
];

/// The DNSSEC algorithms, after `dau_alg2str`.
const DAU_ALG2STR: &[(u8, &str)] = &[
    (0, "DELETE"),
    (1, "RSAMD5"),
    (2, "DH"),
    (3, "DS"),
    (5, "RSASHA1"),
    (6, "DSA-NSEC3-SHA1"),
    (7, "RSASHA1-NSEC3-SHA1"),
    (8, "RSASHA256"),
    (10, "RSASHA512"),
    (12, "ECC-GOST"),
    (13, "ECDSAP256SHA256"),
    (14, "ECDSAP384SHA384"),
    (15, "ED25519"),
    (16, "ED448"),
    (252, "INDIRECT"),
    (253, "PRIVATEDNS"),
    (254, "PRIVATEOID"),
];

/// The DS hash algorithms, after `dhu_alg2str`.
const DHU_ALG2STR: &[(u8, &str)] = &[
    (1, "SHA-1"),
    (2, "SHA-256"),
    (3, "GOST_R_34.11-94"),
    (4, "SHA-384"),
];

/// The NSEC3 hash algorithms, after `n3u_alg2str`.
const N3U_ALG2STR: &[(u8, &str)] = &[(1, "SHA-1")];

/// The name of a record type, or its number.
fn type_name(typ: u16) -> String {
    tok2str(NS_TYPE2STR, typ).map_or_else(|| format!("Type{typ}"), String::from)
}

/// The name of a class, or its number.
fn class_name(class: u16) -> String {
    tok2str(NS_CLASS2STR, class).map_or_else(|| format!("(Class {class})"), String::from)
}

/// The text of a response code with its leading space. print-domain.c,
/// ns_rcode.
fn ns_rcode(rcode: u16) -> String {
    NS_RESP.get(usize::from(rcode)).map_or_else(
        || format!(" Resp{}", rcode & 0xfff),
        |&text| text.to_string(),
    )
}

/// The position after the domain name at `cp`, or `None` when the name
/// goes past the data or has a label type that the original does not
/// know. print-domain.c, ns_nskip.
fn ns_nskip(msg: &[u8], cp: usize) -> Option<usize> {
    let mut i = *msg.get(cp)?;
    let mut cp = cp + 1;
    while i != 0 {
        match i & TYPE_MASK {
            TYPE_INDIR => return Some(cp + 1),
            TYPE_EDNS0 => {
                if i & !TYPE_MASK != EDNS0_ELT_BITLABEL {
                    return None;
                }
                let bitlen = match *msg.get(cp)? {
                    0 => 256,
                    bitlen => usize::from(bitlen),
                };
                cp += 1 + bitlen.div_ceil(8);
            }
            TYPE_LABEL => cp += usize::from(i),
            // TYPE_RESERVED.
            _ => return None,
        }
        i = *msg.get(cp)?;
        cp += 1;
    }
    Some(cp)
}

/// Prints the bit-string label whose length byte is at `cp` as
/// hexadecimal. Returns the position after it, or `None` when the length
/// byte is missing. print-domain.c, blabel_print.
fn blabel_print(ndo: &mut Netdissect, msg: &[u8], cp: usize) -> Result<Option<usize>, Stop> {
    let Some(&bitlen) = msg.get(cp) else {
        return Ok(None);
    };
    let bitlen = if bitlen == 0 { 256 } else { u32::from(bitlen) };
    let lim = cp + 1 + bitlen.div_ceil(4) as usize;

    nd_print!(ndo, "\\[x")?;
    let mut bitp = cp + 1;
    let mut b = bitlen;
    while bitp < lim && b > 7 {
        nd_print!(ndo, "{:02x}", get_u8(msg, bitp)?)?;
        b -= 8;
        bitp += 1;
    }
    if b > 4 {
        let tc = u32::from(get_u8(msg, bitp)?);
        nd_print!(ndo, "{:02x}", tc & (0xff << (8 - b)))?;
    } else if b > 0 {
        let tc = u32::from(get_u8(msg, bitp)?);
        nd_print!(ndo, "{:x}", (tc >> 4) & 0x0f & (0x0f << (4 - b)))?;
    }
    nd_print!(ndo, "/{bitlen}]")?;
    Ok(Some(lim))
}

/// The length of the label at `cp`, or `None` after printing what is
/// wrong with it. print-domain.c, labellen.
fn labellen(ndo: &mut Netdissect, msg: &[u8], cp: usize) -> Result<Option<u32>, Stop> {
    let Some(&i) = msg.get(cp) else {
        return Ok(None);
    };
    match i & TYPE_MASK {
        TYPE_EDNS0 => {
            let elt = i & !TYPE_MASK;
            if elt != EDNS0_ELT_BITLABEL {
                nd_print!(ndo, "<ELT {elt}>")?;
                return Ok(None);
            }
            let Some(&bitlen) = msg.get(cp + 1) else {
                return Ok(None);
            };
            let bitlen = if bitlen == 0 { 256 } else { u32::from(bitlen) };
            Ok(Some(bitlen.div_ceil(8) + 1))
        }
        TYPE_INDIR | TYPE_LABEL => Ok(Some(u32::from(i))),
        // TYPE_RESERVED.
        _ => {
            nd_print!(ndo, "<BAD LABEL TYPE>")?;
            Ok(None)
        }
    }
}

/// Prints the domain name at `cp` in `data`, with compression pointers
/// counted from `bp`. Returns the position after the name where it
/// starts, or `None` when it is cut or bad. print-domain.c, fqdn_print.
pub fn fqdn_print(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    bp: usize,
) -> Result<Option<usize>, Stop> {
    let mut cp = cp;
    let Some(mut l) = labellen(ndo, data, cp)? else {
        return Ok(None);
    };
    let Some(&first) = data.get(cp) else {
        return Ok(None);
    };
    // The original keeps the distance in an unsigned int, so a base after
    // the name, as with the CHAIN option, wraps around.
    let mut max_offset = cp.wrapping_sub(bp) as u32;
    let mut i = first;
    cp += 1;
    let mut compress = false;
    let mut rp = None;
    if i & TYPE_MASK != TYPE_INDIR {
        rp = Some(cp + l as usize);
    }
    if i == 0 {
        nd_print!(ndo, ".")?;
        return Ok(rp);
    }

    let mut name_chars = 0;
    while i != 0 && cp < data.len() {
        match i & TYPE_MASK {
            TYPE_INDIR => {
                if !compress {
                    rp = Some(cp + 1);
                    compress = true;
                }
                let Some(&low) = data.get(cp) else {
                    return Ok(None);
                };
                let offset = ((u32::from(i) << 8) | u32::from(low)) & 0x3fff;
                // A pointer must go backwards in the packet, as BIND
                // requires, which keeps it from looping.
                if offset >= max_offset {
                    nd_print!(ndo, "<BAD PTR>")?;
                    return Ok(None);
                }
                max_offset = offset;
                cp = bp + offset as usize;
                let Some(&next) = data.get(cp) else {
                    return Ok(None);
                };
                i = next;
                let Some(len) = labellen(ndo, data, cp)? else {
                    return Ok(None);
                };
                l = len;
                cp += 1;
                continue;
            }
            // labellen has already refused the other extended label types.
            TYPE_EDNS0 => {
                if blabel_print(ndo, data, cp)?.is_none() {
                    return Ok(None);
                }
            }
            // labellen has already refused TYPE_RESERVED.
            _ => {
                if name_chars + l <= MAXCDNAME {
                    if !nd_printn(ndo, data, cp, l)? {
                        return Ok(None);
                    }
                } else if name_chars < MAXCDNAME
                    && !nd_printn(ndo, data, cp, MAXCDNAME - name_chars)?
                {
                    return Ok(None);
                }
                name_chars += l;
            }
        }

        cp += l as usize;
        if name_chars <= MAXCDNAME {
            nd_print!(ndo, ".")?;
        }
        name_chars += 1;
        let Some(&next) = data.get(cp) else {
            return Ok(None);
        };
        i = next;
        let Some(len) = labellen(ndo, data, cp)? else {
            return Ok(None);
        };
        l = len;
        cp += 1;
        if !compress {
            rp = rp.map(|rp| rp + l as usize + 1);
        }
    }
    if name_chars > MAXCDNAME {
        nd_print!(ndo, "<DOMAIN NAME TOO LONG>")?;
    }
    Ok(rp)
}

/// Prints the character string at `cp`. Returns the position after it,
/// or `None` when it is cut. print-domain.c, ns_cprint.
fn ns_cprint(ndo: &mut Netdissect, msg: &[u8], cp: usize) -> Result<Option<usize>, Stop> {
    let Some(&i) = msg.get(cp) else {
        return Ok(None);
    };
    let cp = cp + 1;
    if !nd_printn(ndo, msg, cp, u32::from(i))? {
        return Ok(None);
    }
    Ok(Some(cp + usize::from(i)))
}

/// Prints the client subnet option of `data_len` bytes at `cp`.
/// print-domain.c, print_eopt_ecs.
fn print_eopt_ecs(ndo: &mut Netdissect, msg: &[u8], cp: usize, data_len: u16) -> PrintResult {
    // The family, the source length and the scope length come first.
    if data_len < 4 {
        return nd_print_invalid(ndo);
    }
    let family = get_be_u16(msg, cp)?;
    let src_len = u32::from(get_u8(msg, cp + 2)?);
    let scope_len = u32::from(get_u8(msg, cp + 3)?);
    let addr_bits = match family {
        1 => 32,
        2 => 128,
        _ => return nd_print_invalid(ndo),
    };
    let addr_len = u32::from(data_len) - 4;
    if addr_len > addr_bits / 8
        || src_len > addr_bits
        || scope_len > addr_bits
        || src_len.div_ceil(8) != addr_len
    {
        return nd_print_invalid(ndo);
    }

    // The address comes without its zero bytes at the end.
    let mut padded = [0; 16];
    let bytes = get_bytes(msg, cp + 4, addr_len as usize)?;
    for (to, &from) in padded.iter_mut().zip(bytes) {
        *to = from;
    }
    let addr = if family == 1 {
        let [a, b, c, d, ..] = padded;
        addrtostr([a, b, c, d])
    } else {
        addrtostr6(&padded)
    };
    nd_print!(ndo, "{addr}/{src_len}/{scope_len}")
}

/// Prints the algorithms of `len` bytes at `cp` by their names in `table`.
fn alg_list_print(
    ndo: &mut Netdissect,
    msg: &[u8],
    cp: usize,
    len: usize,
    table: &[(u8, &'static str)],
) -> PrintResult {
    for i in 0..len {
        if i > 0 {
            nd_print!(ndo, " ")?;
        }
        let alg = get_u8(msg, cp + i)?;
        match tok2str(table, alg) {
            Some(name) => nd_print!(ndo, "{name}")?,
            None => nd_print!(ndo, "Alg_{alg}")?,
        }
    }
    Ok(())
}

/// Prints the EDNS option at `cp`. Returns the position after it, or
/// `None` when it is cut. print-domain.c, eopt_print.
fn eopt_print(ndo: &mut Netdissect, msg: &[u8], cp: usize) -> Result<Option<usize>, Stop> {
    let Ok(opt) = get_be_u16(msg, cp) else {
        return Ok(None);
    };
    match tok2str(EDNS_OPT2STR, opt) {
        Some(name) => nd_print!(ndo, "{name}")?,
        None => nd_print!(ndo, "Opt{opt}")?,
    }
    let Ok(data_len) = get_be_u16(msg, cp + 2) else {
        return Ok(None);
    };
    let cp = cp + 4;
    let len = usize::from(data_len);
    if !ttest_len(msg, cp, len) {
        return Ok(None);
    }

    if data_len > 0 {
        nd_print!(ndo, " ")?;
        match opt {
            E_ECS => print_eopt_ecs(ndo, msg, cp, data_len)?,
            E_COOKIE => {
                if data_len < 8 || (data_len > 8 && data_len < 16) || data_len > 40 {
                    nd_print_invalid(ndo)?;
                } else {
                    for i in 0..len {
                        // The client cookie has 8 bytes, the server
                        // cookie follows.
                        if i == 8 {
                            nd_print!(ndo, " ")?;
                        }
                        nd_print!(ndo, "{:02x}", get_u8(msg, cp + i)?)?;
                    }
                }
            }
            E_KEEPALIVE => {
                if data_len != 2 {
                    nd_print_invalid(ndo)?;
                } else {
                    // The timeout counts in units of 100 milliseconds.
                    let timeout = f64::from(get_be_u16(msg, cp)?) / 10.0;
                    nd_print!(ndo, "{timeout:.1} sec")?;
                }
            }
            E_EXPIRE => {
                if data_len != 4 {
                    nd_print_invalid(ndo)?;
                } else {
                    nd_print!(ndo, "{} sec", get_be_u32(msg, cp)?)?;
                }
            }
            E_PADDING => nd_print!(ndo, "({data_len})")?,
            E_KEYTAG => {
                if data_len % 2 != 0 {
                    nd_print_invalid(ndo)?;
                } else {
                    for i in (0..len).step_by(2) {
                        if i > 0 {
                            nd_print!(ndo, " ")?;
                        }
                        nd_print!(ndo, "{}", get_be_u16(msg, cp + i)?)?;
                    }
                }
            }
            E_DAU => alg_list_print(ndo, msg, cp, len, DAU_ALG2STR)?,
            E_DHU => alg_list_print(ndo, msg, cp, len, DHU_ALG2STR)?,
            E_N3U => alg_list_print(ndo, msg, cp, len, N3U_ALG2STR)?,
            // The original counts the compression pointers from the end
            // of the option.
            E_CHAIN => {
                fqdn_print(ndo, msg, cp, cp + len)?;
            }
            // NSID and the others are bytes without a format.
            _ => {
                for i in 0..len {
                    nd_print!(ndo, "{:02x}", get_u8(msg, cp + i)?)?;
                }
            }
        }
    }
    Ok(Some(cp + len))
}

/// Prints the question at `cp`. Returns the position after it, or `None`
/// when it is cut. print-domain.c, ns_qprint.
fn ns_qprint(
    ndo: &mut Netdissect,
    msg: &[u8],
    cp: usize,
    is_mdns: bool,
) -> Result<Option<usize>, Stop> {
    let np = cp;
    let Some(cp) = ns_nskip(msg, cp) else {
        return Ok(None);
    };
    if !ttest_len(msg, cp, 4) {
        return Ok(None);
    }

    let qtype = get_be_u16(msg, cp)?;
    nd_print!(ndo, " {}", type_name(qtype))?;
    // The class shows when it is not IN.
    let i = get_be_u16(msg, cp + 2)?;
    let class = if is_mdns { i & !C_QU } else { i };
    if class != C_IN {
        nd_print!(ndo, " {}", class_name(class))?;
    }
    if is_mdns {
        nd_print!(ndo, "{}", if i & C_QU != 0 { " (QU)" } else { " (QM)" })?;
    }

    nd_print!(ndo, "? ")?;
    Ok(fqdn_print(ndo, msg, np, 0)?.map(|cp| cp + 4))
}

/// Prints the resource record at `cp`. Returns the position after it, the
/// end of the data when its fixed fields are cut, or `None` when the rest
/// is cut. print-domain.c, ns_rprint.
fn ns_rprint(
    ndo: &mut Netdissect,
    msg: &[u8],
    cp: usize,
    is_mdns: bool,
) -> Result<Option<usize>, Stop> {
    let cp = if ndo.vflag != 0 {
        nd_print!(ndo, " ")?;
        let Some(cp) = fqdn_print(ndo, msg, cp, 0)? else {
            return Ok(None);
        };
        Some(cp)
    } else {
        ns_nskip(msg, cp)
    };
    let Some(mut cp) = cp.filter(|&cp| ttest_len(msg, cp, 10)) else {
        return Ok(Some(msg.len()));
    };

    let typ = get_be_u16(msg, cp)?;
    // The class shows when it is not IN and the type is not OPT.
    let i = get_be_u16(msg, cp + 2)?;
    cp += 4;
    let class = if is_mdns { i & !C_CACHE_FLUSH } else { i };
    if class != C_IN && typ != T_OPT {
        nd_print!(ndo, " {}", class_name(class))?;
    }
    if is_mdns && i & C_CACHE_FLUSH != 0 {
        nd_print!(ndo, " (Cache flush)")?;
    }

    let mut opt_flags = 0;
    if typ == T_OPT {
        // The flags of OPT are in the second half of the TTL.
        opt_flags = get_be_u16(msg, cp + 2)?;
    } else if ndo.vflag > 2 {
        nd_print!(ndo, " [")?;
        unsigned_relts_print(ndo, get_be_u32(msg, cp)?)?;
        nd_print!(ndo, "]")?;
    }
    cp += 4;

    let len = get_be_u16(msg, cp)?;
    cp += 2;
    nd_print!(ndo, " {}", type_name(typ))?;
    if !ttest_len(msg, cp, usize::from(len)) {
        return Ok(None);
    }
    let rp = cp + usize::from(len);

    match typ {
        T_A => {
            let Ok(bytes) = get_bytes(msg, cp, 4) else {
                return Ok(None);
            };
            let mut addr = [0; 4];
            addr.copy_from_slice(bytes);
            nd_print!(ndo, " {}", addrtostr(addr))?;
        }
        T_NS | T_CNAME | T_PTR | T_DNAME => {
            nd_print!(ndo, " ")?;
            if fqdn_print(ndo, msg, cp, 0)?.is_none() {
                return Ok(None);
            }
        }
        T_SOA => {
            if ndo.vflag != 0 {
                nd_print!(ndo, " ")?;
                let Some(cp) = fqdn_print(ndo, msg, cp, 0)? else {
                    return Ok(None);
                };
                nd_print!(ndo, " ")?;
                let Some(cp) = fqdn_print(ndo, msg, cp, 0)? else {
                    return Ok(None);
                };
                if !ttest_len(msg, cp, 5 * 4) {
                    return Ok(None);
                }
                for field in 0..5 {
                    nd_print!(ndo, " {}", get_be_u32(msg, cp + 4 * field)?)?;
                }
            }
        }
        T_MX => {
            nd_print!(ndo, " ")?;
            if !ttest_len(msg, cp, 2) || fqdn_print(ndo, msg, cp + 2, 0)?.is_none() {
                return Ok(None);
            }
            nd_print!(ndo, " {}", get_be_u16(msg, cp)?)?;
        }
        T_TXT => {
            let mut cp = cp;
            while cp < rp {
                nd_print!(ndo, " \"")?;
                let Some(next) = ns_cprint(ndo, msg, cp)? else {
                    return Ok(None);
                };
                cp = next;
                nd_print!(ndo, "\"")?;
            }
        }
        T_SRV => {
            nd_print!(ndo, " ")?;
            if !ttest_len(msg, cp, 6) || fqdn_print(ndo, msg, cp + 6, 0)?.is_none() {
                return Ok(None);
            }
            let priority = get_be_u16(msg, cp)?;
            let weight = get_be_u16(msg, cp + 2)?;
            let port = get_be_u16(msg, cp + 4)?;
            nd_print!(ndo, ":{port} {priority} {weight}")?;
        }
        T_AAAA => {
            let Ok(bytes) = get_bytes(msg, cp, 16) else {
                return Ok(None);
            };
            let mut addr = [0; 16];
            addr.copy_from_slice(bytes);
            nd_print!(ndo, " {}", addrtostr6(&addr))?;
        }
        T_A6 => {
            let Ok(pbit) = get_u8(msg, cp) else {
                return Ok(None);
            };
            // The prefix length counts the bytes of the address left out.
            let pbyte = usize::from(pbit & !7) / 8;
            if pbit > 128 {
                nd_print!(ndo, " {pbit}(bad plen)")?;
                return Ok(Some(rp));
            }
            if pbit < 128 {
                let mut addr = [0; 16];
                let suffix = get_bytes(msg, cp + 1, 16 - pbyte)?;
                for (to, &from) in addr.iter_mut().skip(pbyte).zip(suffix) {
                    *to = from;
                }
                nd_print!(ndo, " {pbit} {}", addrtostr6(&addr))?;
            }
            if pbit > 0 {
                nd_print!(ndo, " ")?;
                if fqdn_print(ndo, msg, cp + 1 + 16 - pbyte, 0)?.is_none() {
                    return Ok(None);
                }
            }
        }
        T_URI => {
            if len < 4 {
                nd_print!(ndo, " len {len} is too short (< 4)")?;
            } else {
                let priority = get_be_u16(msg, cp)?;
                let weight = get_be_u16(msg, cp + 2)?;
                nd_print!(ndo, " {priority} {weight} ")?;
                if !nd_printn(ndo, msg, cp + 4, u32::from(len) - 4)? {
                    return Ok(None);
                }
            }
        }
        T_OPT => {
            nd_print!(ndo, " UDPsize={class}")?;
            if opt_flags & 0x8000 != 0 {
                nd_print!(ndo, " DO")?;
            }
            if cp < rp {
                nd_print!(ndo, " [")?;
                let mut cp = cp;
                while cp < rp {
                    let Some(next) = eopt_print(ndo, msg, cp)? else {
                        return Ok(None);
                    };
                    cp = next;
                    if cp < rp {
                        nd_print!(ndo, ",")?;
                    }
                }
                nd_print!(ndo, "]")?;
            }
        }
        T_TSIG if ndo.vflag != 0 => return Ok(tsig_print(ndo, msg, cp)?.map(|()| rp)),
        _ => {}
    }
    // The original notes that this is not always right.
    Ok(Some(rp))
}

/// Prints the fields of a TSIG record at `cp`, or returns `None` when
/// they are cut. print-domain.c, ns_rprint.
fn tsig_print(ndo: &mut Netdissect, msg: &[u8], cp: usize) -> Result<Option<()>, Stop> {
    nd_print!(ndo, " ")?;
    let Some(cp) = fqdn_print(ndo, msg, cp, 0)? else {
        return Ok(None);
    };
    // The time signed has 6 bytes.
    let mut cp = cp + 6;
    let Ok(fudge) = get_be_u16(msg, cp) else {
        return Ok(None);
    };
    nd_print!(ndo, " fudge={fudge}")?;
    cp += 2;
    let Ok(maclen) = get_be_u16(msg, cp) else {
        return Ok(None);
    };
    nd_print!(ndo, " maclen={maclen}")?;
    cp += 2 + usize::from(maclen);
    for name in ["origid", "error", "otherlen"] {
        let Ok(value) = get_be_u16(msg, cp) else {
            return Ok(None);
        };
        nd_print!(ndo, " {name}={value}")?;
        cp += 2;
    }
    Ok(Some(()))
}

/// Prints `count` records from `cp` on, separated by commas, after
/// `prefix` when it is there. A section with a prefix needs a record
/// that starts in the data. Returns the position after the records, or
/// `None` when some of them are cut. print-domain.c, domain_print.
fn rr_section(
    ndo: &mut Netdissect,
    msg: &[u8],
    cp: usize,
    count: u32,
    prefix: Option<&str>,
    is_mdns: bool,
) -> Result<Option<usize>, Stop> {
    if count == 0 {
        return Ok(Some(cp));
    }
    if let Some(prefix) = prefix {
        if cp >= msg.len() {
            return Ok(None);
        }
        nd_print!(ndo, "{prefix}")?;
    }
    let Some(mut cp) = ns_rprint(ndo, msg, cp, is_mdns)? else {
        return Ok(None);
    };
    let mut count = count - 1;
    while cp < msg.len() && count > 0 {
        nd_print!(ndo, ",")?;
        let Some(next) = ns_rprint(ndo, msg, cp, is_mdns)? else {
            return Ok(None);
        };
        cp = next;
        count -= 1;
    }
    Ok((count == 0).then_some(cp))
}

/// The high bits of the response code in the OPT record of the
/// additional section, when the sections before it are in the data.
/// print-domain.c, domain_print.
fn opt_rcode_bits(
    msg: &[u8],
    qdcount: u32,
    ancount: u32,
    nscount: u32,
    arcount: u32,
) -> Option<u8> {
    let end = msg.len();
    let mut cp = HEADER_LEN;
    for _ in 0..qdcount {
        // QTYPE and QCLASS follow the name.
        cp = ns_nskip(msg, cp)? + 4;
        if cp >= end {
            return None;
        }
    }
    for _ in 0..ancount + nscount {
        // TYPE, CLASS and TTL follow the name.
        cp = ns_nskip(msg, cp)? + 8;
        let rdlen = get_be_u16(msg, cp).ok()?;
        cp += 2 + usize::from(rdlen);
        if cp >= end {
            return None;
        }
    }
    for _ in 0..arcount {
        cp = ns_nskip(msg, cp)?;
        let typ = get_be_u16(msg, cp).ok()?;
        cp += 4;
        // The extended code is the first byte of the TTL.
        let high = *msg.get(cp)?;
        if typ == T_OPT {
            return Some(high);
        }
        cp += 4;
        let rdlen = get_be_u16(msg, cp).ok()?;
        cp += 2 + usize::from(rdlen);
        if cp >= end {
            return None;
        }
    }
    None
}

/// Prints a DNS message of `length` bytes, over TCP with its length in
/// front, or multicast DNS. print-domain.c, domain_print.
pub fn domain_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    over_tcp: bool,
    is_mdns: bool,
) -> PrintResult {
    ndo.protocol = "domain";
    let mut bp = bp;
    let mut length = length;

    if over_tcp {
        // Two bytes with the length of the message come first, RFC 1035,
        // 4.2.2.
        if length < 2 {
            nd_print!(ndo, " [DNS over TCP: length {length} < 2]")?;
            return nd_print_invalid(ndo);
        }
        length -= 2;
        let prefix = get_be_u16(bp, 0)?;
        if u32::from(prefix) != length {
            nd_print!(ndo, " [prefix length({prefix}) != length({length})]")?;
            return nd_print_invalid(ndo);
        }
        bp = after(bp, 2);
        nd_print!(ndo, " ")?;
    }

    if length < HEADER_LEN as u32 {
        nd_print_protocol(ndo)?;
        nd_print!(ndo, " [length {length} < {HEADER_LEN}]")?;
        return nd_print_invalid(ndo);
    }
    if bp.len() < HEADER_LEN {
        return nd_print_trunc(ndo);
    }
    let id = get_be_u16(bp, 0)?;
    let flags = get_be_u16(bp, 2)?;
    let mut qdcount = u32::from(get_be_u16(bp, 4)?);
    let ancount = u32::from(get_be_u16(bp, 6)?);
    let nscount = u32::from(get_be_u16(bp, 8)?);
    let arcount = u32::from(get_be_u16(bp, 10)?);

    let mut rcode = flags & 0xf;
    if let Some(high) = opt_rcode_bits(bp, qdcount, ancount, nscount, arcount) {
        rcode |= u16::from(high) << 4;
    }
    let opcode = (flags >> 11) & 0xf;
    let ns_op = NS_OPS.get(usize::from(opcode)).copied().unwrap_or_default();
    let flag = |mask: u16, text: &'static str| if flags & mask != 0 { text } else { "" };

    let mut cp = HEADER_LEN;
    let answers = if flags & 0x8000 != 0 {
        // A response.
        let ra = if flags & 0x0080 != 0 { "" } else { "-" };
        nd_print!(
            ndo,
            "{id}{ns_op}{}{}{ra}{}{}",
            ns_rcode(rcode),
            flag(0x0400, "*"),
            flag(0x0200, "|"),
            flag(0x0020, "$")
        )?;
        if qdcount != 1 {
            nd_print!(ndo, " [{qdcount}q]")?;
        }
        // The questions show from -vv on.
        for i in 0..qdcount {
            if i != 0 {
                nd_print!(ndo, ",")?;
            }
            let next = if ndo.vflag > 1 {
                nd_print!(ndo, " q:")?;
                ns_qprint(ndo, bp, cp, is_mdns)?
            } else {
                ns_nskip(bp, cp).map(|cp| cp + 4)
            };
            let Some(next) = next else {
                return nd_print_trunc(ndo);
            };
            cp = next;
        }
        nd_print!(ndo, " {ancount}/{nscount}/{arcount}")?;
        true
    } else {
        // A request.
        nd_print!(ndo, "{id}{ns_op}{}{}", flag(0x0100, "+"), flag(0x0010, "%"))?;
        if flags & 0x6cf != 0 {
            nd_print!(ndo, " [b2&3=0x{flags:x}]")?;
        }
        if opcode == IQUERY {
            if qdcount != 0 {
                nd_print!(ndo, " [{qdcount}q]")?;
            }
            if ancount != 1 {
                nd_print!(ndo, " [{ancount}a]")?;
            }
        } else {
            if ancount != 0 {
                nd_print!(ndo, " [{ancount}a]")?;
            }
            if qdcount != 1 {
                nd_print!(ndo, " [{qdcount}q]")?;
            }
        }
        if nscount != 0 {
            nd_print!(ndo, " [{nscount}n]")?;
        }
        if arcount != 0 {
            nd_print!(ndo, " [{arcount}au]")?;
        }

        if qdcount > 0 {
            loop {
                let Some(next) = ns_qprint(ndo, bp, cp, is_mdns)? else {
                    return nd_print_trunc(ndo);
                };
                cp = next;
                qdcount -= 1;
                if cp >= bp.len() || qdcount == 0 {
                    break;
                }
            }
        }
        if qdcount != 0 {
            return nd_print_trunc(ndo);
        }
        // The other sections of a request show from -vv on.
        ndo.vflag > 1
    };

    if answers {
        let Some(next) = rr_section(ndo, bp, cp, ancount, None, is_mdns)? else {
            return nd_print_trunc(ndo);
        };
        cp = next;
    }
    // The authority and additional sections show from -vv on.
    if ndo.vflag > 1 {
        for (count, prefix) in [(nscount, " ns:"), (arcount, " ar:")] {
            let Some(next) = rr_section(ndo, bp, cp, count, Some(prefix), is_mdns)? else {
                return nd_print_trunc(ndo);
            };
            cp = next;
        }
    }
    nd_print!(ndo, " ({length})")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    /// The quoted strings of the C array `name`.
    fn c_strings<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        let start = source.find(&format!("{name}[] = {{")).expect(name);
        let body = &source[start..];
        let body = &body[..body.find("};").expect("end")];
        body.split('"').skip(1).step_by(2).collect()
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let header = read("nameser.h");
        let defines = c_defines(&header);
        for (name, value) in rust_constants(include_str!("print_domain.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let source = read("print-domain.c");
        for (table, name) in [
            (values(NS_TYPE2STR), "ns_type2str"),
            (values(NS_CLASS2STR), "ns_class2str"),
            (values(EDNS_OPT2STR), "edns_opt2str"),
            (values(DAU_ALG2STR), "dau_alg2str"),
            (values(DHU_ALG2STR), "dhu_alg2str"),
            (values(N3U_ALG2STR), "n3u_alg2str"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
        assert_eq!(NS_OPS.to_vec(), c_strings(&source, "ns_ops"));
        assert_eq!(NS_RESP.to_vec(), c_strings(&source, "ns_resp"));
    }

    /// The output of domain_print with -n, the given level of -v and the
    /// transport.
    fn dns(bp: &[u8], length: u32, vflag: u32, over_tcp: bool, is_mdns: bool) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let result = domain_print(&mut ndo, bp, length, over_tcp, is_mdns);
            if let Err(Stop::Truncated) = result {
                let protocol = ndo.protocol;
                nd_print!(ndo, " [|{protocol}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// A message with the header fields and the rest.
    fn message(id: u16, flags: u16, counts: [u16; 4], rest: &[u8]) -> Vec<u8> {
        let mut bp = Vec::new();
        for field in [id, flags].into_iter().chain(counts) {
            bp.extend_from_slice(&field.to_be_bytes());
        }
        bp.extend_from_slice(rest);
        bp
    }

    const EXAMPLE_A: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01";

    /// A root OPT record with the UDP size, the TTL and the options.
    fn opt(size: u16, ttl: u32, options: &[u8]) -> Vec<u8> {
        let mut rr = vec![0, 0, 41];
        rr.extend_from_slice(&size.to_be_bytes());
        rr.extend_from_slice(&ttl.to_be_bytes());
        rr.extend_from_slice(&(options.len() as u16).to_be_bytes());
        rr.extend_from_slice(options);
        rr
    }

    #[test]
    fn queries_and_answers() {
        // dns_udp.out.
        let bp = message(13784, 0x0100, [1, 0, 0, 0], EXAMPLE_A);
        assert_eq!(dns(&bp, 29, 0, false, false), "13784+ A? example.com. (29)");
        // edns-opts.out, the sections after the questions show with -vv.
        let mut rest = EXAMPLE_A.to_vec();
        rest.extend(opt(12345, 0x8000, b""));
        let bp = message(47424, 0x0100, [1, 0, 0, 1], &rest);
        assert_eq!(
            dns(&bp, 40, 2, false, false),
            "47424+ [1au] A? example.com. ar: . OPT UDPsize=12345 DO (40)"
        );
        assert_eq!(
            dns(&bp, 40, 0, false, false),
            "47424+ [1au] A? example.com. (40)"
        );
        // An answer with a pointer to the question.
        let mut rest = EXAMPLE_A.to_vec();
        rest.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 1]);
        let bp = message(7, 0x8180, [1, 1, 0, 0], &rest);
        assert_eq!(
            dns(&bp, bp.len() as u32, 0, false, false),
            "7 1/0/0 A 192.0.2.1 (45)"
        );
        assert_eq!(
            dns(&bp, bp.len() as u32, 3, false, false),
            "7 q: A? example.com. 1/0/0 example.com. [1h] A 192.0.2.1 (45)"
        );
    }

    #[test]
    fn response_codes_and_flags() {
        // dns-badvers.out, the OPT record extends the response code.
        let mut rest = vec![0, 0, 1, 0, 1];
        rest.extend(opt(4096, 0x0100_0000, b""));
        let bp = message(36787, 0x8000, [1, 0, 0, 1], &rest);
        assert_eq!(dns(&bp, 28, 0, false, false), "36787 BadVers- 0/0/1 (28)");
        // Two codes have no space in the original, the ones after the
        // table show their number.
        assert_eq!(ns_rcode(17), "Resp17");
        assert_eq!(ns_rcode(23), " BadCookie");
        assert_eq!(ns_rcode(100), " Resp100");
        // AA, TC and AD of a response, RD, CD and the reserved bits of a
        // request.
        let bp = message(1, 0x86a0 | 0x0080 | 3, [1, 0, 0, 0], EXAMPLE_A);
        assert_eq!(dns(&bp, 29, 0, false, false), "1 NXDomain*|$ 0/0/0 (29)");
        let bp = message(1, 0x0110 | 0x0040, [1, 0, 0, 0], EXAMPLE_A);
        assert_eq!(
            dns(&bp, 29, 0, false, false),
            "1+% [b2&3=0x150] A? example.com. (29)"
        );
    }

    #[test]
    fn multicast_dns_shows_the_class_bits() {
        let mut rest = b"\x05local\x00\x00\x0c\x80\x01".to_vec();
        let bp = message(0, 0, [1, 0, 0, 0], &rest);
        assert_eq!(dns(&bp, 23, 0, false, true), "0 PTR (QU)? local. (23)");
        rest[9] = 0;
        let bp = message(0, 0, [1, 0, 0, 0], &rest);
        assert_eq!(dns(&bp, 23, 0, false, true), "0 PTR (QM)? local. (23)");
        // Without multicast the bit belongs to the class.
        rest[9] = 0x80;
        let bp = message(0, 0, [1, 0, 0, 0], &rest);
        assert_eq!(
            dns(&bp, 23, 0, false, false),
            "0 PTR (Class 32769)? local. (23)"
        );
    }

    #[test]
    fn edns_options() {
        // edns-opts-v.out.
        let mut rest = EXAMPLE_A.to_vec();
        let options = [
            &[0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2][..],
            &[0, 11, 0, 2, 1, 44],
            &[0, 5, 0, 3, 8, 99, 254],
            &[0, 12, 0, 3, 0, 0, 0],
        ]
        .concat();
        rest.extend(opt(512, 0, &options));
        let bp = message(1, 0x0100, [1, 0, 0, 1], &rest);
        assert_eq!(
            dns(&bp, bp.len() as u32, 2, false, false),
            "1+ [1au] A? example.com. ar: . OPT UDPsize=512 [ECS 192.0.2.0/24/0,\
             KEEPALIVE 30.0 sec,DAU RSASHA256 Alg_99 PRIVATEOID,PADDING (3)] (71)"
        );
        // A subnet whose source length disagrees with the address. Both
        // eopt_print and nd_print_invalid print a space.
        let mut rest = EXAMPLE_A.to_vec();
        rest.extend(opt(512, 0, &[0, 8, 0, 7, 0, 1, 25, 0, 192, 0, 2]));
        let bp = message(1, 0x0100, [1, 0, 0, 1], &rest);
        let text = dns(&bp, bp.len() as u32, 2, false, false);
        assert!(text.ends_with("[ECS  (invalid)] (51)"), "{text}");
    }

    #[test]
    fn bad_names() {
        // dns_fwdptr.out, a pointer must go backwards.
        let bp = message(1, 0x0100, [1, 0, 0, 0], &[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(dns(&bp, 18, 0, false, false), "1+ A? <BAD PTR> [|domain]");
        // dns-badlabel.out, the reserved label type.
        let bp = message(1, 0x0100, [1, 0, 0, 0], &[0x80, 0, 1, 0, 1]);
        assert_eq!(dns(&bp, 17, 0, false, false), "1+ [|domain]");
        // ns_nskip refuses the name before fqdn_print sees it, a pointer
        // gets past ns_nskip. The flags of the header are a reserved label.
        let bp = message(1, 0x8100, [1, 0, 0, 0], &[0xc0, 2, 0, 1, 0, 1]);
        assert_eq!(
            dns(&bp, 18, 2, false, false),
            "1- q: A? <BAD LABEL TYPE> [|domain]"
        );
        // The identifier is an extended label type other than a bit string.
        let bp = message(0x4200, 0x8100, [1, 0, 0, 0], &[0xc0, 0, 0, 1, 0, 1]);
        assert_eq!(
            dns(&bp, 18, 2, false, false),
            "16896- q: A? <ELT 2> [|domain]"
        );
    }

    #[test]
    fn bit_string_labels_are_hexadecimal() {
        // From blabel_print, 12 bits show as three digits.
        let rest = [0x41, 12, 0xab, 0xcd, 0, 0, 1, 0, 1];
        let bp = message(1, 0x0100, [1, 0, 0, 0], &rest);
        assert_eq!(dns(&bp, 21, 0, false, false), "1+ A? \\[xabc/12]. (21)");
        assert_eq!(ns_nskip(&rest, 0), Some(5));
        // A length of 0 means 256 bits.
        assert_eq!(ns_nskip(&[0x41, 0], 0), None);
        let mut long = vec![0x41, 0];
        long.extend([0; 33]);
        assert_eq!(ns_nskip(&long, 0), Some(35));
    }

    #[test]
    fn tcp_length_prefix() {
        // dns_tcp.out.
        let mut bp = 29u16.to_be_bytes().to_vec();
        bp.extend(message(13784, 0x0100, [1, 0, 0, 0], EXAMPLE_A));
        assert_eq!(dns(&bp, 31, 0, true, false), " 13784+ A? example.com. (29)");
        assert_eq!(
            dns(&bp, 1, 0, true, false),
            " [DNS over TCP: length 1 < 2] (invalid)"
        );
        assert_eq!(
            dns(&bp, 32, 0, true, false),
            " [prefix length(29) != length(30)] (invalid)"
        );
    }

    #[test]
    fn short_and_cut_messages() {
        // dns-zlip-1.out.
        assert_eq!(
            dns(b"", 0, 0, false, false),
            "domain [length 0 < 12] (invalid)"
        );
        let bp = message(13784, 0x0100, [1, 0, 0, 0], EXAMPLE_A);
        assert_eq!(dns(&bp[..11], 29, 0, false, false), " [|domain]");
        assert_eq!(dns(&bp[..20], 29, 0, false, false), "13784+ [|domain]");
    }
}

/// Proofs for the Kani model checker.
#[cfg(kani)]
mod proofs {
    use super::*;

    const MAX: usize = 12;

    /// Skipping a name never panics, moves forward and ends at most one
    /// byte past the data, after a compression pointer.
    #[kani::proof]
    #[kani::unwind(14)]
    fn ns_nskip_stays_inside() {
        let buf: [u8; MAX] = kani::any();
        let len = kani::any_where(|&len: &usize| len <= MAX);
        let msg = buf.get(..len).unwrap_or_default();
        let cp = kani::any();
        if let Some(end) = ns_nskip(msg, cp) {
            assert!(cp < end && end <= len + 1);
        }
    }
}
