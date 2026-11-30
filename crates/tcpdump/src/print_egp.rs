// Copyright (c) 1991, 1992, 1993, 1994, 1995, 1996
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms are permitted
// provided that the above copyright notice and this paragraph are
// duplicated in all such forms and that any documentation,
// advertising materials, and other materials related to such
// distribution and use acknowledge that the software was developed
// by the University of California, Lawrence Berkeley Laboratory,
// Berkeley, CA.  The name of the University may not be used to
// endorse or promote products derived from this software without
// specific prior written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// Initial contribution from Jeff Honig (jch@MITCHELL.CIT.CORNELL.EDU).
//
// specification: RFC 827

//! The Exterior Gateway Protocol of RFC 827. print-egp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ipaddr_string, ipaddr_string};
use crate::extract::{get_be_u16, get_bytes, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Cmp, Invalid, Netdissect, PrintResult, nd_icheckmsg_u, nd_print};
use crate::util_print::{nd_print_invalid, nd_print_protocol_caps, tok2str};

const EGP_VERSION: u8 = 2;

/// The size of struct egp_packet.
const EGP_SIZE: u32 = 16;

/// The offsets of the fields of struct egp_packet.
mod field {
    pub const VERSION: usize = 0;
    pub const TYPE: usize = 1;
    pub const CODE: usize = 2;
    pub const STATUS: usize = 3;
    pub const AS: usize = 6;
    pub const SEQUENCE: usize = 8;
    pub const HELLO: usize = 10;
    pub const INTGW: usize = 10;
    pub const EXTGW: usize = 11;
    pub const REASON: usize = 10;
    pub const POLL: usize = 12;
    pub const SOURCENET: usize = 12;
}

const EGPT_ACQUIRE: u8 = 3;
const EGPT_REACH: u8 = 5;
const EGPT_POLL: u8 = 2;
const EGPT_UPDATE: u8 = 1;
const EGPT_ERROR: u8 = 8;

const EGPC_REQUEST: u8 = 0;
const EGPC_CONFIRM: u8 = 1;
const EGPC_REFUSE: u8 = 2;
const EGPC_CEASE: u8 = 3;
const EGPC_CEASEACK: u8 = 4;
const EGPC_HELLO: u8 = 0;
const EGPC_HEARDU: u8 = 1;

const EGPS_UNSPEC: u8 = 0;
const EGPS_ACTIVE: u8 = 1;
const EGPS_PASSIVE: u8 = 2;
const EGPS_NORES: u8 = 3;
const EGPS_ADMIN: u8 = 4;
const EGPS_GODOWN: u8 = 5;
const EGPS_PARAM: u8 = 6;
const EGPS_PROTO: u8 = 7;
const EGPS_INDET: u8 = 0;
const EGPS_UP: u8 = 1;
const EGPS_DOWN: u8 = 2;
const EGPS_UNSOL: u8 = 0x80;

const EGPR_UNSPEC: u16 = 0;
const EGPR_BADHEAD: u16 = 1;
const EGPR_BADDATA: u16 = 2;
const EGPR_NOREACH: u16 = 3;
const EGPR_XSPOLL: u16 = 4;
const EGPR_NORESP: u16 = 5;
const EGPR_UVERSION: u16 = 6;

const EGP_TYPE_STR: &[(u8, &str)] = &[
    (EGPT_ACQUIRE, "acquire"),
    (EGPT_REACH, "reach"),
    (EGPT_POLL, "poll"),
    (EGPT_UPDATE, "update"),
    (EGPT_ERROR, "error"),
];

const EGP_ACQUIRE_CODES_STR: &[(u8, &str)] = &[
    (EGPC_REQUEST, "request"),
    (EGPC_CONFIRM, "confirm"),
    (EGPC_REFUSE, "refuse"),
    (EGPC_CEASE, "cease"),
    (EGPC_CEASEACK, "cease_ack"),
];

const EGP_ACQUIRE_STATUS_STR: &[(u8, &str)] = &[
    (EGPS_UNSPEC, "unspecified"),
    (EGPS_ACTIVE, "active_mode"),
    (EGPS_PASSIVE, "passive_mode"),
    (EGPS_NORES, "insufficient_resources"),
    (EGPS_ADMIN, "administratively_prohibited"),
    (EGPS_GODOWN, "going_down"),
    (EGPS_PARAM, "parameter_violation"),
    (EGPS_PROTO, "protocol_violation"),
];

const EGP_REACH_CODES_STR: &[(u8, &str)] = &[(EGPC_HELLO, "hello"), (EGPC_HEARDU, "i-h-u")];

const EGP_STATUS_UPDOWN_STR: &[(u8, &str)] = &[
    (EGPS_INDET, "indeterminate"),
    (EGPS_UP, "up"),
    (EGPS_DOWN, "down"),
];

const EGP_REASONS_STR: &[(u16, &str)] = &[
    (EGPR_UNSPEC, "unspecified"),
    (EGPR_BADHEAD, "bad_EGP_header_format"),
    (EGPR_BADDATA, "bad_EGP_data_field_format"),
    (EGPR_NOREACH, "reachability_info_unavailable"),
    (EGPR_XSPOLL, "excessive_polling_rate"),
    (EGPR_NORESP, "no_response"),
    (EGPR_UVERSION, "unsupported_version"),
];

/// The name of `value` in `table`, or the number.
fn name_or_number(table: &[(u8, &'static str)], value: u8) -> String {
    tok2str(table, value).map_or_else(|| value.to_string(), str::to_owned)
}

/// The macros of netinet/in.h for the class of an address in host order.
fn in_classa(addr: u32) -> bool {
    addr & 0x8000_0000 == 0
}

fn in_classb(addr: u32) -> bool {
    addr & 0xc000_0000 == 0x8000_0000
}

fn in_classc(addr: u32) -> bool {
    addr & 0xe000_0000 == 0xc000_0000
}

/// The address that the original prints from the memory of the integer
/// `addr`. The expected outputs come from a little-endian machine, where
/// the first byte in memory is the lowest one.
fn memory_addr(ndo: &Netdissect, addr: u32) -> String {
    ipaddr_string(ndo, addr.to_le_bytes())
}

/// Prints the gateways and the networks they reach after the header of
/// an update of `length` bytes. print-egp.c, egpnr_print.
fn egpnr_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<(), Invalid> {
    // The source network is loaded in network order and then classed as
    // if it were in host order, like the original does.
    let mut source = [0; 4];
    source.copy_from_slice(get_bytes(bp, field::SOURCENET, 4)?);
    let addr = u32::from_le_bytes(source);
    let (net, netlen) = if in_classa(addr) {
        (addr & 0xff00_0000, 1)
    } else if in_classb(addr) {
        (addr & 0xffff_0000, 2)
    } else if in_classc(addr) {
        (addr & 0xffff_ff00, 3)
    } else {
        (0, 0)
    };
    let mut cp = EGP_SIZE as usize;
    let mut length = length - EGP_SIZE;
    let intgw = u32::from(get_u8(bp, field::INTGW)?);
    let extgw = u32::from(get_u8(bp, field::EXTGW)?);
    for gateways in 0..intgw + extgw {
        // The host part of the address of the gateway. Without a class
        // the switch of the original reads none of its 4 bytes.
        nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, 4 - netlen)?;
        tcheck_len_longjmp(bp, cp, (4 - netlen) as usize)?;
        let mut addr = 0;
        for _ in 0..if netlen == 0 { 0 } else { 4 - netlen } {
            addr = addr << 8 | u32::from(get_u8(bp, cp)?);
            cp += 1;
        }
        addr |= net;
        length -= 4 - netlen;
        nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, 1)?;
        let mut distances = get_u8(bp, cp)?;
        cp += 1;
        length -= 1;
        let side = if gateways < intgw { "int" } else { "ext" };
        let gateway = memory_addr(ndo, addr);
        nd_print!(ndo, " {side} {gateway} ")?;
        let mut comma = "";
        nd_print!(ndo, "(")?;
        while distances != 0 {
            nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, 2)?;
            nd_print!(ndo, "{comma}d{}:", get_u8(bp, cp)?)?;
            cp += 1;
            comma = ", ";
            let mut networks = get_u8(bp, cp)?;
            cp += 1;
            length -= 2;
            while networks != 0 {
                // The network number, with as many bytes as its class.
                nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, 1)?;
                let mut addr = u32::from(get_u8(bp, cp)?) << 24;
                cp += 1;
                length -= 1;
                if in_classb(addr) {
                    nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, 1)?;
                    addr |= u32::from(get_u8(bp, cp)?) << 16;
                    cp += 1;
                    length -= 1;
                } else if !in_classa(addr) {
                    nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, 2)?;
                    addr |= u32::from(get_u8(bp, cp)?) << 16;
                    cp += 1;
                    addr |= u32::from(get_u8(bp, cp)?) << 8;
                    cp += 1;
                    length -= 2;
                }
                let network = memory_addr(ndo, addr);
                nd_print!(ndo, " {network}")?;
                networks -= 1;
            }
            distances -= 1;
        }
        nd_print!(ndo, ")")?;
    }
    Ok(())
}

/// Prints an EGP message of `length` bytes. print-egp.c, egp_print.
pub fn egp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "egp";
    nd_print_protocol_caps(ndo)?;
    match egp_message(ndo, bp, length) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => nd_print_invalid(ndo),
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

fn egp_message(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<(), Invalid> {
    nd_icheckmsg_u(ndo, "length", length, Cmp::Lt, EGP_SIZE)?;
    let version = get_u8(bp, field::VERSION)?;
    nd_icheckmsg_u(ndo, "version", version.into(), Cmp::Ne, EGP_VERSION.into())?;
    tcheck_len_longjmp(bp, 0, EGP_SIZE as usize)?;
    nd_print!(ndo, "v{version}")?;
    if ndo.vflag == 0 {
        nd_print!(ndo, ", length {length}")?;
        return Ok(());
    }
    let (asn, sequence) = (get_be_u16(bp, field::AS)?, get_be_u16(bp, field::SEQUENCE)?);
    nd_print!(ndo, ", AS {asn}, seq {sequence}, length {length}")?;

    let ty = get_u8(bp, field::TYPE)?;
    match tok2str(EGP_TYPE_STR, ty) {
        Some(name) => nd_print!(ndo, ", {name}")?,
        None => nd_print!(ndo, ", [type {ty}]")?,
    }
    let code = get_u8(bp, field::CODE)?;
    let mut status = get_u8(bp, field::STATUS)?;
    match ty {
        EGPT_ACQUIRE => {
            match tok2str(EGP_ACQUIRE_CODES_STR, code) {
                Some(name) => nd_print!(ndo, " {name}")?,
                None => nd_print!(ndo, " [code {code}]")?,
            }
            match code {
                EGPC_REQUEST | EGPC_CONFIRM => {
                    match status {
                        EGPS_UNSPEC | EGPS_ACTIVE | EGPS_PASSIVE => {
                            let name = name_or_number(EGP_ACQUIRE_STATUS_STR, status);
                            nd_print!(ndo, " {name}")?;
                        }
                        _ => nd_print!(ndo, " [status {status}]")?,
                    }
                    let (hello, poll) =
                        (get_be_u16(bp, field::HELLO)?, get_be_u16(bp, field::POLL)?);
                    nd_print!(ndo, " hello:{hello} poll:{poll}")?;
                }
                EGPC_REFUSE | EGPC_CEASE | EGPC_CEASEACK => match status {
                    EGPS_UNSPEC | EGPS_NORES | EGPS_ADMIN | EGPS_GODOWN | EGPS_PARAM
                    | EGPS_PROTO => {
                        let name = name_or_number(EGP_ACQUIRE_STATUS_STR, status);
                        nd_print!(ndo, " {name}")?;
                    }
                    // The original leaves out the space here.
                    _ => nd_print!(ndo, "[status {status}]")?,
                },
                _ => {}
            }
        }
        EGPT_REACH => {
            match tok2str(EGP_REACH_CODES_STR, code) {
                Some(name) => nd_print!(ndo, " {name}")?,
                None => nd_print!(ndo, " [reach code {code}]")?,
            }
            if matches!(code, EGPC_HELLO | EGPC_HEARDU) {
                let state = name_or_number(EGP_STATUS_UPDOWN_STR, status);
                nd_print!(ndo, " state:{state}")?;
            }
        }
        EGPT_POLL => {
            let state = name_or_number(EGP_STATUS_UPDOWN_STR, status);
            nd_print!(ndo, " state:{state}")?;
            let net = get_ipaddr_string(ndo, bp, field::SOURCENET)?;
            nd_print!(ndo, " net:{net}")?;
        }
        EGPT_UPDATE => {
            if status & EGPS_UNSOL != 0 {
                status &= !EGPS_UNSOL;
                nd_print!(ndo, " unsolicited")?;
            }
            let state = name_or_number(EGP_STATUS_UPDOWN_STR, status);
            nd_print!(ndo, " state:{state}")?;
            let net = get_ipaddr_string(ndo, bp, field::SOURCENET)?;
            let (intgw, extgw) = (get_u8(bp, field::INTGW)?, get_u8(bp, field::EXTGW)?);
            nd_print!(ndo, " {net} int {intgw} ext {extgw}")?;
            egpnr_print(ndo, bp, length)?;
        }
        EGPT_ERROR => {
            let state = name_or_number(EGP_STATUS_UPDOWN_STR, status);
            nd_print!(ndo, " state:{state}")?;
            let reason = get_be_u16(bp, field::REASON)?;
            match tok2str(EGP_REASONS_STR, reason) {
                Some(name) => nd_print!(ndo, " {name}")?,
                None => nd_print!(ndo, " [reason {reason}]")?,
            }
        }
        _ => {}
    }
    Ok(())
}
