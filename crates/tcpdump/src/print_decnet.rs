// Copyright (c) 1992, 1993, 1994, 1995, 1996, 1997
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

//! DECnet Phase IV routing and NSP messages. print-decnet.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_le_u16, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Invalid, Netdissect, PrintResult, nd_print};
use crate::print::nd_default_print;
use crate::util_print::{nd_print_invalid, tok2str_or_else};

// The fields of a node address.
const AREAMASK: u16 = 0o176000;
const AREASHIFT: u16 = 10;
const NODEMASK: u16 = 0o1777;

// The route flags of a data packet.
const RMF_MASK: u8 = 7;
const RMF_SHORT: u8 = 2;
const RMF_LONG: u8 = 6;
const RMF_RQR: u8 = 0o10;
const RMF_RTS: u8 = 0o20;
const RMF_IE: u8 = 0o40;
const RMF_FVER: u8 = 0o100;
const RMF_PAD: u8 = 0o200;
const RMF_PADMASK: u8 = 0o177;

const VIS_MASK: u8 = 0o77;

// The route flags of a control packet.
const RMF_CTLMASK: u8 = 0o17;
const RMF_CTLMSG: u8 = 1;
const RMF_INIT: u8 = 1;
const RMF_VER: u8 = 3;
const RMF_TEST: u8 = 5;
const RMF_L1ROUT: u8 = 7;
const RMF_L2ROUT: u8 = 0o11;
const RMF_RHELLO: u8 = 0o13;
const RMF_EHELLO: u8 = 0o15;

// The routing layer information of an initialization message.
const TI_L2ROUT: u8 = 1;
const TI_L1ROUT: u8 = 2;
const TI_ENDNODE: u8 = 3;
const TI_VERIF: u8 = 4;
const TI_BLOCK: u8 = 0o10;

// The routing layer information of a hello message.
const II_L2ROUT: u8 = 1;
const II_L1ROUT: u8 = 2;
const II_ENDNODE: u8 = 3;
const II_VERIF: u8 = 4;
const II_NOMCAST: u8 = 0o40;
const II_BLOCK: u8 = 0o100;
const II_TYPEMASK: u8 = 3;

// The message flags of NSP.
const NSP_TYPEMASK: u8 = 0o14;
const NSP_SUBMASK: u8 = 0o160;

const MFT_DATA: u8 = 0;
const MFT_ACK: u8 = 0o4;
const MFT_CTL: u8 = 0o10;

const MFS_ILS: u8 = 0o20;
const MFS_BOM: u8 = 0o40;
const MFS_MOM: u8 = 0;
const MFS_EOM: u8 = 0o100;
const MFS_INT: u8 = 0o40;

const MFS_DACK: u8 = 0;
const MFS_IACK: u8 = 0o20;
const MFS_CACK: u8 = 0o40;

const MFS_CI: u8 = 0o20;
const MFS_CC: u8 = 0o40;
const MFS_DI: u8 = 0o60;
const MFS_DC: u8 = 0o100;
const MFS_RCI: u8 = 0o140;

// The acknowledgement and sequence number fields.
const SGQ_ACK: u16 = 0o100000;
const SGQ_NAK: u16 = 0o110000;
const SGQ_OACK: u16 = 0o120000;
const SGQ_ONAK: u16 = 0o130000;
const SGQ_MASK: u16 = 0o7777;

// The flags of a link service message.
const LSM_MASK: u8 = 3;
const LSM_NOCHANGE: u8 = 0;
const LSM_DONOTSEND: u8 = 1;
const LSM_SEND: u8 = 2;

const LSI_MASK: u8 = 0o14;
const LSI_DATA: u8 = 0;
const LSI_INTR: u8 = 4;

// The services and the version of a connect message.
const COS_MASK: u8 = 0o14;
const COS_SEGMENT: u8 = 0o4;
const COS_MESSAGE: u8 = 0o10;

const COI_MASK: u8 = 3;
const COI_32: u8 = 0;
const COI_31: u8 = 1;
const COI_40: u8 = 2;

// The reason codes of a disconnect message.
const DC_NOLINK: u16 = 41;
const DC_COMPLETE: u16 = 42;

const DI_SHUT: u16 = 3;
const DI_TPA: u16 = 8;
const DI_PROTOCOL: u16 = 7;
const DI_LOCALRESRC: u16 = 32;
const DI_REMUSERRESRC: u16 = 33;
const DI_BADACCNT: u16 = 36;
const DI_BADIMAGE: u16 = 43;
const DI_SERVMISMATCH: u16 = 54;

const UC_OBJREJECT: u16 = 0;
const UC_RESOURCES: u16 = 1;
const UC_NOSUCHNODE: u16 = 2;
const UC_NOSUCHOBJ: u16 = 4;
const UC_INVOBJFORMAT: u16 = 5;
const UC_OBJTOOBUSY: u16 = 6;
const UC_USERABORT: u16 = 9;
const UC_INVNODEFORMAT: u16 = 10;
const UC_LOCALSHUT: u16 = 11;
const UC_ACCESSREJECT: u16 = 34;
const UC_NORESPONSE: u16 = 38;
const UC_UNREACHABLE: u16 = 39;

// The sizes of the structures of the original. The fields are read at
// their offsets, which the comments name.
const SHORTHDR_SIZE: u32 = 6;
const LONGHDR_SIZE: u32 = 21;
const INITMSG_SIZE: u32 = 12;
const VERIFMSG_SIZE: u32 = 4;
const TESTMSG_SIZE: u32 = 4;
const L1ROUT_SIZE: u32 = 4;
const L2ROUT_SIZE: u32 = 4;
const RHELLOMSG_SIZE: u32 = 18;
const EHELLOMSG_SIZE: u32 = 32;
const NSPHDR_SIZE: u32 = 5;
const SEGHDR_SIZE: u32 = 11;
const MINSEGHDR_SIZE: u32 = 7;
const LSMSG_SIZE: u32 = 2;
const ACKMSG_SIZE: u32 = 9;
const CIMSG_SIZE: u32 = 9;
const CCMSG_SIZE: u32 = 10;
const DIMSG_SIZE: u32 = 8;

const REASON2STR: &[(u16, &str)] = &[
    (UC_OBJREJECT, "object rejected connect"),
    (UC_RESOURCES, "insufficient resources"),
    (UC_NOSUCHNODE, "unrecognized node name"),
    (DI_SHUT, "node is shutting down"),
    (UC_NOSUCHOBJ, "unrecognized object"),
    (UC_INVOBJFORMAT, "invalid object name format"),
    (UC_OBJTOOBUSY, "object too busy"),
    (DI_PROTOCOL, "protocol error discovered"),
    (DI_TPA, "third party abort"),
    (UC_USERABORT, "user abort"),
    (UC_INVNODEFORMAT, "invalid node name format"),
    (UC_LOCALSHUT, "local node shutting down"),
    (DI_LOCALRESRC, "insufficient local resources"),
    (DI_REMUSERRESRC, "insufficient remote user resources"),
    (UC_ACCESSREJECT, "invalid access control information"),
    (DI_BADACCNT, "bad ACCOUNT information"),
    (UC_NORESPONSE, "no response from object"),
    (UC_UNREACHABLE, "node unreachable"),
    (DC_NOLINK, "no link terminate"),
    (DC_COMPLETE, "disconnect complete"),
    (DI_BADIMAGE, "bad image data in connect"),
    (DI_SERVMISMATCH, "cryptographic service mismatch"),
];

/// A node address as area and node. addrtoname.c, dnaddr_string, which
/// calls print-decnet.c, dnnum_string.
fn dnaddr_string(dnaddr: u16) -> String {
    format!("{}.{}", (dnaddr & AREAMASK) >> AREASHIFT, dnaddr & NODEMASK)
}

/// The jump to the label `invalid` when a message is shorter than its
/// structure.
fn need(length: u32, size: u32) -> Result<(), Invalid> {
    if length < size {
        Err(Invalid::Jump)
    } else {
        Ok(())
    }
}

/// Prints a DECnet packet. `ap` starts with the packet length before the
/// route header. print-decnet.c, decnet_print.
pub fn decnet_print(ndo: &mut Netdissect, ap: &[u8], length: u32, caplen: u32) -> PrintResult {
    ndo.protocol = "decnet";
    match decnet(ndo, ap, length, caplen) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => nd_print_invalid(ndo),
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

fn decnet(ndo: &mut Netdissect, ap: &[u8], length: u32, caplen: u32) -> Result<(), Invalid> {
    if length < SHORTHDR_SIZE {
        nd_print!(ndo, " (length {length} < {SHORTHDR_SIZE})")?;
        return Err(Invalid::Jump);
    }
    let pktlen = u32::from(get_le_u16(ap, 0)?);
    if pktlen < SHORTHDR_SIZE {
        nd_print!(ndo, " (pktlen {pktlen} < {SHORTHDR_SIZE})")?;
        return Err(Invalid::Jump);
    }
    if pktlen > length {
        nd_print!(ndo, " (pktlen {pktlen} > {length})")?;
        return Err(Invalid::Jump);
    }
    let (mut ap, mut length, mut caplen) = (ap, pktlen, caplen);
    let mut mflags = get_u8(ap, 2)?;
    if mflags & RMF_PAD != 0 {
        // Pad bytes of some sort before the route header.
        let padlen = u32::from(mflags & RMF_PADMASK);
        if ndo.vflag != 0 {
            nd_print!(ndo, "[pad:{padlen}] ")?;
        }
        if length < padlen + 2 {
            nd_print!(ndo, " (length {length} < {})", padlen + 2)?;
            return Err(Invalid::Jump);
        }
        tcheck_len_longjmp(ap, 2, padlen as usize)?;
        ap = after(ap, padlen as usize);
        length -= padlen;
        caplen = caplen.saturating_sub(padlen);
        mflags = get_u8(ap, 2)?;
    }
    let rh = after(ap, 2);

    if mflags & RMF_FVER != 0 {
        nd_print!(ndo, "future-version-decnet")?;
        nd_default_print(ndo, ap, length.min(caplen))?;
        return Ok(());
    }
    if mflags & RMF_CTLMSG != 0 {
        return print_decnet_ctlmsg(ndo, rh, length, caplen);
    }

    let (dst, src, hops, nsplen) = match mflags & RMF_MASK {
        RMF_LONG => {
            if length < LONGHDR_SIZE {
                nd_print!(ndo, " (length {length} < {LONGHDR_SIZE})")?;
                return Err(Invalid::Jump);
            }
            tcheck_len_longjmp(rh, 0, LONGHDR_SIZE as usize)?;
            // lg_dst and lg_src, the node addresses after the HIORD
            // prefix, and lg_visits.
            let dst = get_le_u16(rh, 7)?;
            let src = get_le_u16(rh, 15)?;
            let hops = u32::from(get_u8(rh, 18)?);
            (dst, src, hops, length - LONGHDR_SIZE)
        }
        RMF_SHORT => {
            // sh_dst, sh_src and sh_visits.
            let dst = get_le_u16(rh, 1)?;
            let src = get_le_u16(rh, 3)?;
            let hops = u32::from(get_u8(rh, 5)? & VIS_MASK) + 1;
            // The original checks no length here and the subtraction wraps
            // after pad bytes. print-decnet.c, decnet_print.
            (dst, src, hops, length.wrapping_sub(SHORTHDR_SIZE))
        }
        _ => {
            nd_print!(ndo, "unknown message flags under mask")?;
            nd_default_print(ndo, ap, length.min(caplen))?;
            return Ok(());
        }
    };
    let header = if mflags & RMF_MASK == RMF_LONG {
        LONGHDR_SIZE
    } else {
        SHORTHDR_SIZE
    };
    let nsp = after(rh, header as usize);

    nd_print!(
        ndo,
        "{} > {} {pktlen} ",
        dnaddr_string(src),
        dnaddr_string(dst)
    )?;
    if ndo.vflag != 0 {
        if mflags & RMF_RQR != 0 {
            nd_print!(ndo, "RQR ")?;
        }
        if mflags & RMF_RTS != 0 {
            nd_print!(ndo, "RTS ")?;
        }
        if mflags & RMF_IE != 0 {
            nd_print!(ndo, "IE ")?;
        }
        nd_print!(ndo, "{hops} hops ")?;
    }
    print_nsp(ndo, nsp, nsplen)
}

/// Prints a routing control message. `rh` starts with the route flags.
/// print-decnet.c, print_decnet_ctlmsg.
fn print_decnet_ctlmsg(
    ndo: &mut Netdissect,
    rh: &[u8],
    length: u32,
    caplen: u32,
) -> Result<(), Invalid> {
    let mflags = get_u8(rh, 0)?;
    match mflags & RMF_CTLMASK {
        RMF_INIT => {
            nd_print!(ndo, "init ")?;
            need(length, INITMSG_SIZE)?;
            tcheck_len_longjmp(rh, 0, INITMSG_SIZE as usize)?;
            // in_src, in_info, in_blksize, in_vers, in_eco, in_ueco and
            // in_hello.
            let src = get_le_u16(rh, 1)?;
            let info = get_u8(rh, 3)?;
            let blksize = get_le_u16(rh, 4)?;
            let vers = get_u8(rh, 6)?;
            let eco = get_u8(rh, 7)?;
            let ueco = get_u8(rh, 8)?;
            let hello = get_le_u16(rh, 9)?;
            print_t_info(ndo, info)?;
            nd_print!(
                ndo,
                "src {}blksize {blksize} vers {vers} eco {eco} ueco {ueco} hello {hello}",
                dnaddr_string(src)
            )?;
        }
        RMF_VER => {
            nd_print!(ndo, "verification ")?;
            need(length, VERIFMSG_SIZE)?;
            // ve_src and ve_fcnval.
            let src = get_le_u16(rh, 1)?;
            let other = get_u8(rh, 3)?;
            nd_print!(ndo, "src {} fcnval {other:o}", dnaddr_string(src))?;
        }
        RMF_TEST => {
            nd_print!(ndo, "test ")?;
            need(length, TESTMSG_SIZE)?;
            // te_src and te_data.
            let src = get_le_u16(rh, 1)?;
            let other = get_u8(rh, 3)?;
            nd_print!(ndo, "src {} data {other:o}", dnaddr_string(src))?;
        }
        RMF_L1ROUT => {
            nd_print!(ndo, "lev-1-routing ")?;
            need(length, L1ROUT_SIZE)?;
            tcheck_len_longjmp(rh, 0, L1ROUT_SIZE as usize)?;
            let src = get_le_u16(rh, 1)?;
            nd_print!(ndo, "src {} ", dnaddr_string(src))?;
            print_routes(
                ndo,
                after(rh, L1ROUT_SIZE as usize),
                length - L1ROUT_SIZE,
                "ids",
            )?;
        }
        RMF_L2ROUT => {
            nd_print!(ndo, "lev-2-routing ")?;
            need(length, L2ROUT_SIZE)?;
            tcheck_len_longjmp(rh, 0, L2ROUT_SIZE as usize)?;
            let src = get_le_u16(rh, 1)?;
            nd_print!(ndo, "src {} ", dnaddr_string(src))?;
            print_routes(
                ndo,
                after(rh, L2ROUT_SIZE as usize),
                length - L2ROUT_SIZE,
                "areas",
            )?;
        }
        RMF_RHELLO => {
            nd_print!(ndo, "router-hello ")?;
            need(length, RHELLOMSG_SIZE)?;
            tcheck_len_longjmp(rh, 0, RHELLOMSG_SIZE as usize)?;
            // rh_vers, rh_eco, rh_ueco, the node address of rh_src,
            // rh_info, rh_blksize, rh_priority and rh_hello.
            let vers = get_u8(rh, 1)?;
            let eco = get_u8(rh, 2)?;
            let ueco = get_u8(rh, 3)?;
            let src = get_le_u16(rh, 8)?;
            let info = get_u8(rh, 10)?;
            let blksize = get_le_u16(rh, 11)?;
            let priority = get_u8(rh, 13)?;
            let hello = get_le_u16(rh, 15)?;
            print_i_info(ndo, info)?;
            nd_print!(
                ndo,
                "vers {vers} eco {eco} ueco {ueco} src {} blksize {blksize} pri {priority} hello {hello}",
                dnaddr_string(src)
            )?;
            // The original leaves the list of routers after the message
            // unprinted, in print_elist.
        }
        RMF_EHELLO => {
            nd_print!(ndo, "endnode-hello ")?;
            need(length, EHELLOMSG_SIZE)?;
            // eh_vers, eh_eco, eh_ueco, the node address of eh_src,
            // eh_info, eh_blksize, the node address of eh_router, eh_hello
            // and eh_data.
            let vers = get_u8(rh, 1)?;
            let eco = get_u8(rh, 2)?;
            let ueco = get_u8(rh, 3)?;
            let src = get_le_u16(rh, 8)?;
            let info = get_u8(rh, 10)?;
            let blksize = get_le_u16(rh, 11)?;
            let dst = get_le_u16(rh, 26)?;
            let hello = get_le_u16(rh, 28)?;
            let other = get_u8(rh, 31)?;
            print_i_info(ndo, info)?;
            nd_print!(
                ndo,
                "vers {vers} eco {eco} ueco {ueco} src {} blksize {blksize} rtr {} hello {hello} data {other:o}",
                dnaddr_string(src),
                dnaddr_string(dst)
            )?;
        }
        _ => {
            nd_print!(ndo, "unknown control message")?;
            nd_default_print(ndo, rh, length.min(caplen))?;
        }
    }
    Ok(())
}

/// print-decnet.c, print_t_info.
fn print_t_info(ndo: &mut Netdissect, info: u8) -> PrintResult {
    match info & 3 {
        TI_L2ROUT => nd_print!(ndo, "l2rout ")?,
        TI_L1ROUT => nd_print!(ndo, "l1rout ")?,
        TI_ENDNODE => nd_print!(ndo, "endnode ")?,
        _ => nd_print!(ndo, "reserved-ntype? ")?,
    }
    if info & TI_VERIF != 0 {
        nd_print!(ndo, "verif ")?;
    }
    if info & TI_BLOCK != 0 {
        nd_print!(ndo, "blo ")?;
    }
    Ok(())
}

/// The routes of a level 1 or level 2 routing message, with `kind` "ids"
/// or "areas". print-decnet.c, print_l1_routes and print_l2_routes.
fn print_routes(ndo: &mut Netdissect, rp: &[u8], mut len: u32, kind: &str) -> PrintResult {
    let mut offset = 0;
    // The last short is a checksum.
    while len > 6 {
        tcheck_len_longjmp(rp, offset, 6)?;
        let count = u32::from(get_le_u16(rp, offset)?);
        if count > 1024 {
            // Seems to be bogus from here on.
            return Ok(());
        }
        let id = u32::from(get_le_u16(rp, offset + 2)?);
        let info = get_le_u16(rp, offset + 4)?;
        offset += 6;
        len -= 6;
        // RI_COST and RI_HOPS.
        nd_print!(
            ndo,
            "{{{kind} {id}-{} cost {} hops {}}} ",
            id + count,
            info & 0o777,
            (info >> 10) & 0o37
        )?;
    }
    Ok(())
}

/// print-decnet.c, print_i_info.
fn print_i_info(ndo: &mut Netdissect, info: u8) -> PrintResult {
    match info & II_TYPEMASK {
        II_L2ROUT => nd_print!(ndo, "l2rout ")?,
        II_L1ROUT => nd_print!(ndo, "l1rout ")?,
        II_ENDNODE => nd_print!(ndo, "endnode ")?,
        _ => nd_print!(ndo, "reserved-ntype? ")?,
    }
    if info & II_VERIF != 0 {
        nd_print!(ndo, "verif ")?;
    }
    if info & II_NOMCAST != 0 {
        nd_print!(ndo, "nomcast ")?;
    }
    if info & II_BLOCK != 0 {
        nd_print!(ndo, "blo ")?;
    }
    Ok(())
}

/// Prints an acknowledgement number, with the name `names.1` when the
/// bits of `nak` are all set and `names.0` otherwise.
fn print_ack(ndo: &mut Netdissect, ack: u16, nak: u16, names: (&str, &str)) -> PrintResult {
    let name = if ack & nak == nak { names.1 } else { names.0 };
    nd_print!(ndo, "{name} {} ", ack & SGQ_MASK)
}

/// The acknowledgement and sequence numbers of a data, interrupt or link
/// service message, with the names of the second number in `other`. Each
/// number is there only when the one before it says so. print-decnet.c,
/// print_nsp.
fn print_seg(
    ndo: &mut Netdissect,
    nsp: &[u8],
    nsplen: u32,
    other: (&str, &str),
) -> Result<(), Invalid> {
    // sh_seq of struct seghdr.
    let mut data_off = MINSEGHDR_SIZE;
    need(nsplen, data_off)?;
    let mut ack = get_le_u16(nsp, 5)?;
    if ack & SGQ_ACK != 0 {
        print_ack(ndo, ack, SGQ_NAK, ("ack", "nak"))?;
        data_off += 2;
        need(nsplen, data_off)?;
        ack = get_le_u16(nsp, 7)?;
        if ack & SGQ_OACK != 0 {
            print_ack(ndo, ack, SGQ_ONAK, other)?;
            data_off += 2;
            need(nsplen, data_off)?;
            ack = get_le_u16(nsp, 9)?;
        }
    }
    nd_print!(ndo, "seg {} ", ack & SGQ_MASK)?;
    Ok(())
}

/// The acknowledgement numbers of an acknowledgement message, with the
/// names of the second number in `other`. print-decnet.c, print_nsp.
fn print_acks(
    ndo: &mut Netdissect,
    nsp: &[u8],
    nsplen: u32,
    other: (&str, &str),
) -> Result<(), Invalid> {
    need(nsplen, ACKMSG_SIZE)?;
    tcheck_len_longjmp(nsp, 0, ACKMSG_SIZE as usize)?;
    // ak_acknum of struct ackmsg.
    let ack = get_le_u16(nsp, 5)?;
    if ack & SGQ_ACK != 0 {
        print_ack(ndo, ack, SGQ_NAK, ("ack", "nak"))?;
        let ack = get_le_u16(nsp, 7)?;
        if ack & SGQ_OACK != 0 {
            print_ack(ndo, ack, SGQ_ONAK, other)?;
        }
    }
    Ok(())
}

/// The services and the version of a connect initiate or confirm message.
/// print-decnet.c, print_nsp.
fn print_services(ndo: &mut Netdissect, services: u8, info: u8) -> PrintResult {
    match services & COS_MASK {
        COS_SEGMENT => nd_print!(ndo, "seg ")?,
        COS_MESSAGE => nd_print!(ndo, "msg ")?,
        // COS_NONE and the reserved value print nothing.
        _ => {}
    }
    match info & COI_MASK {
        COI_32 => nd_print!(ndo, "ver 3.2 "),
        COI_31 => nd_print!(ndo, "ver 3.1 "),
        COI_40 => nd_print!(ndo, "ver 4.0 "),
        // COI_41.
        _ => nd_print!(ndo, "ver 4.1 "),
    }
}

/// print-decnet.c, print_nsp.
fn print_nsp(ndo: &mut Netdissect, nsp: &[u8], nsplen: u32) -> Result<(), Invalid> {
    if nsplen < NSPHDR_SIZE {
        nd_print!(ndo, " (nsplen {nsplen} < {NSPHDR_SIZE})")?;
        return Err(Invalid::Jump);
    }
    // nh_flags, nh_dst and nh_src.
    let flags = get_u8(nsp, 0)?;
    let dst = get_le_u16(nsp, 1)?;
    let src = get_le_u16(nsp, 3)?;

    const MFS_BOM_EOM: u8 = MFS_BOM | MFS_EOM;
    const MFS_ILS_INT: u8 = MFS_ILS | MFS_INT;
    let subtype = flags & NSP_SUBMASK;
    match flags & NSP_TYPEMASK {
        MFT_DATA => match subtype {
            MFS_BOM | MFS_MOM | MFS_EOM | MFS_BOM_EOM => {
                nd_print!(ndo, "data {src}>{dst} ")?;
                print_seg(ndo, nsp, nsplen, ("oack", "onak"))?;
            }
            MFS_ILS_INT => {
                nd_print!(ndo, "intr ")?;
                print_seg(ndo, nsp, nsplen, ("ackdat", "nakdat"))?;
            }
            MFS_ILS => {
                nd_print!(ndo, "link-service {src}>{dst} ")?;
                // The original checks the whole message first, so the
                // checks of each number pass.
                need(nsplen, SEGHDR_SIZE + LSMSG_SIZE)?;
                print_seg(ndo, nsp, nsplen, ("ackdat", "nakdat"))?;
                // ls_lsflags and ls_fcval of struct lsmsg after the header.
                let lsflags = get_u8(nsp, SEGHDR_SIZE as usize)?;
                let fcval = get_u8(nsp, SEGHDR_SIZE as usize + 1)?;
                match lsflags & LSI_MASK {
                    LSI_DATA => {
                        nd_print!(ndo, "dat seg count {fcval} ")?;
                        match lsflags & LSM_MASK {
                            LSM_NOCHANGE => {}
                            LSM_DONOTSEND => nd_print!(ndo, "donotsend-data ")?,
                            LSM_SEND => nd_print!(ndo, "send-data ")?,
                            _ => nd_print!(ndo, "reserved-fcmod? {lsflags:x}")?,
                        }
                    }
                    LSI_INTR => nd_print!(ndo, "intr req count {fcval} ")?,
                    _ => nd_print!(ndo, "reserved-fcval-int? {lsflags:x}")?,
                }
            }
            _ => nd_print!(ndo, "reserved-subtype? {flags:x} {src} > {dst}")?,
        },
        MFT_ACK => match subtype {
            MFS_DACK => {
                nd_print!(ndo, "data-ack {src}>{dst} ")?;
                print_acks(ndo, nsp, nsplen, ("oack", "onak"))?;
            }
            MFS_IACK => {
                nd_print!(ndo, "ils-ack {src}>{dst} ")?;
                print_acks(ndo, nsp, nsplen, ("ackdat", "nakdat"))?;
            }
            MFS_CACK => nd_print!(ndo, "conn-ack {dst}")?,
            _ => nd_print!(ndo, "reserved-acktype? {flags:x} {src} > {dst}")?,
        },
        MFT_CTL => match subtype {
            MFS_CI | MFS_RCI => {
                if subtype == MFS_CI {
                    nd_print!(ndo, "conn-initiate ")?;
                } else {
                    nd_print!(ndo, "retrans-conn-initiate ")?;
                }
                nd_print!(ndo, "{src}>{dst} ")?;
                need(nsplen, CIMSG_SIZE)?;
                // ci_services, ci_info and ci_segsize.
                let services = get_u8(nsp, 5)?;
                let info = get_u8(nsp, 6)?;
                let segsize = get_le_u16(nsp, 7)?;
                print_services(ndo, services, info)?;
                nd_print!(ndo, "segsize {segsize} ")?;
            }
            MFS_CC => {
                nd_print!(ndo, "conn-confirm {src}>{dst} ")?;
                need(nsplen, CCMSG_SIZE)?;
                // cc_services, cc_info, cc_segsize and cc_optlen.
                let services = get_u8(nsp, 5)?;
                let info = get_u8(nsp, 6)?;
                let segsize = get_le_u16(nsp, 7)?;
                let optlen = get_u8(nsp, 9)?;
                print_services(ndo, services, info)?;
                nd_print!(ndo, "segsize {segsize} ")?;
                if optlen != 0 {
                    nd_print!(ndo, "optlen {optlen} ")?;
                }
            }
            MFS_DI => {
                nd_print!(ndo, "disconn-initiate {src}>{dst} ")?;
                need(nsplen, DIMSG_SIZE)?;
                // di_reason and di_optlen.
                let reason = get_le_u16(nsp, 5)?;
                let optlen = get_u8(nsp, 7)?;
                print_reason(ndo, reason)?;
                if optlen != 0 {
                    nd_print!(ndo, "optlen {optlen} ")?;
                }
            }
            MFS_DC => {
                nd_print!(ndo, "disconn-confirm {src}>{dst} ")?;
                // dc_reason. The original reads it without a check of
                // the length against the size of struct dcmsg.
                let reason = get_le_u16(nsp, 5)?;
                print_reason(ndo, reason)?;
            }
            _ => nd_print!(ndo, "reserved-ctltype? {flags:x} {src} > {dst}")?,
        },
        _ => nd_print!(ndo, "reserved-type? {flags:x} {src} > {dst}")?,
    }
    Ok(())
}

/// print-decnet.c, print_reason.
fn print_reason(ndo: &mut Netdissect, reason: u16) -> PrintResult {
    let text = tok2str_or_else(REASON2STR, reason, |r| format!("reason-{r}"));
    nd_print!(ndo, "{text} ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            let length = u32::try_from(data.len()).expect("length");
            let result = decnet_print(&mut ndo, data, length, length);
            assert!(result.is_ok());
        }
        String::from_utf8(out).expect("text")
    }

    /// The output before a cut, which the caller of the printer marks.
    fn truncated(data: &[u8]) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let length = u32::try_from(data.len()).expect("length");
            let result = decnet_print(&mut ndo, data, length, length);
            assert!(matches!(result, Err(Stop::Truncated)));
        }
        String::from_utf8(out).expect("text")
    }

    /// The source in the form that c_struct_size reads, with the field
    /// types of the original replaced by the types of netdissect.h.
    fn struct_source(source: &str) -> String {
        let mut text = String::new();
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed == "{" && text.ends_with('\n') {
                text.pop();
                text.push_str(" {\n");
                continue;
            }
            if trimmed == "};" {
                text.push_str("}\n");
                continue;
            }
            let line = match trimmed.split_once(char::is_whitespace) {
                Some(("byte", rest)) => format!("nd_uint8_t {rest}"),
                Some(("word", rest)) => format!("nd_uint16_t {rest}"),
                Some(("etheraddr", rest)) => format!("nd_mac_addr {rest}"),
                _ if trimmed.starts_with("struct ") => trimmed
                    .split("/*")
                    .next()
                    .unwrap_or("")
                    .trim_end()
                    .to_string(),
                _ => line.to_string(),
            };
            text.push_str(&line);
            text.push('\n');
        }
        text
    }

    #[test]
    fn constants_tables_and_structures_match_the_original() {
        let source = read("print-decnet.c");
        let defines = c_constants(&[&source]);
        let structs = struct_source(&source);
        let constants = module_constants(include_str!("print_decnet.rs"));
        for (&name, &value) in &constants {
            match name.strip_suffix("_SIZE") {
                Some(name) => {
                    let size = c_struct_size(&structs, &name.to_ascii_lowercase());
                    assert_eq!(u64::from(size), value, "{name}");
                }
                None => assert_eq!(defines.get(name), Some(&value), "{name}"),
            }
        }
        assert_eq!(constants.len(), 110);
        assert_eq!(
            c_table_values(&source, "reason2str", &defines),
            values(REASON2STR)
        );
    }

    /// A packet with the short route header from `src` to `dst`, with
    /// the route flags `flags` and the NSP message `nsp`.
    fn short(flags: u8, dst: u16, src: u16, nsp: &[u8]) -> Vec<u8> {
        let pktlen = u16::try_from(nsp.len()).expect("length") + 6;
        let mut data = pktlen.to_le_bytes().to_vec();
        data.push(flags);
        data.extend_from_slice(&dst.to_le_bytes());
        data.extend_from_slice(&src.to_le_bytes());
        data.push(0);
        data.extend_from_slice(nsp);
        data
    }

    #[test]
    fn pad_bytes_before_a_short_header() {
        // A pad byte leaves 5 of the 6 bytes of the short header. The
        // NSP length wraps like in C and the zeros print as a data segment.
        let mut data = vec![0x06, 0x00, 0x81, 0x02, 0x01, 0x04, 0x02, 0x04, 0x03];
        data.resize(36, 0);
        assert_eq!(
            print(&data, 1),
            "[pad:1] 1.2 > 1.1 6 4 hops data 0>0 seg 0 "
        );
    }

    // Node 1.1 and the links 8195 and 8196 of decnet.out.
    const NODE: u16 = 1 << 10 | 1;
    const LINKS: [u8; 4] = [0x04, 0x20, 0x03, 0x20];

    fn nsp(flags: u8, rest: &[u8]) -> Vec<u8> {
        [&[flags], &LINKS[..], rest].concat()
    }

    #[test]
    fn data_messages() {
        // Lines of decnet.out.
        let data = nsp(0x60, &[0x00, 0x80, 0x00, 0xa0, 0x01, 0x00]);
        assert_eq!(
            print(&short(2, NODE, NODE, &data), 0),
            "1.1 > 1.1 17 data 8195>8196 ack 0 oack 0 seg 1 "
        );
        let ls = nsp(0x10, &[0x00, 0x80, 0x00, 0xa0, 0x01, 0x00, 0, 0]);
        assert_eq!(
            print(&short(2, NODE, NODE, &ls), 0),
            "1.1 > 1.1 19 link-service 8195>8196 ack 0 ackdat 0 seg 1 dat seg count 0 "
        );
        let ack = nsp(0x04, &[0x01, 0x80, 0x01, 0xa0]);
        assert_eq!(
            print(&short(2, NODE, NODE, &ack), 0),
            "1.1 > 1.1 15 data-ack 8195>8196 ack 1 oack 1 "
        );
        assert_eq!(
            print(&short(2, NODE, NODE, &[0; 3]), 0),
            "1.1 > 1.1 9  (nsplen 3 < 5) (invalid)"
        );
        // A negative acknowledgement, and a message cut after it.
        let nak = nsp(0x30, &[0x05, 0x90, 0x02, 0xb0, 0x07]);
        assert_eq!(
            print(&short(2, NODE, NODE, &nak), 0),
            "1.1 > 1.1 16 intr nak 5 nakdat 2  (invalid)"
        );
        let nak = nsp(0x30, &[0x05, 0x10, 0x02, 0xb0, 0x07]);
        assert_eq!(
            print(&short(2, NODE, NODE, &nak), 0),
            "1.1 > 1.1 16 intr seg 5 "
        );
    }

    #[test]
    fn connect_messages() {
        let ci = [0x18, 0, 0, 0x03, 0x20, 1, 3, 0x13, 0x40];
        assert_eq!(
            print(&short(2, NODE, NODE, &ci), 0),
            "1.1 > 1.1 15 conn-initiate 8195>0 ver 4.1 segsize 16403 "
        );
        let cc = nsp(0x28, &[4, 0, 0x13, 0x40, 2]);
        assert_eq!(
            print(&short(2, NODE, NODE, &cc), 0),
            "1.1 > 1.1 16 conn-confirm 8195>8196 seg ver 3.2 segsize 16403 optlen 2 "
        );
        let di = nsp(0x38, &[42, 0, 0]);
        assert_eq!(
            print(&short(2, NODE, NODE, &di), 0),
            "1.1 > 1.1 14 disconn-initiate 8195>8196 disconnect complete "
        );
        let dc = nsp(0x48, &[99, 0]);
        assert_eq!(
            print(&short(2, NODE, NODE, &dc), 0),
            "1.1 > 1.1 13 disconn-confirm 8195>8196 reason-99 "
        );
        let ca = nsp(0x24, &[]);
        assert_eq!(
            print(&short(2, NODE, NODE, &ca), 0),
            "1.1 > 1.1 11 conn-ack 8196"
        );
    }

    #[test]
    fn route_flags_and_padding() {
        // Area 2, node 5, from a packet with one pad byte.
        let padded = |pktlen: u8, pad: u8| {
            let route = [0x2a, 0x05, 0x08, 0x01, 0x04, 3];
            [&[pktlen, 0, pad], &route[..], &nsp(0x24, &[])].concat()
        };
        assert_eq!(
            print(&padded(12, 0x81), 1),
            "[pad:1] 1.1 > 2.5 12 RQR IE 4 hops conn-ack 8196"
        );
        assert_eq!(print(&padded(12, 0x81), 0), "1.1 > 2.5 12 conn-ack 8196");
        assert_eq!(print(&padded(6, 0x85), 0), " (length 6 < 7) (invalid)");
        assert_eq!(print(&[5, 0, 2, 0, 0, 0], 0), " (pktlen 5 < 6) (invalid)");
        assert_eq!(print(&[7, 0, 2, 0, 0, 0], 0), " (pktlen 7 > 6) (invalid)");
        assert_eq!(print(&[7, 0, 2], 0), " (length 3 < 6) (invalid)");
        assert_eq!(truncated(&[6, 0, 2, 0, 0, 0]), "");
        assert_eq!(truncated(&[6, 0, 0x84, 0, 0, 0]), "");
    }

    #[test]
    fn control_messages() {
        // An endnode hello of decnet.out.
        let hello = |pktlen: u8| {
            let mut hello = vec![pktlen, 0, 0x0d, 2, 0, 0, 0xaa, 0, 4, 0, 1, 4, 3, 0x32, 0x40];
            hello.resize(30, 0);
            hello.extend_from_slice(&[10, 0, 0, 2]);
            hello
        };
        assert_eq!(
            print(&hello(32), 0),
            "endnode-hello endnode vers 2 eco 0 ueco 0 src 1.1 blksize 16434 rtr 0.0 hello 10 data 2"
        );
        assert_eq!(print(&hello(31), 0), "endnode-hello  (invalid)");
        let routes = [12, 0, 7, 1, 4, 0, 2, 0, 5, 0, 4, 4, 0, 0];
        assert_eq!(
            print(&routes, 0),
            "lev-1-routing src 1.1 {ids 5-7 cost 4 hops 1} "
        );
        let test = [6, 0, 5, 1, 4, 0o252, 0, 0];
        assert_eq!(print(&test, 0), "test src 1.1 data 252");
        let unknown = [6, 0, 0x0f, 0xab, 0, 0, 0, 0];
        assert_eq!(
            print(&unknown, 0),
            "unknown control message\n\t0x0000:  0fab 0000 0000                           ......"
        );
    }
}
