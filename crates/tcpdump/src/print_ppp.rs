// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996, 1997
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
// Extensively modified by Motonori Shindo (mshindo@mshindo.net) for more
// complete PPP support.

//! The Point to Point Protocol with its control protocols, after
//! print-ppp.c.

#![deny(clippy::indexing_slicing)]

use crate::S_ERR_ND_MEM_ALLOC;
use crate::addrtoname::{get_etheraddr_string, get_ipaddr_string};
use crate::chdlc::{CHDLC_BCAST, CHDLC_UNICAST};
use crate::ethertype::{ETHERTYPE_IP, ETHERTYPE_IPV6, ETHERTYPE_IPX};
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_u8, ttest_len};
use crate::netdissect::{Goto, MAX_HDLC_BYTES, Netdissect, PrintResult, Stop, nd_print, tcheck};
use crate::oui::OUI_VALUES;
use crate::pcap::PacketHeader;
use crate::ppp::*;
use crate::print_chdlc::chdlc_if_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::print_ipx::ipx_print;
use crate::print_isoclns::isoclns_print;
use crate::print_mpls::mpls_print;
use crate::util_print::{
    bittok2str, fn_print_char, nd_print_invalid, nd_print_trunc, nd_printn, print_unknown_data,
    tok2str,
};

/// The names of the protocols. print-ppp.c, ppptype2str.
const PPPTYPE2STR: &[(u16, &str)] = &[
    (PPP_IP, "IP"),
    (PPP_OSI, "OSI"),
    (PPP_NS, "NS"),
    (PPP_DECNET, "DECNET"),
    (PPP_APPLE, "APPLE"),
    (PPP_IPX, "IPX"),
    (PPP_VJC, "VJC IP"),
    (PPP_VJNC, "VJNC IP"),
    (PPP_BRPDU, "BRPDU"),
    (PPP_STII, "STII"),
    (PPP_VINES, "VINES"),
    (PPP_MPLS_UCAST, "MPLS"),
    (PPP_MPLS_MCAST, "MPLS"),
    (PPP_COMP, "Compressed"),
    (PPP_ML, "MLPPP"),
    (PPP_IPV6, "IP6"),
    (PPP_HELLO, "HELLO"),
    (PPP_LUXCOM, "LUXCOM"),
    (PPP_SNS, "SNS"),
    (PPP_IPCP, "IPCP"),
    (PPP_OSICP, "OSICP"),
    (PPP_NSCP, "NSCP"),
    (PPP_DECNETCP, "DECNETCP"),
    (PPP_APPLECP, "APPLECP"),
    (PPP_IPXCP, "IPXCP"),
    (PPP_STIICP, "STIICP"),
    (PPP_VINESCP, "VINESCP"),
    (PPP_IPV6CP, "IP6CP"),
    (PPP_MPLSCP, "MPLSCP"),
    (PPP_LCP, "LCP"),
    (PPP_PAP, "PAP"),
    (PPP_LQM, "LQM"),
    (PPP_CHAP, "CHAP"),
    (PPP_EAP, "EAP"),
    (PPP_SPAP, "SPAP"),
    (PPP_SPAP_OLD, "Old-SPAP"),
    (PPP_BACP, "BACP"),
    (PPP_BAP, "BAP"),
    (PPP_MPCP, "MLPPP-CP"),
    (PPP_CCP, "CCP"),
];

// The codes of the control protocols, RFC 1661.
pub const CPCODES_VEXT: u8 = 0;
pub const CPCODES_CONF_REQ: u8 = 1;
pub const CPCODES_CONF_ACK: u8 = 2;
pub const CPCODES_CONF_NAK: u8 = 3;
pub const CPCODES_CONF_REJ: u8 = 4;
pub const CPCODES_TERM_REQ: u8 = 5;
pub const CPCODES_TERM_ACK: u8 = 6;
pub const CPCODES_CODE_REJ: u8 = 7;
pub const CPCODES_PROT_REJ: u8 = 8;
pub const CPCODES_ECHO_REQ: u8 = 9;
pub const CPCODES_ECHO_RPL: u8 = 10;
pub const CPCODES_DISC_REQ: u8 = 11;
pub const CPCODES_ID: u8 = 12;
pub const CPCODES_TIME_REM: u8 = 13;
pub const CPCODES_RESET_REQ: u8 = 14;
pub const CPCODES_RESET_REP: u8 = 15;

/// print-ppp.c, cpcodes.
const CPCODES: &[(u8, &str)] = &[
    (CPCODES_VEXT, "Vendor-Extension"),
    (CPCODES_CONF_REQ, "Conf-Request"),
    (CPCODES_CONF_ACK, "Conf-Ack"),
    (CPCODES_CONF_NAK, "Conf-Nack"),
    (CPCODES_CONF_REJ, "Conf-Reject"),
    (CPCODES_TERM_REQ, "Term-Request"),
    (CPCODES_TERM_ACK, "Term-Ack"),
    (CPCODES_CODE_REJ, "Code-Reject"),
    (CPCODES_PROT_REJ, "Prot-Reject"),
    (CPCODES_ECHO_REQ, "Echo-Request"),
    (CPCODES_ECHO_RPL, "Echo-Reply"),
    (CPCODES_DISC_REQ, "Disc-Req"),
    (CPCODES_ID, "Ident"),
    (CPCODES_TIME_REM, "Time-Rem"),
    (CPCODES_RESET_REQ, "Reset-Req"),
    (CPCODES_RESET_REP, "Reset-Ack"),
];

// The LCP options that the printer decodes.
pub const LCPOPT_VEXT: u8 = 0;
pub const LCPOPT_MRU: u8 = 1;
pub const LCPOPT_ACCM: u8 = 2;
pub const LCPOPT_AP: u8 = 3;
pub const LCPOPT_QP: u8 = 4;
pub const LCPOPT_MN: u8 = 5;
pub const LCPOPT_PFC: u8 = 7;
pub const LCPOPT_ACFC: u8 = 8;
pub const LCPOPT_CBACK: u8 = 13;
pub const LCPOPT_MLMRRU: u8 = 17;
pub const LCPOPT_MLED: u8 = 19;
pub const LCPOPT_LD: u8 = 23;

/// The names of the LCP options by number. print-ppp.c, lcpconfopts.
const LCPCONFOPTS: [&str; 31] = [
    "Vend-Ext",
    "MRU",
    "ACCM",
    "Auth-Prot",
    "Qual-Prot",
    "Magic-Num",
    "deprecated(6)",
    "PFC",
    "ACFC",
    "FCS-Alt",
    "SDP",
    "Num-Mode",
    "deprecated(12)",
    "Call-Back",
    "deprecated(14)",
    "deprecated(15)",
    "deprecated(16)",
    "MRRU",
    "12-Bit seq #",
    "End-Disc",
    "Proprietary",
    "DCE-Id",
    "MP+",
    "Link-Disc",
    "LCP-Auth-Opt",
    "COBS",
    "Prefix-elision",
    "Multilink-header-Form",
    "I18N",
    "SDL-over-SONET/SDH",
    "PPP-Muxing",
];

// The CCP options, RFC 1962 and others.
pub const CCPOPT_OUI: u8 = 0;
pub const CCPOPT_PRED1: u8 = 1;
pub const CCPOPT_PRED2: u8 = 2;
pub const CCPOPT_PJUMP: u8 = 3;
pub const CCPOPT_HPPPC: u8 = 16;
pub const CCPOPT_STACLZS: u8 = 17;
pub const CCPOPT_MPPC: u8 = 18;
pub const CCPOPT_GFZA: u8 = 19;
pub const CCPOPT_V42BIS: u8 = 20;
pub const CCPOPT_BSDCOMP: u8 = 21;
pub const CCPOPT_LZSDCP: u8 = 23;
pub const CCPOPT_MVRCA: u8 = 24;
pub const CCPOPT_DEC: u8 = 25;
pub const CCPOPT_DEFLATE: u8 = 26;
pub const CCPOPT_RESV: u8 = 255;

/// print-ppp.c, ccpconfopts_values.
const CCPCONFOPTS_VALUES: &[(u8, &str)] = &[
    (CCPOPT_OUI, "OUI"),
    (CCPOPT_PRED1, "Pred-1"),
    (CCPOPT_PRED2, "Pred-2"),
    (CCPOPT_PJUMP, "Puddle"),
    (CCPOPT_HPPPC, "HP-PPC"),
    (CCPOPT_STACLZS, "Stac-LZS"),
    (CCPOPT_MPPC, "MPPC"),
    (CCPOPT_GFZA, "Gand-FZA"),
    (CCPOPT_V42BIS, "V.42bis"),
    (CCPOPT_BSDCOMP, "BSD-Comp"),
    (CCPOPT_LZSDCP, "LZS-DCP"),
    (CCPOPT_MVRCA, "MVRCA"),
    (CCPOPT_DEC, "DEC"),
    (CCPOPT_DEFLATE, "Deflate"),
    (CCPOPT_RESV, "Reserved"),
];

pub const BACPOPT_FPEER: u8 = 1;

/// print-ppp.c, bacconfopts_values.
const BACCONFOPTS_VALUES: &[(u8, &str)] = &[(BACPOPT_FPEER, "Favored-Peer")];

// The IPCP options.
pub const IPCPOPT_2ADDR: u8 = 1;
pub const IPCPOPT_IPCOMP: u8 = 2;
pub const IPCPOPT_ADDR: u8 = 3;
pub const IPCPOPT_MOBILE4: u8 = 4;
pub const IPCPOPT_PRIDNS: u8 = 129;
pub const IPCPOPT_PRINBNS: u8 = 130;
pub const IPCPOPT_SECDNS: u8 = 131;
pub const IPCPOPT_SECNBNS: u8 = 132;

/// print-ppp.c, ipcpopt_values.
const IPCPOPT_VALUES: &[(u8, &str)] = &[
    (IPCPOPT_2ADDR, "IP-Addrs"),
    (IPCPOPT_IPCOMP, "IP-Comp"),
    (IPCPOPT_ADDR, "IP-Addr"),
    (IPCPOPT_MOBILE4, "Home-Addr"),
    (IPCPOPT_PRIDNS, "Pri-DNS"),
    (IPCPOPT_PRINBNS, "Pri-NBNS"),
    (IPCPOPT_SECDNS, "Sec-DNS"),
    (IPCPOPT_SECNBNS, "Sec-NBNS"),
];

/// The protocol of IP header compression, RFC 3544.
pub const IPCPOPT_IPCOMP_HDRCOMP: u16 = 0x61;
/// The length of the option for IP header compression without suboptions.
pub const IPCPOPT_IPCOMP_MINLEN: u32 = 14;

/// print-ppp.c, ipcpopt_compproto_values.
const IPCPOPT_COMPPROTO_VALUES: &[(u16, &str)] = &[
    (PPP_VJC, "VJ-Comp"),
    (IPCPOPT_IPCOMP_HDRCOMP, "IP Header Compression"),
];

/// print-ppp.c, ipcpopt_compproto_subopt_values.
const IPCPOPT_COMPPROTO_SUBOPT_VALUES: &[(u8, &str)] =
    &[(1, "RTP-Compression"), (2, "Enhanced RTP-Compression")];

pub const IP6CP_IFID: u8 = 1;

/// print-ppp.c, ip6cpopt_values.
const IP6CPOPT_VALUES: &[(u8, &str)] = &[(IP6CP_IFID, "Interface-ID")];

// The algorithms of CHAP.
pub const AUTHALG_CHAPMD5: u8 = 5;
pub const AUTHALG_MSCHAP1: u8 = 128;
pub const AUTHALG_MSCHAP2: u8 = 129;

/// print-ppp.c, authalg_values.
const AUTHALG_VALUES: &[(u8, &str)] = &[
    (AUTHALG_CHAPMD5, "MD5"),
    (AUTHALG_MSCHAP1, "MS-CHAPv1"),
    (AUTHALG_MSCHAP2, "MS-CHAPv2"),
];

// The classes of the Multilink Endpoint Discriminator, RFC 1717.
pub const MEDCLASS_NULL: u8 = 0;
pub const MEDCLASS_LOCAL: u8 = 1;
pub const MEDCLASS_IPV4: u8 = 2;
pub const MEDCLASS_MAC: u8 = 3;
pub const MEDCLASS_MNB: u8 = 4;
pub const MEDCLASS_PSNDN: u8 = 5;

// The operations of the LCP callback.
pub const CALLBACK_AUTH: u8 = 0;
pub const CALLBACK_DSTR: u8 = 1;
pub const CALLBACK_LID: u8 = 2;
pub const CALLBACK_E164: u8 = 3;
pub const CALLBACK_X500: u8 = 4;
pub const CALLBACK_CBCP: u8 = 6;

/// print-ppp.c, ppp_callback_values.
const PPP_CALLBACK_VALUES: &[(u8, &str)] = &[
    (CALLBACK_AUTH, "UserAuth"),
    (CALLBACK_DSTR, "DialString"),
    (CALLBACK_LID, "LocalID"),
    (CALLBACK_E164, "E.164"),
    (CALLBACK_X500, "X.500"),
    (CALLBACK_CBCP, "CBCP"),
];

pub const CHAP_CHAL: u8 = 1;
pub const CHAP_RESP: u8 = 2;
pub const CHAP_SUCC: u8 = 3;
pub const CHAP_FAIL: u8 = 4;

/// print-ppp.c, chapcode_values.
const CHAPCODE_VALUES: &[(u8, &str)] = &[
    (CHAP_CHAL, "Challenge"),
    (CHAP_RESP, "Response"),
    (CHAP_SUCC, "Success"),
    (CHAP_FAIL, "Fail"),
];

pub const PAP_AREQ: u8 = 1;
pub const PAP_AACK: u8 = 2;
pub const PAP_ANAK: u8 = 3;

/// print-ppp.c, papcode_values.
const PAPCODE_VALUES: &[(u8, &str)] = &[
    (PAP_AREQ, "Auth-Req"),
    (PAP_AACK, "Auth-ACK"),
    (PAP_ANAK, "Auth-NACK"),
];

/// print-ppp.c, ppp_ml_flag_values.
const PPP_ML_FLAG_VALUES: &[(u8, &str)] = &[(0x80, "begin"), (0x40, "end")];

/// A printer of the options of one control protocol. It gets the data, the
/// position of an option and the length of all options, and returns the
/// length of the option or 0 when the options end.
type OptionPrinter = fn(&mut Netdissect, &[u8], usize, u32) -> Result<u32, Stop>;

/// Prints a packet of a control protocol such as LCP, IPCP or CCP. `data`
/// has the two bytes of the protocol field before `pptr`.
/// print-ppp.c, handle_ctrl_proto.
fn handle_ctrl_proto(
    ndo: &mut Netdissect,
    proto: u16,
    data: &[u8],
    pptr: usize,
    length: u32,
) -> PrintResult {
    let typestr = match tok2str(PPPTYPE2STR, proto) {
        Some(name) => name.to_owned(),
        None => format!("unknown ctrl-proto (0x{proto:04x})"),
    };
    nd_print!(ndo, "{typestr}, ")?;
    match ctrl_proto_body(ndo, proto, data, pptr, length) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) => nd_print!(ndo, "[|{typestr}]"),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// handle_ctrl_proto after the name of the protocol, up to its label
/// `trunc`.
fn ctrl_proto_body(
    ndo: &mut Netdissect,
    proto: u16,
    data: &[u8],
    pptr: usize,
    length: u32,
) -> Result<(), Goto> {
    // The protocol field of the original packet, which the dumps start at.
    // It has two bytes for every control protocol.
    let packet = pptr.saturating_sub(2);
    if length < 4 {
        return Err(Goto::Trunc);
    }
    tcheck(data, pptr, 2)?;
    let code = get_u8(data, pptr)?;
    let id = get_u8(data, pptr + 1)?;
    nd_print!(
        ndo,
        "{} (0x{code:02x}), id {id}, length {}",
        tok2str(CPCODES, code).unwrap_or("Unknown Opcode"),
        length.wrapping_add(2)
    )?;
    if ndo.vflag == 0 {
        return Ok(());
    }
    let len = u32::from(get_be_u16(data, pptr + 2)?);
    if len < 4 {
        nd_print!(ndo, "\n\tencoded length {len} (< 4))")?;
        return Ok(());
    }
    if len > length {
        nd_print!(ndo, "\n\tencoded length {len} (> packet length {length}))")?;
        return Ok(());
    }
    let length = len;
    nd_print!(
        ndo,
        "\n\tencoded length {len} (=Option(s) length {})",
        len - 4
    )?;
    if length == 4 {
        return Ok(());
    }
    if ndo.vflag > 1 {
        print_unknown_data(ndo, data, packet, "\n\t", 6)?;
    }
    let tptr = pptr + 4;
    match code {
        CPCODES_VEXT => {
            if length < 11 {
                return Ok(());
            }
            nd_print!(ndo, "\n\t  Magic-Num 0x{:08x}", get_be_u32(data, tptr)?)?;
            let oui = get_be_u24(data, tptr + 4)?;
            let vendor = tok2str(OUI_VALUES, oui).unwrap_or("Unknown");
            nd_print!(ndo, " Vendor: {vendor} ({oui})")?;
        }
        CPCODES_CONF_REQ | CPCODES_CONF_ACK | CPCODES_CONF_NAK | CPCODES_CONF_REJ => {
            let print_option: OptionPrinter = match proto {
                PPP_LCP => print_lcp_config_options,
                PPP_IPCP => print_ipcp_config_options,
                PPP_IPV6CP => print_ip6cp_config_options,
                PPP_CCP => print_ccp_config_options,
                PPP_BACP => print_bacp_config_options,
                _ => return Ok(()),
            };
            let mut tlen = len - 4;
            let mut tptr = tptr;
            loop {
                // The original gives every option the length of all of
                // them.
                let advance = print_option(ndo, data, tptr, len)?;
                if advance == 0 {
                    break;
                }
                if tlen < advance {
                    nd_print!(ndo, " [remaining options length {tlen} < {advance}]")?;
                    nd_print_invalid(ndo)?;
                    break;
                }
                tlen -= advance;
                tptr += advance as usize;
                if tlen == 0 {
                    break;
                }
            }
        }
        CPCODES_TERM_REQ | CPCODES_TERM_ACK | CPCODES_CODE_REJ => {}
        CPCODES_PROT_REJ => {
            if length < 6 {
                return Ok(());
            }
            let rejected = get_be_u16(data, tptr)?;
            let name = tok2str(PPPTYPE2STR, rejected).unwrap_or("unknown");
            nd_print!(ndo, "\n\t  Rejected {name} Protocol (0x{rejected:04x})")?;
            if len > 6 {
                nd_print!(ndo, "\n\t  Rejected Packet")?;
                print_unknown_data(ndo, data, tptr + 2, "\n\t    ", len - 2)?;
            }
        }
        CPCODES_ECHO_REQ | CPCODES_ECHO_RPL | CPCODES_DISC_REQ => {
            if length < 8 {
                return Ok(());
            }
            nd_print!(ndo, "\n\t  Magic-Num 0x{:08x}", get_be_u32(data, tptr)?)?;
            if len > 8 {
                nd_print!(ndo, "\n\t  -----trailing data-----")?;
                tcheck(data, tptr + 4, (len - 8) as usize)?;
                print_unknown_data(ndo, data, tptr + 4, "\n\t  ", len - 8)?;
            }
        }
        CPCODES_ID => {
            if length < 8 {
                return Ok(());
            }
            nd_print!(ndo, "\n\t  Magic-Num 0x{:08x}", get_be_u32(data, tptr)?)?;
            if len > 8 {
                nd_print!(ndo, "\n\t  Message\n\t    ")?;
                // The original prints four bytes past the message too.
                if !nd_printn(ndo, data, tptr + 4, len - 4)? {
                    return Err(Goto::Trunc);
                }
            }
        }
        CPCODES_TIME_REM => {
            if length < 12 {
                return Ok(());
            }
            nd_print!(ndo, "\n\t  Magic-Num 0x{:08x}", get_be_u32(data, tptr)?)?;
            let seconds = get_be_u32(data, tptr + 4)?;
            nd_print!(ndo, ", Seconds-Remaining {seconds}s")?;
        }
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, data, packet, "\n\t  ", length + 2)?;
            }
        }
    }
    Ok(())
}

/// Runs the printer of an option, whose label `trunc` prints `[|name]`
/// and ends the options.
fn option_or_trunc(
    ndo: &mut Netdissect,
    name: &str,
    print: impl FnOnce(&mut Netdissect) -> Result<u32, Goto>,
) -> Result<u32, Stop> {
    match print(ndo) {
        Ok(advance) => Ok(advance),
        Err(Goto::Trunc) => {
            nd_print!(ndo, "[|{name}]")?;
            Ok(0)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// Reads the type and the length of the option at `p` and prints them.
/// Returns `None` where the printer of the option returns 0 because the
/// options end. The start of the option printers of IPCP, IP6CP, CCP and
/// BACP in print-ppp.c.
fn option_header(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    length: u32,
    names: &[(u8, &'static str)],
    unknown: &str,
) -> Result<Option<(u8, u32)>, Goto> {
    if length < 2 {
        return Ok(None);
    }
    tcheck(data, p, 2)?;
    let opt = get_u8(data, p)?;
    let len = u32::from(get_u8(data, p + 1)?);
    if length < len {
        return Ok(None);
    }
    let name = tok2str(names, opt).unwrap_or(unknown);
    nd_print!(ndo, "\n\t  {name} Option (0x{opt:02x}), length {len}")?;
    if len < 2 {
        nd_print!(ndo, " (length bogus, should be >= 2)")?;
        return Ok(None);
    }
    Ok(Some((opt, len)))
}

/// Prints the rule that the length of an option breaks.
fn bogus(ndo: &mut Netdissect, rule: &str) -> PrintResult {
    nd_print!(ndo, " (length bogus, should be {rule})")
}

/// Dumps the value of an option that the printer does not decode, unless
/// the dump with -vv follows.
fn dump_unknown_option(ndo: &mut Netdissect, data: &[u8], p: usize, len: u32) -> PrintResult {
    if ndo.vflag < 2 {
        print_unknown_data(ndo, data, p + 2, "\n\t    ", len - 2)?;
    }
    Ok(())
}

/// Dumps the value of an option with -vv.
fn dump_option(ndo: &mut Netdissect, data: &[u8], p: usize, len: u32) -> PrintResult {
    if ndo.vflag > 1 {
        print_unknown_data(ndo, data, p + 2, "\n\t    ", len - 2)?;
    }
    Ok(())
}

/// print-ppp.c, print_lcp_config_options.
fn print_lcp_config_options(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    length: u32,
) -> Result<u32, Stop> {
    option_or_trunc(ndo, "lcp", |ndo| lcp_option(ndo, data, p, length))
}

fn lcp_option(ndo: &mut Netdissect, data: &[u8], p: usize, length: u32) -> Result<u32, Goto> {
    if length < 2 {
        return Ok(0);
    }
    tcheck(data, p, 2)?;
    let opt = get_u8(data, p)?;
    let len = u32::from(get_u8(data, p + 1)?);
    if length < len {
        return Ok(0);
    }
    let Some(name) = LCPCONFOPTS.get(usize::from(opt)) else {
        nd_print!(ndo, "\n\tunknown LCP option 0x{opt:02x}")?;
        return Ok(if len < 2 { 0 } else { len });
    };
    nd_print!(ndo, "\n\t  {name} Option (0x{opt:02x}), length {len}")?;
    if len < 2 {
        nd_print!(ndo, " (length bogus, should be >= 2)")?;
        return Ok(0);
    }
    match opt {
        LCPOPT_VEXT => {
            if len < 6 {
                bogus(ndo, ">= 6")?;
                return Ok(len);
            }
            let oui = get_be_u24(data, p + 2)?;
            let vendor = tok2str(OUI_VALUES, oui).unwrap_or("Unknown");
            nd_print!(ndo, ": Vendor: {vendor} ({oui})")?;
        }
        LCPOPT_MRU => {
            if len != 4 {
                bogus(ndo, "= 4")?;
                return Ok(len);
            }
            nd_print!(ndo, ": {}", get_be_u16(data, p + 2)?)?;
        }
        LCPOPT_ACCM => {
            if len != 6 {
                bogus(ndo, "= 6")?;
                return Ok(len);
            }
            nd_print!(ndo, ": 0x{:08x}", get_be_u32(data, p + 2)?)?;
        }
        LCPOPT_AP => {
            if len < 4 {
                bogus(ndo, ">= 4")?;
                return Ok(len);
            }
            let auth = get_be_u16(data, p + 2)?;
            // The fallback text of the original has no conversion.
            let name = tok2str(PPPTYPE2STR, auth).unwrap_or("Unknown Auth Proto (0x04x)");
            nd_print!(ndo, ": {name}")?;
            match auth {
                PPP_CHAP => {
                    let alg = get_u8(data, p + 4)?;
                    match tok2str(AUTHALG_VALUES, alg) {
                        Some(name) => nd_print!(ndo, ", {name}")?,
                        None => nd_print!(ndo, ", Unknown Auth Alg {alg}")?,
                    }
                }
                PPP_PAP | PPP_EAP | PPP_SPAP | PPP_SPAP_OLD => {}
                _ => {
                    print_unknown_data(ndo, data, p, "\n\t", len)?;
                }
            }
        }
        LCPOPT_QP => {
            if len < 4 {
                bogus(ndo, ">= 4")?;
                return Ok(0);
            }
            if get_be_u16(data, p + 2)? == PPP_LQM {
                nd_print!(ndo, ": LQR")?;
            } else {
                nd_print!(ndo, ": unknown")?;
            }
        }
        LCPOPT_MN => {
            if len != 6 {
                bogus(ndo, "= 6")?;
                return Ok(0);
            }
            nd_print!(ndo, ": 0x{:08x}", get_be_u32(data, p + 2)?)?;
        }
        LCPOPT_PFC | LCPOPT_ACFC => {}
        LCPOPT_LD => {
            if len != 4 {
                bogus(ndo, "= 4")?;
                return Ok(0);
            }
            nd_print!(ndo, ": 0x{:04x}", get_be_u16(data, p + 2)?)?;
        }
        LCPOPT_CBACK => {
            if len < 3 {
                bogus(ndo, ">= 3")?;
                return Ok(0);
            }
            let operation = get_u8(data, p + 2)?;
            let name = tok2str(PPP_CALLBACK_VALUES, operation).unwrap_or("Unknown");
            nd_print!(ndo, ": Callback Operation {name} ({operation})")?;
        }
        LCPOPT_MLMRRU => {
            if len != 4 {
                bogus(ndo, "= 4")?;
                return Ok(0);
            }
            nd_print!(ndo, ": {}", get_be_u16(data, p + 2)?)?;
        }
        LCPOPT_MLED => {
            if len < 3 {
                bogus(ndo, ">= 3")?;
                return Ok(0);
            }
            match get_u8(data, p + 2)? {
                MEDCLASS_NULL => nd_print!(ndo, ": Null")?,
                MEDCLASS_LOCAL => nd_print!(ndo, ": Local")?,
                MEDCLASS_IPV4 => {
                    if len != 7 {
                        bogus(ndo, "= 7")?;
                        return Ok(0);
                    }
                    let addr = get_ipaddr_string(ndo, data, p + 3)?;
                    nd_print!(ndo, ": IPv4 {addr}")?;
                }
                MEDCLASS_MAC => {
                    if len != 9 {
                        bogus(ndo, "= 9")?;
                        return Ok(0);
                    }
                    let addr = get_etheraddr_string(ndo, data, p + 3)?;
                    nd_print!(ndo, ": MAC {addr}")?;
                }
                MEDCLASS_MNB => nd_print!(ndo, ": Magic-Num-Block")?,
                MEDCLASS_PSNDN => nd_print!(ndo, ": PSNDN")?,
                class => nd_print!(ndo, ": Unknown class {class}")?,
            }
        }
        _ => dump_unknown_option(ndo, data, p, len)?,
    }
    dump_option(ndo, data, p, len)?;
    Ok(len)
}

/// Prints the type and the length of a multilink fragment.
/// print-ppp.c, handle_mlppp.
fn handle_mlppp(ndo: &mut Netdissect, data: &[u8], p: usize, length: u32) -> PrintResult {
    if ndo.eflag == 0 {
        nd_print!(ndo, "MLPPP, ")?;
    }
    if length < 2 || !ttest_len(data, p, 2) {
        return nd_print!(ndo, "[|mlppp]");
    }
    // Only the 12-bit sequence numbers.
    let seq = get_be_u16(data, p)? & 0x0fff;
    let flags = get_u8(data, p)? & 0xc0;
    let flags = bittok2str(PPP_ML_FLAG_VALUES, flags.into());
    nd_print!(
        ndo,
        "seq 0x{seq:03x}, Flags [{}], length {length}",
        flags.as_deref().unwrap_or("none")
    )
}

/// Prints `n` bytes from `p` on as text. A byte past the end of the data
/// stops the packet.
fn print_chars(ndo: &mut Netdissect, data: &[u8], p: usize, n: u32) -> Result<usize, Stop> {
    let mut p = p;
    for _ in 0..n {
        fn_print_char(ndo, get_u8(data, p)?)?;
        p += 1;
    }
    Ok(p)
}

/// Prints the fields that every flavor of CHAP has.
/// print-ppp.c, handle_chap.
fn handle_chap(ndo: &mut Netdissect, data: &[u8], p0: usize, length: u32) -> PrintResult {
    if length < 1 {
        return nd_print!(ndo, "[|chap]");
    } else if length < 4 {
        return nd_print!(ndo, "[|chap 0x{:02x}]", get_u8(data, p0)?);
    }
    let code = get_u8(data, p0)?;
    let name = tok2str(CHAPCODE_VALUES, code).unwrap_or("unknown");
    nd_print!(ndo, "CHAP, {name} (0x{code:02x})")?;
    nd_print!(ndo, ", id {}", get_u8(data, p0 + 1)?)?;
    let len = u32::from(get_be_u16(data, p0 + 2)?);
    let mut p = p0 + 4;
    // The sizes of the name and the message come from the length field
    // and wrap around below the bytes already read, like in the original.
    let used = |p: usize| (p - p0) as u32;
    match code {
        CHAP_CHAL | CHAP_RESP => {
            if length - used(p) < 1 {
                return Ok(());
            }
            let val_size = get_u8(data, p)?;
            p += 1;
            if length - used(p) < u32::from(val_size) {
                return Ok(());
            }
            nd_print!(ndo, ", Value ")?;
            for _ in 0..val_size {
                nd_print!(ndo, "{:02x}", get_u8(data, p)?)?;
                p += 1;
            }
            let name_size = len.wrapping_sub(used(p));
            nd_print!(ndo, ", Name ")?;
            print_chars(ndo, data, p, name_size)?;
        }
        CHAP_SUCC | CHAP_FAIL => {
            let msg_size = len.wrapping_sub(used(p));
            nd_print!(ndo, ", Msg ")?;
            print_chars(ndo, data, p, msg_size)?;
        }
        _ => {}
    }
    Ok(())
}

/// Prints PAP, RFC 1334. print-ppp.c, handle_pap.
fn handle_pap(ndo: &mut Netdissect, data: &[u8], p0: usize, length: u32) -> PrintResult {
    if length < 1 {
        return nd_print!(ndo, "[|pap]");
    } else if length < 4 {
        return nd_print!(ndo, "[|pap 0x{:02x}]", get_u8(data, p0)?);
    }
    let code = get_u8(data, p0)?;
    let name = tok2str(PAPCODE_VALUES, code).unwrap_or("unknown");
    nd_print!(ndo, "PAP, {name} (0x{code:02x})")?;
    nd_print!(ndo, ", id {}", get_u8(data, p0 + 1)?)?;
    let len = u32::from(get_be_u16(data, p0 + 2)?);
    let mut p = p0 + 4;
    if len > length {
        return nd_print!(ndo, ", length {len} > packet size");
    }
    let length = len;
    if length < 4 {
        return nd_print!(ndo, ", length {length} < PAP header length");
    }
    // Every read below stays within `length` bytes from `p0`.
    let left = |p: usize| length - (p - p0) as u32;
    match code {
        PAP_AREQ => {
            // A valid Authenticate-Request has 6 bytes or more.
            if len < 6 {
                return nd_print!(ndo, "[|pap]");
            }
            if left(p) < 1 {
                return Ok(());
            }
            let peerid_len = get_u8(data, p)?;
            p += 1;
            if left(p) < u32::from(peerid_len) {
                return Ok(());
            }
            nd_print!(ndo, ", Peer ")?;
            p = print_chars(ndo, data, p, peerid_len.into())?;
            if left(p) < 1 {
                return Ok(());
            }
            let passwd_len = get_u8(data, p)?;
            p += 1;
            if left(p) < u32::from(passwd_len) {
                return Ok(());
            }
            nd_print!(ndo, ", Name ")?;
            print_chars(ndo, data, p, passwd_len.into())?;
        }
        PAP_AACK | PAP_ANAK => {
            // RFC 1334 says both have 5 bytes or more.
            if len < 5 {
                return nd_print!(ndo, "[|pap]");
            }
            if left(p) < 1 {
                return Ok(());
            }
            let msg_len = get_u8(data, p)?;
            p += 1;
            if left(p) < u32::from(msg_len) {
                return Ok(());
            }
            nd_print!(ndo, ", Msg ")?;
            print_chars(ndo, data, p, msg_len.into())?;
        }
        _ => {}
    }
    Ok(())
}

/// print-ppp.c, print_ipcp_config_options.
fn print_ipcp_config_options(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    length: u32,
) -> Result<u32, Stop> {
    option_or_trunc(ndo, "ipcp", |ndo| ipcp_option(ndo, data, p, length))
}

fn ipcp_option(ndo: &mut Netdissect, data: &[u8], p: usize, length: u32) -> Result<u32, Goto> {
    let Some((opt, len)) = option_header(ndo, data, p, length, IPCPOPT_VALUES, "unknown")? else {
        return Ok(0);
    };
    // The suboptions of header compression move the start of the dump
    // with -vv, like in the original.
    let mut p = p;
    match opt {
        IPCPOPT_2ADDR => {
            if len != 10 {
                bogus(ndo, "= 10")?;
                return Ok(len);
            }
            let src = get_ipaddr_string(ndo, data, p + 2)?;
            let dst = get_ipaddr_string(ndo, data, p + 6)?;
            nd_print!(ndo, ": src {src}, dst {dst}")?;
        }
        IPCPOPT_IPCOMP => {
            if len < 4 {
                bogus(ndo, ">= 4")?;
                return Ok(0);
            }
            let compproto = get_be_u16(data, p + 2)?;
            let name = tok2str(IPCPOPT_COMPPROTO_VALUES, compproto).unwrap_or("Unknown");
            nd_print!(ndo, ": {name} (0x{compproto:02x}):")?;
            if compproto == IPCPOPT_IPCOMP_HDRCOMP {
                if len < IPCPOPT_IPCOMP_MINLEN {
                    bogus(ndo, &format!(">= {IPCPOPT_IPCOMP_MINLEN}"))?;
                    return Ok(0);
                }
                tcheck(data, p + 2, IPCPOPT_IPCOMP_MINLEN as usize)?;
                nd_print!(
                    ndo,
                    "\n\t    TCP Space {}, non-TCP Space {}, maxPeriod {}, maxTime {}, maxHdr {}",
                    get_be_u16(data, p + 4)?,
                    get_be_u16(data, p + 6)?,
                    get_be_u16(data, p + 8)?,
                    get_be_u16(data, p + 10)?,
                    get_be_u16(data, p + 12)?
                )?;
                if len > IPCPOPT_IPCOMP_MINLEN {
                    let mut total = len - IPCPOPT_IPCOMP_MINLEN;
                    p += IPCPOPT_IPCOMP_MINLEN as usize;
                    nd_print!(ndo, "\n\t      Suboptions, length {total}")?;
                    while total >= 2 {
                        tcheck(data, p, 2)?;
                        let subopt = get_u8(data, p)?;
                        let suboptlen = u32::from(get_u8(data, p + 1)?);
                        if subopt == 0 || suboptlen == 0 {
                            break;
                        }
                        let name =
                            tok2str(IPCPOPT_COMPPROTO_SUBOPT_VALUES, subopt).unwrap_or("Unknown");
                        nd_print!(ndo, "\n\t\t{name} Suboption #{subopt}, length {suboptlen}")?;
                        if total < suboptlen {
                            nd_print!(ndo, " [remaining suboptions length {total} < {suboptlen}]")?;
                            nd_print_invalid(ndo)?;
                            break;
                        }
                        total -= suboptlen;
                        p += suboptlen as usize;
                    }
                }
            }
        }
        IPCPOPT_ADDR | IPCPOPT_MOBILE4 | IPCPOPT_PRIDNS | IPCPOPT_PRINBNS | IPCPOPT_SECDNS
        | IPCPOPT_SECNBNS => {
            if len != 6 {
                bogus(ndo, "= 6")?;
                return Ok(0);
            }
            let addr = get_ipaddr_string(ndo, data, p + 2)?;
            nd_print!(ndo, ": {addr}")?;
        }
        _ => dump_unknown_option(ndo, data, p, len)?,
    }
    if ttest_len(data, p + 2, (len - 2) as usize) {
        dump_option(ndo, data, p, len)?;
    }
    Ok(len)
}

/// print-ppp.c, print_ip6cp_config_options.
fn print_ip6cp_config_options(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    length: u32,
) -> Result<u32, Stop> {
    option_or_trunc(ndo, "ip6cp", |ndo| {
        let Some((opt, len)) = option_header(ndo, data, p, length, IP6CPOPT_VALUES, "unknown")?
        else {
            return Ok(0);
        };
        match opt {
            IP6CP_IFID => {
                if len != 10 {
                    bogus(ndo, "= 10")?;
                    return Ok(len);
                }
                tcheck(data, p + 2, 8)?;
                nd_print!(
                    ndo,
                    ": {:04x}:{:04x}:{:04x}:{:04x}",
                    get_be_u16(data, p + 2)?,
                    get_be_u16(data, p + 4)?,
                    get_be_u16(data, p + 6)?,
                    get_be_u16(data, p + 8)?
                )?;
            }
            _ => dump_unknown_option(ndo, data, p, len)?,
        }
        dump_option(ndo, data, p, len)?;
        Ok(len)
    })
}

/// print-ppp.c, print_ccp_config_options.
fn print_ccp_config_options(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    length: u32,
) -> Result<u32, Stop> {
    option_or_trunc(ndo, "ccp", |ndo| {
        let Some((opt, len)) = option_header(ndo, data, p, length, CCPCONFOPTS_VALUES, "Unknown")?
        else {
            return Ok(0);
        };
        match opt {
            CCPOPT_BSDCOMP => {
                if len < 3 {
                    bogus(ndo, ">= 3")?;
                    return Ok(len);
                }
                let value = get_u8(data, p + 2)?;
                nd_print!(
                    ndo,
                    ": Version: {}, Dictionary Bits: {}",
                    value >> 5,
                    value & 0x1f
                )?;
            }
            CCPOPT_MVRCA => {
                if len < 4 {
                    bogus(ndo, ">= 4")?;
                    return Ok(len);
                }
                let value = get_u8(data, p + 2)?;
                let pxp = if value & 0x20 != 0 {
                    "Enabled"
                } else {
                    "Disabled"
                };
                nd_print!(
                    ndo,
                    ": Features: {}, PxP: {pxp}, History: {}, #CTX-ID: {}",
                    (value & 0xc0) >> 6,
                    value & 0x1f,
                    get_u8(data, p + 3)?
                )?;
            }
            CCPOPT_DEFLATE => {
                if len < 4 {
                    bogus(ndo, ">= 4")?;
                    return Ok(len);
                }
                let window = get_u8(data, p + 2)?;
                let method = window & 0x0f;
                let check = get_u8(data, p + 3)?;
                let name = if method == 8 { "zlib" } else { "unknown" };
                nd_print!(
                    ndo,
                    ": Window: {}K, Method: {name} (0x{method:x}), MBZ: {}, CHK: {}",
                    (window & 0xf0) >> 4,
                    (check & 0xfc) >> 2,
                    check & 0x03
                )?;
            }
            _ => dump_unknown_option(ndo, data, p, len)?,
        }
        dump_option(ndo, data, p, len)?;
        Ok(len)
    })
}

/// print-ppp.c, print_bacp_config_options.
fn print_bacp_config_options(
    ndo: &mut Netdissect,
    data: &[u8],
    p: usize,
    length: u32,
) -> Result<u32, Stop> {
    option_or_trunc(ndo, "bacp", |ndo| {
        let Some((opt, len)) = option_header(ndo, data, p, length, BACCONFOPTS_VALUES, "Unknown")?
        else {
            return Ok(0);
        };
        match opt {
            BACPOPT_FPEER => {
                if len != 6 {
                    bogus(ndo, "= 6")?;
                    return Ok(len);
                }
                nd_print!(ndo, ": Magic-Num 0x{:08x}", get_be_u32(data, p + 2)?)?;
            }
            _ => dump_unknown_option(ndo, data, p, len)?,
        }
        dump_option(ndo, data, p, len)?;
        Ok(len)
    })
}

/// Removes the octet escapes of PPP in HDLC-like framing, RFC 1662, from
/// the captured bytes at `p` and prints the frame they give. `length` is
/// the length on the wire. print-ppp.c, ppp_hdlc.
fn ppp_hdlc(ndo: &mut Netdissect, data: &[u8], p: usize, length: u32) -> PrintResult {
    let captured = after(data, p);
    if captured.is_empty() || length == 0 {
        return Ok(());
    }
    // Every frame around this one has a buffer too. At the limit the run
    // ends like after a malloc that fails.
    let size = captured.len();
    if ndo.hdlc_bytes.saturating_add(size) > MAX_HDLC_BYTES {
        let message = b"ppp_hdlc: malloc".to_vec();
        return Err(Stop::Fatal(S_ERR_ND_MEM_ALLOC, message));
    }
    ndo.hdlc_bytes += size;
    let mut b = Vec::with_capacity(size);
    let mut bytes = captured.iter();
    while let Some(&c) = bytes.next() {
        if c == 0x7d {
            // An escape as the last byte ends the frame.
            let Some(&next) = bytes.next() else {
                break;
            };
            b.push(next ^ 0x20);
        } else {
            b.push(c);
        }
    }
    // The original prints the frame from a buffer of its own, which ends
    // where the unescaped bytes end.
    ndo.push_buffer();
    let printed = ppp_hdlc_frame(ndo, &b);
    ndo.pop_packet_info();
    ndo.hdlc_bytes -= size;
    printed
}

/// Prints the unescaped frame `b` of `ppp_hdlc`.
fn ppp_hdlc_frame(ndo: &mut Netdissect, b: &[u8]) -> PrintResult {
    let length = b.len() as u32;
    let Ok(first) = get_u8(b, 0) else {
        return nd_print_trunc(ndo);
    };
    // A guess of a protocol field of one byte first.
    match u16::from(first) {
        PPP_IP => return ip_print(ndo, after(b, 1), length - 1),
        PPP_IPV6 => return ip6_print(ndo, after(b, 1), length - 1),
        _ => {}
    }
    let Ok(proto) = get_be_u16(b, 0) else {
        return nd_print_trunc(ndo);
    };
    let (proto, offset) = if proto == u16::from_be_bytes([PPP_ADDRESS, PPP_CONTROL]) {
        // A PPP frame with its address and control bytes.
        let Ok(proto) = get_be_u16(b, 2) else {
            return nd_print_trunc(ndo);
        };
        (proto, 4)
    } else {
        // The last guess, a protocol field of two bytes.
        (proto, 2)
    };
    if proto & 0xff00 == 0x7e00 {
        return nd_print!(ndo, "(protocol 0x{proto:04x} invalid)");
    }
    handle_ppp(ndo, proto, b, offset, length - offset as u32)
}

/// Prints the payload of a PPP frame by its protocol. `data` has the
/// protocol field before `p`. print-ppp.c, handle_ppp.
fn handle_ppp(ndo: &mut Netdissect, proto: u16, data: &[u8], p: usize, length: u32) -> PrintResult {
    if proto & 0xff00 == 0x7e00 {
        // An escape code. The frame starts at the second byte of the
        // protocol field.
        return ppp_hdlc(ndo, data, p.saturating_sub(1), length);
    }
    match proto {
        PPP_LCP | PPP_IPCP | PPP_OSICP | PPP_MPLSCP | PPP_IPV6CP | PPP_CCP | PPP_BACP => {
            handle_ctrl_proto(ndo, proto, data, p, length)
        }
        PPP_ML => handle_mlppp(ndo, data, p, length),
        PPP_CHAP => handle_chap(ndo, data, p, length),
        PPP_PAP => handle_pap(ndo, data, p, length),
        // The original does not decode BAP yet.
        PPP_BAP => Ok(()),
        ETHERTYPE_IP | PPP_VJNC | PPP_IP => ip_print(ndo, after(data, p), length),
        ETHERTYPE_IPV6 | PPP_IPV6 => ip6_print(ndo, after(data, p), length),
        ETHERTYPE_IPX | PPP_IPX => ipx_print(ndo, after(data, p), length),
        PPP_OSI => isoclns_print(ndo, after(data, p), length),
        PPP_MPLS_UCAST | PPP_MPLS_MCAST => mpls_print(ndo, after(data, p), length),
        PPP_COMP => nd_print!(ndo, "compressed PPP data"),
        _ => {
            match tok2str(PPPTYPE2STR, proto) {
                Some(name) => nd_print!(ndo, "{name} ")?,
                None => nd_print!(ndo, "unknown PPP protocol (0x{proto:04x}) ")?,
            }
            print_unknown_data(ndo, data, p, "\n\t", length)?;
            Ok(())
        }
    }
}

/// Prints a PPP frame, which starts with the address and control bytes
/// when it has them. Returns the length of the PPP header, or 0 when the
/// frame is too short. print-ppp.c, ppp_print.
pub fn ppp_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> Result<u32, Stop> {
    ndo.protocol = "ppp";
    let olen = length;
    if length < 2 {
        nd_print_trunc(ndo)?;
        return Ok(0);
    }
    let mut length = length;
    let mut hdr_len = 0;
    let header = get_be_u16(p, 0)?;
    let [address, control] = header.to_be_bytes();
    if control == PPP_CONTROL && [PPP_PPPD_IN, PPP_PPPD_OUT, PPP_ADDRESS].contains(&address) {
        if ndo.eflag != 0 {
            match address {
                PPP_PPPD_IN => nd_print!(ndo, "In  ")?,
                PPP_PPPD_OUT => nd_print!(ndo, "Out ")?,
                _ => {}
            }
        }
        length -= 2;
        hdr_len += 2;
    }
    if length < 2 {
        nd_print_trunc(ndo)?;
        return Ok(0);
    }
    let first = get_u8(p, hdr_len)?;
    // An odd first byte is a protocol field of one byte.
    let proto = if first % 2 == 1 {
        length -= 1;
        hdr_len += 1;
        u16::from(first)
    } else {
        let proto = get_be_u16(p, hdr_len)?;
        length -= 2;
        hdr_len += 2;
        proto
    };
    if ndo.eflag != 0 {
        let typestr = tok2str(PPPTYPE2STR, proto);
        nd_print!(
            ndo,
            "{} (0x{proto:04x}), length {olen}",
            typestr.unwrap_or("unknown")
        )?;
        if typestr.is_none() {
            return Ok(hdr_len as u32);
        }
        nd_print!(ndo, ": ")?;
    }
    handle_ppp(ndo, proto, p, hdr_len, length)?;
    Ok(hdr_len as u32)
}

/// The printer for `DLT_PPP` and `DLT_PPP_PPPD`. print-ppp.c, ppp_if_print.
pub fn ppp_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ppp";
    if h.caplen < PPP_HDRLEN {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(h.caplen);
        return Ok(());
    }
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(PPP_HDRLEN);
    ppp_print(ndo, p, h.len)?;
    Ok(())
}

/// The printer for `DLT_PPP_SERIAL`, PPP in HDLC-like framing of RFC 1662
/// or Cisco PPP with HDLC framing of RFC 1547. print-ppp.c,
/// ppp_hdlc_if_print.
pub fn ppp_hdlc_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ppp_hdlc";
    let length = h.len;
    let caplen = h.caplen;
    let short = |ndo: &mut Netdissect| {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        Ok(())
    };
    if caplen < 2 {
        return short(ndo);
    }
    let address = get_u8(p, 0)?;
    match address {
        PPP_ADDRESS => {
            if caplen < 4 {
                return short(ndo);
            }
            if ndo.eflag != 0 {
                nd_print!(ndo, "{address:02x} {:02x} {length} ", get_u8(p, 1)?)?;
            }
            let proto = get_be_u16(p, 2)?;
            match tok2str(PPPTYPE2STR, proto) {
                Some(name) => nd_print!(ndo, "{name}: ")?,
                None => nd_print!(ndo, "unknown PPP protocol (0x{proto:04x}): ")?,
            }
            handle_ppp(ndo, proto, p, 4, length.wrapping_sub(4))?;
        }
        CHDLC_UNICAST | CHDLC_BCAST => return chdlc_if_print(ndo, h, p),
        _ => {
            if caplen < 4 {
                return short(ndo);
            }
            if ndo.eflag != 0 {
                nd_print!(ndo, "{address:02x} {:02x} {length} ", get_u8(p, 1)?)?;
            }
            nd_print!(
                ndo,
                "unknown addr {:02x}; ctrl {:02x}",
                get_u8(p, 2)?,
                get_u8(p, 3)?
            )?;
        }
    }
    // Both branches count the address and control bytes, and the first
    // the protocol field too.
    let hdrlen = if address == PPP_ADDRESS { 4 } else { 2 };
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(hdrlen);
    Ok(())
}

/// The printer for `DLT_PPP_BSDOS`. Outside BSD/OS the original prints
/// nothing for it. print-ppp.c, ppp_bsdos_if_print.
pub fn ppp_bsdos_if_print(_ndo: &mut Netdissect, _h: &PacketHeader, _p: &[u8]) -> PrintResult {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let header = read("ppp.h");
        let source = read("print-ppp.c");
        let mut defines = c_defines(&header);
        defines.extend(c_defines(&source));
        for (name, value) in rust_constants(include_str!("print_ppp.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables = [
            (values(PPPTYPE2STR), "ppptype2str"),
            (values(CPCODES), "cpcodes"),
            (values(CCPCONFOPTS_VALUES), "ccpconfopts_values"),
            (values(BACCONFOPTS_VALUES), "bacconfopts_values"),
            (values(IPCPOPT_VALUES), "ipcpopt_values"),
            (values(IPCPOPT_COMPPROTO_VALUES), "ipcpopt_compproto_values"),
            (
                values(IPCPOPT_COMPPROTO_SUBOPT_VALUES),
                "ipcpopt_compproto_subopt_values",
            ),
            (values(IP6CPOPT_VALUES), "ip6cpopt_values"),
            (values(AUTHALG_VALUES), "authalg_values"),
            (values(PPP_CALLBACK_VALUES), "ppp_callback_values"),
            (values(CHAPCODE_VALUES), "chapcode_values"),
            (values(PAPCODE_VALUES), "papcode_values"),
            (values(PPP_ML_FLAG_VALUES), "ppp_ml_flag_values"),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }
        // The names of the LCP options are a plain array of strings.
        let (_, body) = source.split_once("lcpconfopts[] = {").expect("lcpconfopts");
        let names: Vec<&str> = body
            .lines()
            .map(str::trim)
            .take_while(|line| !line.starts_with("};"))
            .filter_map(|line| line.strip_prefix('"')?.split_once('"'))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, LCPCONFOPTS);
    }

    /// The output of ppp_print with -n for `frame`.
    fn ppp(frame: &[u8], eflag: u32, vflag: u32) -> String {
        let length = u32::try_from(frame.len()).expect("a small frame");
        ppp_with_length(frame, length, eflag, vflag)
    }

    /// The output of ppp_print with -n for the captured part of a frame of
    /// `length` bytes.
    fn ppp_with_length(frame: &[u8], length: u32, eflag: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.eflag = eflag;
            ndo.vflag = vflag;
            if let Err(stop) = ppp_print(&mut ndo, frame, length) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// The output of a link-layer printer and the length of the link-layer
    /// header it counts.
    fn if_print(
        printer: crate::print::IfPrintFn,
        packet: &[u8],
        length: u32,
        eflag: u32,
    ) -> (String, u32) {
        let mut out = Vec::new();
        let ll_hdr_len;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.eflag = eflag;
            let h = PacketHeader {
                ts: Default::default(),
                caplen: u32::try_from(packet.len()).expect("a small packet"),
                len: length,
            };
            if let Err(stop) = printer(&mut ndo, &h, packet) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
            ll_hdr_len = ndo.ll_hdr_len;
        }
        (String::from_utf8(out).expect("text"), ll_hdr_len)
    }

    #[test]
    fn headers() {
        // A protocol field of one byte, after the address and control
        // bytes.
        assert_eq!(
            ppp(&[0xff, 0x03, 0x3d, 0xc0, 0x12], 0, 0),
            "MLPPP, seq 0x012, Flags [begin, end], length 2"
        );
        assert_eq!(
            ppp(&[0x3d, 0x00, 0x12], 1, 0),
            "MLPPP (0x003d), length 3: seq 0x012, Flags [none], length 2"
        );
        // The direction of DLT_PPP_PPPD.
        let pap = [0x01, 0x07, 0x00, 0x0a, 0x02, b'a', b'b', 0x02, b'c', b'd'];
        let frame = [&[0x00, 0x03, 0xc0, 0x23][..], &pap].concat();
        assert_eq!(
            ppp(&frame, 1, 0),
            "In  PAP (0xc023), length 14: PAP, Auth-Req (0x01), id 7, Peer ab, Name cd"
        );
        let frame = [&[0x01, 0x03, 0xc0, 0x23][..], &pap].concat();
        assert!(ppp(&frame, 1, 0).starts_with("Out PAP (0xc023)"));
        // An unknown protocol ends the frame with -e and is dumped
        // without it.
        assert_eq!(
            ppp(&[0xff, 0x03, 0x12, 0x34, 0xaa], 1, 0),
            "unknown (0x1234), length 5"
        );
        assert_eq!(
            ppp(&[0xff, 0x03, 0x12, 0x34, 0xaa], 0, 0),
            "unknown PPP protocol (0x1234) \n\t0x0000:  aa"
        );
        assert_eq!(ppp(&[0xff, 0x03, 0x00, 0xfd], 0, 0), "compressed PPP data");
        // Frames too short for a protocol field.
        assert_eq!(ppp(&[0x21], 0, 0), " [|ppp]");
        assert_eq!(ppp(&[0xff, 0x03, 0x21], 0, 0), " [|ppp]");
    }

    #[test]
    fn escaped_frames() {
        // An escape code as the protocol field restarts the frame at its
        // second byte, with 0x7d 0x23 for 0x03.
        let frame = [
            0xff, 0x03, 0x7e, 0xff, 0x7d, 0x23, 0xc0, 0x21, 0x05, 0x01, 0x00, 0x04,
        ];
        assert_eq!(
            ppp(&frame, 0, 0),
            "LCP, Term-Request (0x05), id 1, length 6"
        );
        // An escape code inside the unescaped frame.
        let frame = [0xff, 0x03, 0x7e, 0x7e, 0x7e, 0x01];
        assert_eq!(ppp(&frame, 0, 0), "(protocol 0x7e7e invalid)");
        // An escape as the last byte ends the frame.
        assert_eq!(ppp(&[0xff, 0x03, 0x7e, 0xff, 0x7d], 0, 0), " [|ppp]");
    }

    #[test]
    fn control_protocols() {
        let echo = [0xc0, 0x21, 0x09, 0x01, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04];
        assert_eq!(
            ppp(&echo, 0, 0),
            "LCP, Echo-Request (0x09), id 1, length 10"
        );
        assert_eq!(
            ppp(&echo, 0, 1),
            "LCP, Echo-Request (0x09), id 1, length 10\n\tencoded length 8 \
             (=Option(s) length 4)\n\t  Magic-Num 0x01020304"
        );
        assert_eq!(
            ppp(&echo, 0, 2),
            "LCP, Echo-Request (0x09), id 1, length 10\n\tencoded length 8 \
             (=Option(s) length 4)\n\t0x0000:  c021 0901 0008\n\t  Magic-Num 0x01020304"
        );
        // The encoded length against the length of the packet.
        let mut long = echo;
        long[5] = 9;
        assert!(ppp(&long, 0, 1).ends_with("\n\tencoded length 9 (> packet length 8))"));
        long[5] = 3;
        assert!(ppp(&long, 0, 1).ends_with("\n\tencoded length 3 (< 4))"));
        assert_eq!(ppp(&echo[..5], 0, 0), "LCP, [|LCP]");
        // The message of an identification runs four bytes past its end in
        // the original.
        let ident = [
            0xc0, 0x21, 0x0c, 0x01, 0x00, 0x0b, 0, 0, 0, 1, b'a', b'b', b'c',
        ];
        assert_eq!(
            ppp(&ident, 0, 1),
            "LCP, Ident (0x0c), id 1, length 13\n\tencoded length 11 (=Option(s) length 7)\
             \n\t  Magic-Num 0x00000001\n\t  Message\n\t    abc[|LCP]"
        );
        let reject = [0xc0, 0x21, 0x08, 0x02, 0x00, 0x06, 0x80, 0x57];
        assert!(
            ppp(&reject, 0, 1).ends_with("\n\t  Rejected IP6CP Protocol (0x8057)"),
            "{}",
            ppp(&reject, 0, 1)
        );
        assert_eq!(
            ppp(&[0x80, 0x23, 0x01, 0x01, 0x00, 0x04], 0, 0),
            "OSICP, Conf-Request (0x01), id 1, length 6"
        );
    }

    #[test]
    fn options() {
        let ipcp = [
            0x80, 0x21, 0x01, 0x01, 0x00, 0x0a, 0x03, 0x06, 0x0a, 0x00, 0x00, 0x01,
        ];
        assert_eq!(
            ppp(&ipcp, 0, 1),
            "IPCP, Conf-Request (0x01), id 1, length 12\n\tencoded length 10 \
             (=Option(s) length 6)\n\t  IP-Addr Option (0x03), length 6: 10.0.0.1"
        );
        // An option longer than the rest of the options.
        let lcp = [
            0xc0, 0x21, 0x01, 0x01, 0x00, 0x0a, 0x01, 0x08, 0x05, 0xdc, 0x00, 0x00,
        ];
        assert!(ppp(&lcp, 0, 1).ends_with(
            "\n\t  MRU Option (0x01), length 8 (length bogus, should be = 4) \
             [remaining options length 6 < 8] (invalid)"
        ));
        let lcp = [
            0xc0, 0x21, 0x02, 0x01, 0x00, 0x0b, 0x03, 0x05, 0xc2, 0x23, 0x05, 0x40, 0x02,
        ];
        assert!(ppp(&lcp, 0, 1).ends_with(
            "\n\t  Auth-Prot Option (0x03), length 5: CHAP, MD5\n\tunknown LCP option 0x40"
        ));
        let ccp = [0x80, 0xfd, 0x01, 0x01, 0x00, 0x08, 0x1a, 0x04, 0x78, 0x00];
        assert!(ppp(&ccp, 0, 1).ends_with(
            "\n\t  Deflate Option (0x1a), length 4: Window: 7K, Method: zlib (0x8), MBZ: 0, \
             CHK: 0"
        ));
        let ip6cp = [
            0x80, 0x57, 0x01, 0x01, 0x00, 0x0e, 0x01, 0x0a, 0, 1, 0, 2, 0, 3, 0, 4,
        ];
        assert!(
            ppp(&ip6cp, 0, 1)
                .ends_with("\n\t  Interface-ID Option (0x01), length 10: 0001:0002:0003:0004")
        );
        // A cut option.
        let printed = ppp_with_length(&ip6cp[..12], 16, 0, 1);
        assert!(printed.ends_with("length 10[|ip6cp]"), "{printed}");
    }

    #[test]
    fn authentication() {
        let challenge = [
            0xc2, 0x23, 0x01, 0x02, 0x00, 0x09, 0x02, 0xde, 0xad, b'r', b'1',
        ];
        assert_eq!(
            ppp(&challenge, 0, 0),
            "CHAP, Challenge (0x01), id 2, Value dead, Name r1"
        );
        // A name past the end of the captured bytes.
        let mut long = challenge;
        long[5] = 10;
        assert_eq!(
            ppp(&long, 0, 0),
            "CHAP, Challenge (0x01), id 2, Value dead, Name r1 [Truncated]"
        );
        assert_eq!(
            ppp(&[0xc2, 0x23, 0x03, 0x02, 0x00, 0x06, b'o', b'k'], 0, 0),
            "CHAP, Success (0x03), id 2, Msg ok"
        );
        assert_eq!(ppp(&[0xc2, 0x23, 0x03, 0x02], 0, 0), "[|chap 0x03]");
        let pap = [0xc0, 0x23, 0x01, 0x07, 0x00, 0x0b, 0x02, b'a', b'b'];
        assert_eq!(
            ppp(&pap, 0, 0),
            "PAP, Auth-Req (0x01), id 7, length 11 > packet size"
        );
        assert_eq!(
            ppp(&[0xc0, 0x23, 0x02, 0x07, 0x00, 0x03, 0x00], 0, 0),
            "PAP, Auth-ACK (0x02), id 7, length 3 < PAP header length"
        );
        assert_eq!(
            ppp(&[0xc0, 0x23, 0x02, 0x07, 0x00, 0x04], 0, 0),
            "PAP, Auth-ACK (0x02), id 7[|pap]"
        );
    }

    #[test]
    fn link_types() {
        let frame = [0xff, 0x03, 0x00, 0xfd];
        assert_eq!(
            if_print(ppp_if_print, &frame, 4, 0),
            ("compressed PPP data".to_owned(), 4)
        );
        assert_eq!(
            if_print(ppp_if_print, &frame[..3], 4, 0),
            (" [|ppp]".to_owned(), 3)
        );
        assert_eq!(
            if_print(ppp_hdlc_if_print, &frame, 4, 1),
            ("ff 03 4 Compressed: compressed PPP data".to_owned(), 4)
        );
        assert_eq!(
            if_print(ppp_hdlc_if_print, &[1, 2, 3, 4], 4, 1),
            ("01 02 4 unknown addr 03; ctrl 04".to_owned(), 2)
        );
        assert_eq!(
            if_print(ppp_hdlc_if_print, &[0xff, 0x03, 0x00], 4, 0),
            (" [|ppp_hdlc]".to_owned(), 3)
        );
        assert_eq!(
            if_print(ppp_hdlc_if_print, &[0x00], 4, 0),
            (" [|ppp_hdlc]".to_owned(), 1)
        );
    }

    #[test]
    fn buffers_of_nested_frames_have_a_limit() {
        // An escaped frame with OSI data, whose NLPID 0xcf is PPP again.
        let frame = [0x7e, 0x00, 0x23, 0xcf].repeat(3);
        let print = |used| {
            let mut out = Vec::new();
            let mut ndo = Netdissect::new(&mut out);
            ndo.hdlc_bytes = used;
            let printed = ppp_print(&mut ndo, &frame, frame.len() as u32);
            (printed, ndo.hdlc_bytes)
        };
        // The buffers have 11, 7 and 3 bytes.
        let used = MAX_HDLC_BYTES - 21;
        let (printed, after) = print(used);
        assert!(!matches!(printed, Err(Stop::Fatal(..))));
        assert_eq!(after, used);
        let (printed, _) = print(used + 1);
        let Err(Stop::Fatal(status, message)) = printed else {
            panic!("no error at the limit");
        };
        assert_eq!(status, S_ERR_ND_MEM_ALLOC);
        assert_eq!(message, b"ppp_hdlc: malloc");
    }

    /// The protocols that the printer decodes itself.
    const PROTOCOLS: [u16; 11] = [
        PPP_LCP, PPP_IPCP, PPP_OSICP, PPP_IPV6CP, PPP_CCP, PPP_BACP, PPP_CHAP, PPP_PAP, PPP_ML,
        0x7eff, 0x7e21,
    ];

    /// The option types to try after a control code. Only the
    /// configuration codes have options.
    fn option_types(code: u8) -> Vec<u8> {
        if (CPCODES_CONF_REQ..=CPCODES_CONF_REJ).contains(&code) {
            (0..=32).chain([128, 129, 130, 255]).collect()
        } else {
            vec![0, 0xff]
        }
    }

    #[test]
    fn hostile_frames_do_not_panic() {
        for proto in PROTOCOLS {
            for code in 0..=16 {
                for option in option_types(code) {
                    for option_length in [0, 1, 2, 3, 4, 5, 6, 10, 14, 18, 0xff] {
                        let mut frame = vec![0xff, 0x03];
                        frame.extend(proto.to_be_bytes());
                        frame.extend([code, 1, 0, 24, option, option_length]);
                        frame.extend((0u8..18).map(|i| i.wrapping_mul(0x5d) | 1));
                        for end in [5, 8, 13, 17, frame.len()] {
                            for vflag in [0, 1, 2] {
                                ppp(&frame[..end], 0, vflag);
                                ppp(&frame[..end], 1, vflag);
                            }
                        }
                        // The encoded length of every size.
                        for encoded in [0, 4, 5, 8, 12, 0xff] {
                            frame[7] = encoded;
                            ppp(&frame, 0, 2);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn hostile_link_headers_do_not_panic() {
        for address in [0x00, 0x01, 0x0f, 0x8f, 0xff] {
            for second in [0x00, 0x03, 0x7d, 0x7e] {
                let frame = [address, second, 0x7e, 0x7d, 0x7d, 0x21, 0x45, 0x00];
                for end in 0..=frame.len() {
                    for length in [0, 1, 4, 8, 1000] {
                        for printer in [ppp_if_print, ppp_hdlc_if_print] {
                            if_print(printer, &frame[..end], length, 1);
                            if_print(printer, &frame[..end], length, 0);
                        }
                    }
                }
            }
        }
    }
}
