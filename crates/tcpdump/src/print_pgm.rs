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
// Original code by Andy Heffernan (ahh@juniper.net)

//! Pragmatic General Multicast (PGM) printer, after print-pgm.c. The
//! messages follow RFC 3208.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{
    addrtostr, addrtostr6, get_ip6addr_string, get_ipaddr_string, tcpport_string,
};
use crate::af::{AFNUM_INET, AFNUM_INET6};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::ipproto::IPPROTO_PGM;
use crate::netdissect::{
    Goto, Netdissect, PacketType, PrintResult, Truncated, nd_print, tcheck, trunc_here,
};
use crate::print_ip::{IP_DST, IP_SRC};
use crate::print_ip6::{IP6_DST, IP6_SRC, ip_next_proto};
use crate::print_zeromq::zmtp1_datagram_print;

/// The size of struct pgm_header. The type is at 4, the options at 5, the
/// global source id at 8 and the length at 14.
const HEADER_LEN: usize = 16;
/// The size of struct pgm_spm, struct pgm_poll and struct pgm_nak, the
/// messages that an address follows.
const SPM_LEN: usize = 16;
const POLL_LEN: usize = 12;
const NAK_LEN: usize = 8;
/// The size of struct pgm_polr, struct pgm_data and struct pgm_ack.
const POLR_LEN: usize = 8;
const DATA_LEN: usize = 8;
const ACK_LEN: usize = 8;

const PGM_SPM: u8 = 0;
const PGM_POLL: u8 = 1;
const PGM_POLR: u8 = 2;
const PGM_ODATA: u8 = 4;
const PGM_RDATA: u8 = 5;
const PGM_NAK: u8 = 8;
const PGM_NULLNAK: u8 = 9;
const PGM_NCF: u8 = 10;
const PGM_ACK: u8 = 11;
const PGM_SPMR: u8 = 12;

const PGM_OPT_BIT_PRESENT: u8 = 0x01;

const PGM_OPT_LENGTH: u8 = 0x00;
const PGM_OPT_FRAGMENT: u8 = 0x01;
const PGM_OPT_NAK_LIST: u8 = 0x02;
const PGM_OPT_JOIN: u8 = 0x03;
const PGM_OPT_NAK_BO_IVL: u8 = 0x04;
const PGM_OPT_NAK_BO_RNG: u8 = 0x05;
const PGM_OPT_REDIRECT: u8 = 0x07;
const PGM_OPT_PARITY_PRM: u8 = 0x08;
const PGM_OPT_PARITY_GRP: u8 = 0x09;
const PGM_OPT_CURR_TGSIZE: u8 = 0x0A;
const PGM_OPT_NBR_UNREACH: u8 = 0x0B;
const PGM_OPT_PATH_NLA: u8 = 0x0C;
const PGM_OPT_SYN: u8 = 0x0D;
const PGM_OPT_FIN: u8 = 0x0E;
const PGM_OPT_RST: u8 = 0x0F;
const PGM_OPT_CR: u8 = 0x10;
const PGM_OPT_CRQST: u8 = 0x11;
const PGM_OPT_PGMCC_DATA: u8 = 0x12;
const PGM_OPT_PGMCC_FEEDBACK: u8 = 0x13;

const PGM_OPT_MASK: u8 = 0x7f;
/// The end of options marker.
const PGM_OPT_END: u8 = 0x80;
const PGM_MIN_OPT_LEN: u8 = 4;

const PGM_OPT_LENGTH_LEN: u8 = 4;
const PGM_OPT_FRAGMENT_LEN: u8 = 16;
const PGM_OPT_JOIN_LEN: u8 = 8;
const PGM_OPT_NAK_BO_IVL_LEN: u8 = 12;
const PGM_OPT_NAK_BO_RNG_LEN: u8 = 12;
const PGM_OPT_REDIRECT_FIXED_LEN: u8 = 8;
const PGM_OPT_PARITY_PRM_LEN: u8 = 8;
const PGM_OPT_PARITY_GRP_LEN: u8 = 8;
const PGM_OPT_CURR_TGSIZE_LEN: u8 = 8;
const PGM_OPT_NBR_UNREACH_LEN: u8 = 4;
const PGM_OPT_SYN_LEN: u8 = 4;
const PGM_OPT_FIN_LEN: u8 = 4;
const PGM_OPT_RST_LEN: u8 = 4;
const PGM_OPT_CRQST_LEN: u8 = 4;
const PGM_OPT_PGMCC_DATA_FIXED_LEN: u8 = 12;
const PGM_OPT_PGMCC_FEEDBACK_FIXED_LEN: u8 = 12;

/// The size of an address of the family `afi`. Another family ends the
/// packet like the `goto trunc` of the original.
fn nla_size(afi: u16) -> Result<u8, Goto> {
    match afi {
        AFNUM_INET => Ok(4),
        AFNUM_INET6 => Ok(16),
        _ => Err(Goto::Trunc),
    }
}

/// The text of the address of `size` bytes at `off`, printed without a
/// lookup like addrtostr and addrtostr6. The original checks the bytes
/// with ND_TCHECK.
fn nla_string(data: &[u8], off: usize, size: u8) -> Result<String, Goto> {
    let bytes = checked(data, off, size.into())?;
    match <[u8; 4]>::try_from(bytes) {
        Ok(v4) => Ok(addrtostr(v4)),
        Err(_) => <&[u8; 16]>::try_from(bytes)
            .map(addrtostr6)
            .map_err(|_| Goto::Trunc),
    }
}

/// The `len` bytes at `off`, checked with ND_TCHECK.
fn checked(data: &[u8], off: usize, len: usize) -> Result<&[u8], Goto> {
    tcheck(data, off, len)?;
    Ok(get_bytes(data, off, len)?)
}

/// The address of the family at `afi_off` that starts at `off`, and the
/// offset after it.
fn nla_at(data: &[u8], afi_off: usize, off: usize) -> Result<(String, usize), Goto> {
    let size = nla_size(get_be_u16(data, afi_off)?)?;
    Ok((nla_string(data, off, size)?, off + usize::from(size)))
}

/// Prints the PGM packet `bp` of `length` bytes. `ip` is the IP header,
/// which tells whether PGM runs over IP or over UDP. print-pgm.c,
/// pgm_print.
pub fn pgm_print(ndo: &mut Netdissect, bp: &[u8], length: u32, ip: &[u8]) -> PrintResult {
    ndo.protocol = "pgm";
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| pgm_print_body(ndo, bp, length, ip))
}

fn pgm_print_body(ndo: &mut Netdissect, bp: &[u8], length: u32, ip: &[u8]) -> Result<(), Goto> {
    let ip6 = get_u8(ip, 0)? >> 4 == 6;
    let addresses = |ndo: &mut Netdissect| -> Result<(String, String), Truncated> {
        if ip6 {
            let src = get_ip6addr_string(ndo, ip, IP6_SRC)?;
            Ok((src, get_ip6addr_string(ndo, ip, IP6_DST)?))
        } else {
            let src = get_ipaddr_string(ndo, ip, IP_SRC)?;
            Ok((src, get_ipaddr_string(ndo, ip, IP_DST)?))
        }
    };
    if tcheck(bp, 2, 2).is_err() {
        let (src, dst) = addresses(ndo)?;
        nd_print!(ndo, "{src} > {dst}:")?;
        return Err(Goto::Trunc);
    }
    let sport = tcpport_string(ndo, get_be_u16(bp, 0)?);
    let dport = tcpport_string(ndo, get_be_u16(bp, 2)?);
    // The original reads the next header of IPv6 without the extension
    // headers.
    if ip_next_proto(ip)? == IPPROTO_PGM {
        let (src, dst) = addresses(ndo)?;
        nd_print!(ndo, "{src}.{sport} > {dst}.{dport}: ")?;
    } else {
        nd_print!(ndo, "{sport} > {dport}: ")?;
    }

    let header = checked(bp, 0, HEADER_LEN)?;
    nd_print!(ndo, "PGM, length {}", get_be_u16(header, 14)?)?;
    if ndo.vflag == 0 {
        return Ok(());
    }

    let pgm_type = get_u8(header, 4)?;
    let gsid: String = get_bytes(header, 8, 6)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    nd_print!(ndo, " 0x{gsid} ")?;
    // Where the options start. SPMR and the unknown types leave it at the
    // header, like the original.
    let mut off = 0;
    match pgm_type {
        PGM_SPM => {
            let spm = checked(bp, HEADER_LEN, SPM_LEN)?;
            let nla;
            (nla, off) = nla_at(bp, HEADER_LEN + 12, HEADER_LEN + SPM_LEN)?;
            let (seq, trail, lead) = (
                get_be_u32(spm, 0)?,
                get_be_u32(spm, 4)?,
                get_be_u32(spm, 8)?,
            );
            nd_print!(ndo, "SPM seq {seq} trail {trail} lead {lead} nla {nla}")?;
        }
        PGM_POLL => {
            let poll = checked(bp, HEADER_LEN, POLL_LEN)?;
            let (nla, end) = nla_at(bp, HEADER_LEN + 8, HEADER_LEN + POLL_LEN)?;
            let (ivl, rnd, mask) = (
                get_be_u32(bp, end)?,
                get_be_u32(bp, end + 4)?,
                get_be_u32(bp, end + 8)?,
            );
            off = end + 12;
            let (seq, round) = (get_be_u32(poll, 0)?, get_be_u16(poll, 4)?);
            nd_print!(
                ndo,
                "POLL seq {seq} round {round} nla {nla} ivl {ivl} rnd 0x{rnd:08x} mask 0x{mask:08x}"
            )?;
        }
        PGM_POLR => {
            let polr = checked(bp, HEADER_LEN, POLR_LEN)?;
            let (seq, round) = (get_be_u32(polr, 0)?, get_be_u16(polr, 4)?);
            nd_print!(ndo, "POLR seq {seq} round {round}")?;
            off = HEADER_LEN + POLR_LEN;
        }
        PGM_ODATA | PGM_RDATA => {
            let data = checked(bp, HEADER_LEN, DATA_LEN)?;
            let name = if pgm_type == PGM_ODATA {
                "ODATA"
            } else {
                "RDATA"
            };
            let (trail, seq) = (get_be_u32(data, 4)?, get_be_u32(data, 0)?);
            nd_print!(ndo, "{name} trail {trail} seq {seq}")?;
            off = HEADER_LEN + DATA_LEN;
        }
        PGM_NAK | PGM_NULLNAK | PGM_NCF => {
            let nak = checked(bp, HEADER_LEN, NAK_LEN)?;
            let (source, end) = nla_at(bp, HEADER_LEN + 4, HEADER_LEN + NAK_LEN)?;
            // The original skips the family of the group and reads the
            // group address as its family.
            let group;
            (group, off) = nla_at(bp, end + 4, end + 4)?;
            let name = match pgm_type {
                PGM_NAK => "NAK",
                PGM_NULLNAK => "NNAK",
                _ => "NCF",
            };
            let seq = get_be_u32(nak, 0)?;
            nd_print!(ndo, "{name} ({source} -> {group}), seq {seq}")?;
        }
        PGM_ACK => {
            let ack = checked(bp, HEADER_LEN, ACK_LEN)?;
            nd_print!(ndo, "ACK seq {}", get_be_u32(ack, 0)?)?;
            off = HEADER_LEN + ACK_LEN;
        }
        PGM_SPMR => nd_print!(ndo, "SPMR")?,
        _ => nd_print!(ndo, "UNKNOWN type 0x{pgm_type:02x}")?,
    }
    if get_u8(header, 5)? & PGM_OPT_BIT_PRESENT != 0 {
        let Some(end) = options_print(ndo, bp, off)? else {
            return Ok(());
        };
        off = end;
    }

    nd_print!(ndo, " [{length}]")?;
    if ndo.packettype == Some(PacketType::PgmZmtp1) && matches!(pgm_type, PGM_ODATA | PGM_RDATA) {
        // Data past the end fails in the ZMTP printer, which marks the cut
        // with its own name.
        let pgm_length = get_be_u16(header, 14)?;
        zmtp1_datagram_print(ndo, after(bp, off), pgm_length.into())?;
    }
    Ok(())
}

/// Prints the options at `off`, which start with the OPT_LENGTH option.
/// Gives the offset after them, or `None` where the original returns.
/// print-pgm.c, pgm_print.
fn options_print(ndo: &mut Netdissect, bp: &[u8], mut off: usize) -> Result<Option<usize>, Goto> {
    tcheck(bp, off, PGM_MIN_OPT_LEN.into())?;
    // RFC 3208, section 9.1, makes OPT_LENGTH the first option.
    let opt_type = get_u8(bp, off)? & PGM_OPT_MASK;
    if opt_type != PGM_OPT_LENGTH {
        nd_print!(
            ndo,
            "[First option bad, should be PGM_OPT_LENGTH, is {opt_type}]"
        )?;
        return Ok(None);
    }
    let opt_len = get_u8(bp, off + 1)?;
    if opt_len != PGM_OPT_LENGTH_LEN {
        nd_print!(ndo, "[Bad OPT_LENGTH option, length {opt_len} != 4]")?;
        return Ok(None);
    }
    let mut opts_len = u32::from(get_be_u16(bp, off + 2)?);
    off += 4;
    if opts_len < 4 {
        nd_print!(ndo, "[Bad total option length {opts_len} < 4]")?;
        return Ok(None);
    }
    nd_print!(ndo, " OPTS LEN {opts_len}")?;
    opts_len -= 4;

    let no_room = "[Total option length leaves no room for final option]";
    while opts_len != 0 {
        if opts_len < PGM_MIN_OPT_LEN.into() {
            nd_print!(ndo, "{no_room}")?;
            return Ok(None);
        }
        let opt_type = get_u8(bp, off)?;
        let mut opt_len = get_u8(bp, off + 1)?;
        off += 2;
        if opt_len < PGM_MIN_OPT_LEN {
            nd_print!(ndo, "[Bad option, length {opt_len} < {PGM_MIN_OPT_LEN}]")?;
            break;
        }
        if opts_len < opt_len.into() {
            nd_print!(ndo, "{no_room}")?;
            return Ok(None);
        }
        tcheck(bp, off, usize::from(opt_len - 2))?;

        let kind = opt_type & PGM_OPT_MASK;
        if let Some((name, size)) = fixed_option(kind) {
            if opt_len != size {
                nd_print!(ndo, "[Bad {name} option, length {opt_len} != {size}]")?;
                return Ok(None);
            }
            // The words after the two reserved bytes.
            let word = |i: usize| get_be_u32(bp, off + 2 + 4 * i);
            match kind {
                PGM_OPT_LENGTH => nd_print!(ndo, " OPTS LEN (extra?) {}", get_be_u16(bp, off)?)?,
                PGM_OPT_FRAGMENT => {
                    let (seq, offset, len) = (word(0)?, word(1)?, word(2)?);
                    nd_print!(ndo, " FRAG seq {seq} off {offset} len {len}")?;
                }
                PGM_OPT_JOIN => nd_print!(ndo, " JOIN {}", word(0)?)?,
                PGM_OPT_NAK_BO_IVL => {
                    let (ivl, seq) = (word(0)?, word(1)?);
                    nd_print!(ndo, " BACKOFF ivl {ivl} ivlseq {seq}")?;
                }
                PGM_OPT_NAK_BO_RNG => {
                    let (max, min) = (word(0)?, word(1)?);
                    nd_print!(ndo, " BACKOFF max {max} min {min}")?;
                }
                PGM_OPT_PARITY_PRM => nd_print!(ndo, " PARITY MAXTGS {}", word(0)?)?,
                PGM_OPT_PARITY_GRP => nd_print!(ndo, " PARITY GROUP {}", word(0)?)?,
                PGM_OPT_CURR_TGSIZE => nd_print!(ndo, " PARITY ATGS {}", word(0)?)?,
                PGM_OPT_NBR_UNREACH => nd_print!(ndo, " NBR_UNREACH")?,
                PGM_OPT_SYN => nd_print!(ndo, " SYN")?,
                PGM_OPT_FIN => nd_print!(ndo, " FIN")?,
                PGM_OPT_RST => nd_print!(ndo, " RST")?,
                _ => nd_print!(ndo, " CRQST")?,
            }
            off += usize::from(size - 2);
            opts_len -= u32::from(size);
        } else {
            match kind {
                PGM_OPT_NAK_LIST => {
                    off += 2;
                    // The original takes only the sequence numbers off the
                    // total length.
                    opt_len -= 4;
                    nd_print!(ndo, " NAK LIST")?;
                    while opt_len != 0 {
                        if opt_len < 4 {
                            nd_print!(ndo, "[Option length not a multiple of 4]")?;
                            return Ok(None);
                        }
                        nd_print!(ndo, " {}", get_be_u32(bp, off)?)?;
                        off += 4;
                        opt_len -= 4;
                        opts_len = opts_len.wrapping_sub(4);
                    }
                }
                PGM_OPT_REDIRECT | PGM_OPT_PGMCC_DATA | PGM_OPT_PGMCC_FEEDBACK => {
                    let Some((end, used)) = nla_option_print(ndo, bp, off, kind, opt_len)? else {
                        return Ok(None);
                    };
                    off = end;
                    opts_len = opts_len.wrapping_sub(used);
                }
                // The original skips the reserved bytes and then the whole
                // length of these options.
                PGM_OPT_PATH_NLA | PGM_OPT_CR => {
                    if kind == PGM_OPT_CR {
                        nd_print!(ndo, " CR")?;
                    } else {
                        nd_print!(ndo, " PATH_NLA [{opt_len}]")?;
                    }
                    off += usize::from(opt_len);
                    opts_len = opts_len.wrapping_sub(opt_len.into());
                }
                _ => {
                    nd_print!(ndo, " OPT_{opt_type:02X} [{opt_len}] ")?;
                    off += usize::from(opt_len);
                    opts_len = opts_len.wrapping_sub(opt_len.into());
                }
            }
        }
        if opt_type & PGM_OPT_END != 0 {
            break;
        }
    }
    Ok(Some(off))
}

/// The name and the size of the options of a fixed size.
fn fixed_option(kind: u8) -> Option<(&'static str, u8)> {
    Some(match kind {
        PGM_OPT_LENGTH => ("OPT_LENGTH", PGM_OPT_LENGTH_LEN),
        PGM_OPT_FRAGMENT => ("OPT_FRAGMENT", PGM_OPT_FRAGMENT_LEN),
        PGM_OPT_JOIN => ("OPT_JOIN", PGM_OPT_JOIN_LEN),
        PGM_OPT_NAK_BO_IVL => ("OPT_NAK_BO_IVL", PGM_OPT_NAK_BO_IVL_LEN),
        PGM_OPT_NAK_BO_RNG => ("OPT_NAK_BO_RNG", PGM_OPT_NAK_BO_RNG_LEN),
        PGM_OPT_PARITY_PRM => ("OPT_PARITY_PRM", PGM_OPT_PARITY_PRM_LEN),
        PGM_OPT_PARITY_GRP => ("OPT_PARITY_GRP", PGM_OPT_PARITY_GRP_LEN),
        PGM_OPT_CURR_TGSIZE => ("OPT_CURR_TGSIZE", PGM_OPT_CURR_TGSIZE_LEN),
        PGM_OPT_NBR_UNREACH => ("OPT_NBR_UNREACH", PGM_OPT_NBR_UNREACH_LEN),
        PGM_OPT_SYN => ("OPT_SYN", PGM_OPT_SYN_LEN),
        PGM_OPT_FIN => ("OPT_FIN", PGM_OPT_FIN_LEN),
        PGM_OPT_RST => ("OPT_RST", PGM_OPT_RST_LEN),
        PGM_OPT_CRQST => ("OPT_CRQST", PGM_OPT_CRQST_LEN),
        _ => return None,
    })
}

/// Prints the REDIRECT, PGMCC_DATA or PGMCC_FEEDBACK option `kind` at
/// `off`, after its type and length. Gives the offset after it and the
/// bytes it takes off the total length, or `None` where the original
/// returns.
fn nla_option_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    off: usize,
    kind: u8,
    opt_len: u8,
) -> Result<Option<(usize, u32)>, Goto> {
    // The name in the message of a short option differs for FEEDBACK.
    let (name, short_name, label, fixed) = match kind {
        PGM_OPT_REDIRECT => (
            "OPT_REDIRECT",
            "OPT_REDIRECT",
            "REDIRECT",
            PGM_OPT_REDIRECT_FIXED_LEN,
        ),
        PGM_OPT_PGMCC_DATA => (
            "OPT_PGMCC_DATA",
            "OPT_PGMCC_DATA",
            "PGMCC DATA",
            PGM_OPT_PGMCC_DATA_FIXED_LEN,
        ),
        _ => (
            "OPT_PGMCC_FEEDBACK",
            "PGM_OPT_PGMCC_FEEDBACK",
            "PGMCC FEEDBACK",
            PGM_OPT_PGMCC_FEEDBACK_FIXED_LEN,
        ),
    };
    if opt_len < fixed {
        nd_print!(ndo, "[Bad {short_name} option, length {opt_len} < {fixed}]")?;
        return Ok(None);
    }
    // The reserved bytes, the offset of PGMCC, the family and two more
    // reserved bytes.
    let mut at = off + 2;
    let offset = if kind == PGM_OPT_REDIRECT {
        None
    } else {
        at += 4;
        Some(get_be_u32(bp, off + 2)?)
    };
    let size = nla_size(get_be_u16(bp, at)?)?;
    at += 4;
    let used = fixed + size;
    if opt_len != used {
        nd_print!(
            ndo,
            "[Bad {name} option, length {opt_len} != {fixed} + address size]"
        )?;
        return Ok(None);
    }
    let nla = nla_string(bp, at, size)?;
    match offset {
        Some(offset) => nd_print!(ndo, " {label} {offset} {nla}")?,
        None => nd_print!(ndo, " {label} {nla}")?,
    }
    Ok(Some((at + usize::from(size), used.into())))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::ipproto::IPPROTO_UDP;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_enums, module_constants, read};

    #[test]
    fn constants_match_the_original() {
        let source = read("print-pgm.c");
        let mut defines = c_constants(&[&source]);
        defines.extend(c_enums(&source));
        // The sizes of the structs have no names in the original.
        let sizes = [
            "HEADER_LEN",
            "SPM_LEN",
            "POLL_LEN",
            "NAK_LEN",
            "POLR_LEN",
            "DATA_LEN",
            "ACK_LEN",
        ];
        let constants = module_constants(include_str!("print_pgm.rs"));
        assert!(constants.len() > 50);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
    }

    /// An IPv4 header from 10.0.0.1 to 10.0.0.2 with the protocol `proto`.
    fn ip(proto: u8) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        ip.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        ip
    }

    /// An IPv6 header from ::1 to ::2 with the next header `nxt`.
    fn ip6(nxt: u8) -> Vec<u8> {
        let mut ip6 = vec![0x60, 0, 0, 0, 0, 0, nxt, 64];
        ip6.extend([0; 15]);
        ip6.push(1);
        ip6.extend([0; 15]);
        ip6.push(2);
        ip6
    }

    fn print_with(data: &[u8], ip: &[u8], vflag: u32, packettype: Option<PacketType>) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.packettype = packettype;
            let len = u32::try_from(data.len()).expect("small");
            if let Err(Stop::Truncated) = pgm_print(&mut ndo, data, len, ip) {
                let protocol = ndo.protocol;
                nd_print!(ndo, " [|{protocol}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// The verbose output after the global source id.
    fn print(data: &[u8]) -> String {
        let out = print_with(data, &ip(IPPROTO_PGM), 1, None);
        out.split_once(" 0x010203040506 ")
            .expect("gsid")
            .1
            .to_string()
    }

    /// A PGM header of `pgm_type` with the options bit `options`, followed
    /// by `body`.
    fn pgm(pgm_type: u8, options: u8, body: &[&[u8]]) -> Vec<u8> {
        let mut data = vec![0x03, 0xe8, 0x07, 0xd0, pgm_type, options, 0, 0];
        data.extend([1, 2, 3, 4, 5, 6, 0, 7]);
        data.extend(body.concat());
        data
    }

    /// The bytes of 32-bit words.
    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    #[test]
    fn addresses_and_ports() {
        let data = pgm(0, 0, &[]);
        for (ip, text) in [
            (ip(IPPROTO_PGM), "10.0.0.1.1000 > 10.0.0.2.2000: "),
            (ip(IPPROTO_UDP), "1000 > 2000: "),
            (ip6(IPPROTO_PGM), "::1.1000 > ::2.2000: "),
            (ip6(IPPROTO_UDP), "1000 > 2000: "),
        ] {
            assert_eq!(
                print_with(&data, &ip, 0, None),
                format!("{text}PGM, length 7")
            );
        }
        assert_eq!(
            print_with(&data[..3], &ip(IPPROTO_PGM), 0, None),
            "10.0.0.1 > 10.0.0.2: [|pgm]"
        );
        assert_eq!(
            print_with(&data[..3], &ip6(IPPROTO_PGM), 0, None),
            "::1 > ::2: [|pgm]"
        );
        assert_eq!(
            print_with(&data[..15], &ip(IPPROTO_PGM), 0, None),
            "10.0.0.1.1000 > 10.0.0.2.2000:  [|pgm]"
        );
    }

    #[test]
    fn messages() {
        let v4 = [0, 1, 0, 0, 192, 0, 2, 1];
        let spm = words(&[1, 2, 3]);
        let poll = [&words(&[5])[..], &[0, 6, 0, 0]].concat();
        let tail = words(&[7, 0xabcd_ef01, 0xff]);
        let mut v6 = vec![0, 2, 0, 0];
        v6.extend([0; 15]);
        v6.push(1);
        for (data, text) in [
            (
                pgm(PGM_SPM, 0, &[&spm, &v4]),
                "SPM seq 1 trail 2 lead 3 nla 192.0.2.1 [36]",
            ),
            (
                pgm(PGM_SPM, 0, &[&spm, &v6]),
                "SPM seq 1 trail 2 lead 3 nla ::1 [48]",
            ),
            (
                pgm(PGM_SPM, 0, &[&spm, &[0, 3, 0, 0, 1, 2, 3, 4]]),
                " [|pgm]",
            ),
            (pgm(PGM_SPM, 0, &[&spm, &v4[..7]]), " [|pgm]"),
            (
                pgm(PGM_POLL, 0, &[&poll, &v4, &tail]),
                "POLL seq 5 round 6 nla 192.0.2.1 ivl 7 rnd 0xabcdef01 mask 0x000000ff [44]",
            ),
            (pgm(PGM_POLL, 0, &[&poll, &v4, &tail[..11]]), " [|pgm]"),
            (pgm(PGM_POLR, 0, &[&poll]), "POLR seq 5 round 6 [24]"),
            (
                pgm(PGM_ODATA, 0, &[&words(&[9, 8])]),
                "ODATA trail 8 seq 9 [24]",
            ),
            (
                pgm(PGM_RDATA, 0, &[&words(&[9, 8])]),
                "RDATA trail 8 seq 9 [24]",
            ),
            (pgm(PGM_ACK, 0, &[&words(&[4, 0])]), "ACK seq 4 [24]"),
            (pgm(PGM_ACK, 0, &[&words(&[4])]), " [|pgm]"),
            (pgm(PGM_SPMR, 0, &[]), "SPMR [16]"),
            (pgm(0x1f, 0, &[]), "UNKNOWN type 0x1f [16]"),
        ] {
            assert_eq!(print(&data), text);
        }
    }

    #[test]
    fn naks_read_the_group_address_as_its_family() {
        let source = [0, 0, 0, 3, 0, 1, 0, 0, 192, 0, 2, 1];
        // The original skips the family of the group and takes the first
        // two bytes of the address for it.
        for (pgm_type, name) in [(PGM_NAK, "NAK"), (PGM_NULLNAK, "NNAK"), (PGM_NCF, "NCF")] {
            let data = pgm(pgm_type, 0, &[&source, &[0, 1, 0, 0, 0, 1, 7, 8]]);
            assert_eq!(
                print(&data),
                format!("{name} (192.0.2.1 -> 0.1.7.8), seq 3 [36]")
            );
        }
        let data = pgm(PGM_NCF, 0, &[&source, &[0, 1, 0, 0, 198, 51, 100, 1]]);
        assert_eq!(print(&data), " [|pgm]");
        let data = pgm(PGM_NAK, 0, &[&source, &[0, 1, 0, 0, 0, 1, 7]]);
        assert_eq!(print(&data), " [|pgm]");
    }

    /// The output after an ACK with the options `options` after an
    /// OPT_LENGTH option with the total length `total`.
    fn ack_with(total: u16, options: &[u8]) -> String {
        let length = [&[0, 4][..], &total.to_be_bytes()].concat();
        let data = pgm(PGM_ACK, 1, &[&words(&[4, 0]), &length, options]);
        let out = print(&data);
        out.strip_prefix("ACK seq 4").expect("ack").to_string()
    }

    #[test]
    fn option_length() {
        let ack = words(&[4, 0]);
        let data = pgm(PGM_ACK, 1, &[&ack, &[0x81, 4, 0, 4]]);
        assert_eq!(
            print(&data),
            "ACK seq 4[First option bad, should be PGM_OPT_LENGTH, is 1]"
        );
        let data = pgm(PGM_ACK, 1, &[&ack, &[0x80, 5, 0, 4]]);
        assert_eq!(
            print(&data),
            "ACK seq 4[Bad OPT_LENGTH option, length 5 != 4]"
        );
        assert_eq!(ack_with(3, &[]), "[Bad total option length 3 < 4]");
        assert_eq!(ack_with(4, &[]), " OPTS LEN 4 [28]");
        let data = pgm(PGM_ACK, 1, &[&ack, &[0, 4, 0]]);
        assert_eq!(print(&data), "ACK seq 4 [|pgm]");
        // SPMR leaves the options at the PGM header, whose source port
        // 1000 starts with the type 3.
        assert_eq!(
            print(&pgm(PGM_SPMR, 1, &[])),
            "SPMR[First option bad, should be PGM_OPT_LENGTH, is 3]"
        );
    }

    #[test]
    fn fixed_options() {
        let frag = [0x81, 16, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
        assert_eq!(
            ack_with(20, &frag),
            " OPTS LEN 20 FRAG seq 1 off 2 len 3 [44]"
        );
        for (options, text) in [
            (&[0x80, 4, 0, 9][..], " OPTS LEN (extra?) 9"),
            (&[0x83, 8, 0, 0, 0, 0, 0, 5], " JOIN 5"),
            (
                &[0x84, 12, 0, 0, 0, 0, 0, 5, 0, 0, 0, 6],
                " BACKOFF ivl 5 ivlseq 6",
            ),
            (
                &[0x85, 12, 0, 0, 0, 0, 0, 5, 0, 0, 0, 6],
                " BACKOFF max 5 min 6",
            ),
            (&[0x88, 8, 0, 0, 0, 0, 0, 5], " PARITY MAXTGS 5"),
            (&[0x89, 8, 0, 0, 0, 0, 0, 5], " PARITY GROUP 5"),
            (&[0x8a, 8, 0, 0, 0, 0, 0, 5], " PARITY ATGS 5"),
            (&[0x8b, 4, 0, 0], " NBR_UNREACH"),
            (&[0x8d, 4, 0, 0], " SYN"),
            (&[0x8e, 4, 0, 0], " FIN"),
            (&[0x8f, 4, 0, 0], " RST"),
            (&[0x91, 4, 0, 0], " CRQST"),
            (&[0x86, 4, 0, 0], " OPT_86 [4] "),
        ] {
            let total = u16::try_from(options.len() + 4).expect("small");
            let length = 24 + u32::from(total);
            assert_eq!(
                ack_with(total, options),
                format!(" OPTS LEN {total}{text} [{length}]")
            );
        }
        assert_eq!(
            ack_with(16, &[0x83, 12, 0, 0, 0, 0, 0, 5, 0, 0, 0, 6]),
            " OPTS LEN 16[Bad OPT_JOIN option, length 12 != 8]"
        );
        assert_eq!(ack_with(20, &frag[..15]), " OPTS LEN 20 [|pgm]");
    }

    #[test]
    fn option_lists_and_lengths() {
        let list = [0x82, 12, 0, 0, 0, 0, 0, 10, 0, 0, 0, 11];
        assert_eq!(ack_with(16, &list), " OPTS LEN 16 NAK LIST 10 11 [40]");
        // The list leaves its header in the total length, so the loop
        // looks for one more option.
        let mut open = list;
        open[0] = 0x02;
        assert_eq!(ack_with(16, &open), " OPTS LEN 16 NAK LIST 10 11 [|pgm]");
        assert_eq!(
            ack_with(10, &[0x82, 6, 0, 0, 0, 0]),
            " OPTS LEN 10 NAK LIST[Option length not a multiple of 4]"
        );
        // PATH_NLA and CR skip two bytes more than their length.
        let path = [0x0c, 4, 0, 0, 0xee, 0xee, 0x8d, 4, 0, 0];
        assert_eq!(ack_with(12, &path), " OPTS LEN 12 PATH_NLA [4] SYN [38]");
        let cr = [0x10, 4, 0, 0, 0xee, 0xee, 0x8d, 4, 0, 0];
        assert_eq!(ack_with(12, &cr), " OPTS LEN 12 CR SYN [38]");
        assert_eq!(
            ack_with(8, &[0x0d, 3, 0, 0]),
            " OPTS LEN 8[Bad option, length 3 < 4] [32]"
        );
        let no_room = "[Total option length leaves no room for final option]";
        assert_eq!(ack_with(6, &[0, 0]), format!(" OPTS LEN 6{no_room}"));
        assert_eq!(
            ack_with(8, &[0x8d, 8, 0, 0, 0, 0, 0, 0]),
            format!(" OPTS LEN 8{no_room}")
        );
    }

    #[test]
    fn address_options() {
        let redirect = [0x87, 12, 0, 0, 0, 1, 0, 0, 192, 0, 2, 9];
        assert_eq!(
            ack_with(16, &redirect),
            " OPTS LEN 16 REDIRECT 192.0.2.9 [40]"
        );
        let mut data = vec![0x92, 28, 0, 0, 0, 0, 0, 5, 0, 2, 0, 0];
        data.extend([0; 15]);
        data.push(1);
        assert_eq!(ack_with(32, &data), " OPTS LEN 32 PGMCC DATA 5 ::1 [56]");
        data[0] = 0x93;
        assert_eq!(
            ack_with(32, &data),
            " OPTS LEN 32 PGMCC FEEDBACK 5 ::1 [56]"
        );
        for (options, text) in [
            (
                &[0x87, 13, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4, 5][..],
                "[Bad OPT_REDIRECT option, length 13 != 8 + address size]",
            ),
            (
                &[0x87, 6, 0, 0, 0, 1],
                "[Bad OPT_REDIRECT option, length 6 < 8]",
            ),
            (
                &[0x92, 8, 0, 0, 0, 0, 0, 5],
                "[Bad OPT_PGMCC_DATA option, length 8 < 12]",
            ),
            (
                &[0x93, 8, 0, 0, 0, 0, 0, 5],
                "[Bad PGM_OPT_PGMCC_FEEDBACK option, length 8 < 12]",
            ),
            (
                &[0x93, 12, 0, 0, 0, 0, 0, 5, 0, 1, 0, 0],
                "[Bad OPT_PGMCC_FEEDBACK option, length 12 != 12 + address size]",
            ),
            (&[0x87, 12, 0, 0, 0, 3, 0, 0, 1, 2, 3, 4], " [|pgm]"),
        ] {
            let total = u16::try_from(options.len() + 4).expect("small");
            assert_eq!(ack_with(total, options), format!(" OPTS LEN {total}{text}"));
        }
    }

    #[test]
    fn zmtp_in_data() {
        let mut odata = pgm(PGM_ODATA, 0, &[&words(&[1, 2]), &[0, 0, 1, 0]]);
        odata[15] = 4;
        let zmtp = Some(PacketType::PgmZmtp1);
        assert_eq!(
            print_with(&odata, &ip(IPPROTO_PGM), 1, zmtp)
                .split_once("ODATA")
                .expect("odata")
                .1,
            " trail 2 seq 1 [28]\n\t frame offset 0x0000\
             \n\t frame flags+body  (8-bit) length 1, flags 0x00 (none)"
        );
        // Without the -T type the data is left alone.
        assert!(print(&odata).ends_with("seq 1 [28]"));
        // Data past the end is cut short in ZMTP.
        let out = print_with(&odata[..24], &ip(IPPROTO_PGM), 1, zmtp);
        assert!(out.ends_with("seq 1 [24] [|zmtp1]"), "{out}");
        let ack = pgm(PGM_ACK, 0, &[&words(&[4, 0])]);
        assert!(print_with(&ack, &ip(IPPROTO_PGM), 1, zmtp).ends_with("ACK seq 4 [24]"));
    }

    #[test]
    fn damaged_packets_do_not_panic() {
        let v6 = [0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let options: Vec<u8> = [
            &[0x00, 4, 0, 100][..],
            &[0x02, 8, 0, 0, 0, 0, 0, 9],
            &[0x07, 12, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4],
            &[0x12, 28, 0, 0, 0, 0, 0, 5],
            &v6,
            &[0x0c, 4, 0, 0, 0, 0],
            &[0x90, 255, 0, 0, 1, 2, 3, 4],
        ]
        .concat();
        let zmtp = [0, 2, 9, 9, 3, 1, 4, 5, 0xff, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
        let body = words(&[1, 2, 3]);
        let packets: Vec<Vec<u8>> = (0..14)
            .map(|pgm_type| pgm(pgm_type, 1, &[&body, &v6, &v6, &options, &zmtp]))
            .collect();
        for packet in &packets {
            for cut in 0..=packet.len() {
                let mut data = packet[..cut].to_vec();
                for at in 0..data.len() {
                    for value in [0, 0xff] {
                        let old = data[at];
                        data[at] = value;
                        for ip in [ip(IPPROTO_PGM), ip6(IPPROTO_UDP)] {
                            print_with(&data, &ip, 2, Some(PacketType::PgmZmtp1));
                        }
                        data[at] = old;
                    }
                }
                for vflag in 0..3 {
                    print_with(&data, &ip(IPPROTO_PGM), vflag, Some(PacketType::PgmZmtp1));
                }
            }
        }
    }
}
