//	$NetBSD: print-tcp.c,v 1.9 2007/07/26 18:15:12 plunky Exp $
//
// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
//	The Regents of the University of California.  All rights reserved.
//
// Copyright (c) 1999-2004 The tcpdump.org project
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

//! TCP segments, after print-tcp.c. The original builds this file without
//! libcrypto here, so MD5 signatures print as plain bytes.

#![deny(clippy::indexing_slicing)]

use std::collections::HashMap;

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string, tcpport_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, ttest_len};
use crate::in_cksum::in_cksum_shouldbe;
use crate::ipproto::IPPROTO_TCP;
use crate::md5::Md5;
use crate::netdissect::{Netdissect, PacketType, PrintResult, Stop, Truncated, nd_print};
use crate::print::not_implemented;
use crate::print_beep::beep_print;
use crate::print_bgp::bgp_print;
use crate::print_domain::domain_print;
use crate::print_ftp::ftp_print;
use crate::print_http::http_print;
use crate::print_ip::{IP_DST, IP_SRC, nextproto4_cksum};
use crate::print_ip6::{IP6_DST, IP6_SRC, ip_next_proto, nextproto6_cksum};
use crate::print_ldp::ldp_print;
use crate::print_mptcp::mptcp_print;
use crate::print_msdp::msdp_print;
use crate::print_nfs::{nfsreply_noaddr_print, nfsreq_noaddr_print};
use crate::print_openflow::openflow_print;
use crate::print_pptp::pptp_print;
use crate::print_resp::resp_print;
use crate::print_rpki_rtr::rpki_rtr_print;
use crate::print_rtsp::rtsp_print;
use crate::print_smtp::smtp_print;
use crate::print_ssh::ssh_print;
use crate::print_telnet::telnet_print;
use crate::print_whois::whois_print;
use crate::print_zeromq::zmtp1_print;
use crate::rpc_msg::{RM_DIRECTION, RM_XID, SUNRPC_CALL, SUNRPC_REPLY};
use crate::signature::{CANT_CHECK_SIGNATURE, SIGNATURE_INVALID, SIGNATURE_VALID};
use crate::tcp::*;
use crate::util_print::{
    bittok2str_internal, fn_print_char, nd_print_invalid, nd_print_trunc, tok2str,
};

/// The most bytes of the data of a reset that are printed, `-X` shows the
/// rest.
const MAX_RST_DATA_LEN: u32 = 30;

/// The magic number of TCP Fast Open in an experimental option, RFC 7413.
const TFO_MAGIC: u16 = 0xf989;

/// print-tcp.c, tcp_flag_values.
pub const TCP_FLAG_VALUES: &[(u16, &str)] = &[
    (TH_FIN, "F"),
    (TH_SYN, "S"),
    (TH_RST, "R"),
    (TH_PUSH, "P"),
    (TH_ACK, "."),
    (TH_URG, "U"),
    (TH_ECNECHO, "E"),
    (TH_CWR, "W"),
    (TH_AE, "e"),
];

/// print-tcp.c, tcp_option_values.
const TCP_OPTION_VALUES: &[(u8, &str)] = &[
    (TCPOPT_EOL, "eol"),
    (TCPOPT_NOP, "nop"),
    (TCPOPT_MAXSEG, "mss"),
    (TCPOPT_WSCALE, "wscale"),
    (TCPOPT_SACKOK, "sackOK"),
    (TCPOPT_SACK, "sack"),
    (TCPOPT_ECHO, "echo"),
    (TCPOPT_ECHOREPLY, "echoreply"),
    (TCPOPT_TIMESTAMP, "TS"),
    (TCPOPT_CC, "cc"),
    (TCPOPT_CCNEW, "ccnew"),
    (TCPOPT_CCECHO, "ccecho"),
    (TCPOPT_SIGNATURE, "md5"),
    (TCPOPT_SCPS, "scps"),
    (TCPOPT_UTO, "uto"),
    (TCPOPT_TCPAO, "tcp-ao"),
    (TCPOPT_MPTCP, "mptcp"),
    (TCPOPT_FASTOPEN, "tfo"),
    (TCPOPT_EXPERIMENT2, "exp"),
];

/// A conversation in one fixed order of its two directions.
/// print-tcp.c, struct tha and struct tha6.
#[derive(PartialEq, Eq, Hash)]
pub(crate) struct Tha {
    /// IPv4 addresses fill the first 4 bytes, `v6` tells the two apart.
    /// Arrays save two allocations per TCP packet.
    src: [u8; 16],
    dst: [u8; 16],
    v6: bool,
    port: u32,
}

/// An address of 4 or 16 bytes as the array of [`Tha`].
fn tha_addr(addr: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    for (slot, &b) in out.iter_mut().zip(addr) {
        *slot = b;
    }
    out
}

/// The numbers that the sequence and acknowledgement numbers of a
/// conversation count from. print-tcp.c, struct tcp_seq_hash.
#[derive(Clone, Copy)]
pub(crate) struct TcpSeq {
    seq: u32,
    ack: u32,
}

/// The conversations seen so far. The original keeps them in the static
/// tables `tcp_seq_hash4` and `tcp_seq_hash6` for the whole run.
pub(crate) type TcpSeqHash = HashMap<Tha, TcpSeq>;

/// Where tcp_print of the original jumps to.
enum Goto {
    /// `goto bad`, a damaged option.
    Bad,
    /// `goto trunc`, a failed `ND_TCHECK`.
    Trunc,
    /// A failed `GET_` macro, which leaves the printer with longjmp, or an
    /// error of the output.
    Stop(Stop),
}

impl From<Stop> for Goto {
    fn from(stop: Stop) -> Self {
        Goto::Stop(stop)
    }
}

impl From<Truncated> for Goto {
    fn from(_: Truncated) -> Self {
        Goto::Stop(Stop::Truncated)
    }
}

/// `ND_TCHECK_LEN`, which jumps to the label `trunc`.
fn tcheck(data: &[u8], offset: usize, len: usize) -> Result<(), Goto> {
    if ttest_len(data, offset, len) {
        Ok(())
    } else {
        Err(Goto::Trunc)
    }
}

/// Prints a TCP segment `bp` of `length` bytes inside the IP header `bp2`.
/// `fragmented` tells whether more fragments follow.
/// print-tcp.c, tcp_print.
pub fn tcp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    bp2: &[u8],
    fragmented: bool,
) -> PrintResult {
    ndo.protocol = "tcp";
    // The original prints a comma before each option after the first one,
    // and the labels close the list only after that point.
    let mut comma = false;
    match segment_print(ndo, bp, length, bp2, fragmented, &mut comma) {
        Ok(()) => Ok(()),
        Err(Goto::Bad) => {
            nd_print!(ndo, "[bad opt]")?;
            if comma {
                nd_print!(ndo, "]")?;
            }
            Ok(())
        }
        Err(Goto::Trunc) => {
            nd_print_trunc(ndo)?;
            if comma {
                nd_print!(ndo, ">")?;
            }
            Ok(())
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The source and destination addresses of the IPv4 or IPv6 header `ip`.
fn addr_strings(ndo: &Netdissect, ip: &[u8], ip6: bool) -> Result<(String, String), Truncated> {
    if ip6 {
        let src = get_ip6addr_string(ndo, ip, IP6_SRC)?;
        Ok((src, get_ip6addr_string(ndo, ip, IP6_DST)?))
    } else {
        let src = get_ipaddr_string(ndo, ip, IP_SRC)?;
        Ok((src, get_ipaddr_string(ndo, ip, IP_DST)?))
    }
}

/// The body of tcp_print.
fn segment_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    ip: &[u8],
    fragmented: bool,
    comma: &mut bool,
) -> Result<(), Goto> {
    let ip6 = get_u8(ip, 0)? >> 4 == 6;
    let (Ok(sport), Ok(dport)) = (get_be_u16(bp, TH_SPORT), get_be_u16(bp, TH_DPORT)) else {
        let (src, dst) = addr_strings(ndo, ip, ip6)?;
        nd_print!(ndo, "{src} > {dst}:")?;
        nd_print_trunc(ndo)?;
        return Ok(());
    };

    let (sname, dname) = (tcpport_string(ndo, sport), tcpport_string(ndo, dport));
    // TCP that ICMP quotes shows only the ports.
    if ip_next_proto(ip)? == IPPROTO_TCP {
        let (src, dst) = addr_strings(ndo, ip, ip6)?;
        nd_print!(ndo, "{src}.{sname} > {dst}.{dname}: ")?;
    } else {
        nd_print!(ndo, "{sname} > {dname}: ")?;
    }

    tcheck(bp, 0, TCP_HDRLEN)?;
    let hlen = u32::from(get_u8(bp, TH_OFFX2)? >> 4) * 4;
    if hlen < TCP_HDRLEN as u32 {
        nd_print!(
            ndo,
            " tcp {} [bad hdr length {hlen} - too short, < {TCP_HDRLEN}]",
            length.wrapping_sub(hlen)
        )?;
        return Ok(());
    }

    let mut seq = get_be_u32(bp, TH_SEQ)?;
    let mut ack = get_be_u32(bp, TH_ACK_FIELD)?;
    let win = get_be_u16(bp, TH_WIN)?;
    let urp = get_be_u16(bp, TH_URP)?;

    if ndo.qflag != 0 {
        nd_print!(ndo, "tcp {}", length.wrapping_sub(hlen))?;
        if hlen > length {
            nd_print!(ndo, " [bad hdr length {hlen} - too long, > {length}]")?;
        }
        return Ok(());
    }

    // tcp.h, tcp_get_flags. The low bits of the offset byte give the AE flag.
    let flags = u16::from(get_u8(bp, TH_FLAGS)?) | (u16::from(get_u8(bp, TH_OFFX2)? & 0x0f) << 8);
    let names = bittok2str_internal(TCP_FLAG_VALUES, u32::from(flags), "");
    nd_print!(ndo, "Flags [{}]", names.as_deref().unwrap_or("none"))?;

    let (rev, thseq, thack) = if ndo.big_sflag == 0 && flags & TH_ACK != 0 {
        let (src, dst) = if ip6 {
            (get_bytes(ip, IP6_SRC, 16)?, get_bytes(ip, IP6_DST, 16)?)
        } else {
            (get_bytes(ip, IP_SRC, 4)?, get_bytes(ip, IP_DST, 4)?)
        };
        let ports = (sport, dport);
        relative_seq(
            ndo,
            src,
            dst,
            ports,
            flags & TH_SYN != 0,
            &mut seq,
            &mut ack,
        )
    } else {
        (false, 0, 0)
    };

    if hlen > length {
        nd_print!(ndo, " [bad hdr length {hlen} - too long, > {length}]")?;
        return Ok(());
    }

    if ndo.vflag != 0 && ndo.big_kflag == 0 && !fragmented && ttest_len(bp, 0, length as usize) {
        let sum = if ip6 {
            nextproto6_cksum(ip, bp, length, length as usize, IPPROTO_TCP)?
        } else {
            nextproto4_cksum(ip, bp, length, length as usize, IPPROTO_TCP)?
        };
        let tcp_sum = get_be_u16(bp, TH_SUM)?;
        nd_print!(ndo, ", cksum 0x{tcp_sum:04x}")?;
        if sum != 0 {
            nd_print!(
                ndo,
                " (incorrect -> 0x{:04x})",
                in_cksum_shouldbe(tcp_sum, sum)
            )?;
        } else {
            nd_print!(ndo, " (correct)")?;
        }
    }

    let length = length - hlen;
    if ndo.vflag > 1 || length > 0 || flags & (TH_SYN | TH_FIN | TH_RST) != 0 {
        nd_print!(ndo, ", seq {seq}")?;
        if length > 0 {
            nd_print!(ndo, ":{}", seq.wrapping_add(length))?;
        }
    }
    if flags & TH_ACK != 0 {
        nd_print!(ndo, ", ack {ack}")?;
    } else if ndo.vflag > 1 && ack != 0 {
        nd_print!(ndo, ", [ack {ack} != 0 while ACK flag not set]")?;
    }
    nd_print!(ndo, ", win {win}")?;
    if flags & TH_URG != 0 {
        nd_print!(ndo, ", urg {urp}")?;
    } else if ndo.vflag > 1 && urp != 0 {
        nd_print!(ndo, ", [urg {urp} != 0 while URG flag not set]")?;
    }

    if hlen > TCP_HDRLEN as u32 {
        let numbers = SackBase { rev, thseq, thack };
        let seg = Segment { ip, length };
        options_print(
            ndo,
            bp,
            hlen - TCP_HDRLEN as u32,
            numbers,
            seg,
            flags,
            comma,
        )?;
    }

    nd_print!(ndo, ", length {length}")?;
    if length == 0 {
        return Ok(());
    }

    let header_len = hlen as usize;
    if bp.len() < header_len {
        nd_print!(
            ndo,
            " [remaining caplen({}) < header length({header_len})]",
            bp.len()
        )?;
        return Err(Truncated.into());
    }
    let bp = after(bp, header_len);
    if flags & TH_RST != 0 {
        if ndo.vflag != 0 {
            print_tcp_rst_data(ndo, bp, length)?;
        } else {
            tcheck(bp, 0, length as usize)?;
        }
        return Ok(());
    }

    if let Some(packettype) = ndo.packettype {
        match packettype {
            PacketType::Zmtp1 => zmtp1_print(ndo, bp, length)?,
            PacketType::Resp => resp_print(ndo, bp, length)?,
            PacketType::Domain => domain_print(ndo, bp, length, true, false)?,
            _ => {}
        }
        return Ok(());
    }

    if let Some((colon, name)) = port_printer(sport, dport) {
        if name == "domain_print" {
            return Ok(domain_print(ndo, bp, length, true, false)?);
        }
        if name == "bgp_print" {
            return Ok(bgp_print(ndo, bp, length)?);
        }
        if colon {
            nd_print!(ndo, ": ")?;
        }
        match name {
            "ftp_print" => ftp_print(ndo, bp, length)?,
            "smtp_print" => smtp_print(ndo, bp, length)?,
            "ssh_print" => ssh_print(ndo, bp, length)?,
            "telnet_print" => telnet_print(ndo, bp, length)?,
            "whois_print" => whois_print(ndo, bp, length)?,
            "http_print" => http_print(ndo, bp, length)?,
            "rpki_rtr_print" => rpki_rtr_print(ndo, bp, length)?,
            #[cfg(feature = "smb")]
            "nbt_tcp_print" => crate::print_smb::nbt_tcp_print(ndo, bp, length)?,
            #[cfg(feature = "smb")]
            "smb_tcp_print" => crate::print_smb::smb_tcp_print(ndo, bp, length)?,
            "rtsp_print" => rtsp_print(ndo, bp, length)?,
            "openflow_print" => openflow_print(ndo, bp, length)?,
            "ldp_print" => ldp_print(ndo, bp, length)?,
            "resp_print" => resp_print(ndo, bp, length)?,
            "pptp_print" => pptp_print(ndo, bp)?,
            "msdp_print" => msdp_print(ndo, bp, length)?,
            "beep_print" => beep_print(ndo, bp, length)?,
            _ => not_implemented(ndo, name)?,
        }
        return Ok(());
    }
    Ok(nfs_print(ndo, bp, length, ip, (sport, dport))?)
}

/// Makes `seq` and `ack` count from the first numbers of their
/// conversation, or records the numbers when the conversation is new or
/// starts again with SYN. Returns whether the packet goes against the
/// order of the key, and the recorded numbers. print-tcp.c, tcp_print.
fn relative_seq(
    ndo: &mut Netdissect,
    src: &[u8],
    dst: &[u8],
    (sport, dport): (u16, u16),
    syn: bool,
    seq: &mut u32,
    ack: &mut u32,
) -> (bool, u32, u32) {
    // An arbitrary order of the two ends gives one entry for both ways.
    let rev = sport > dport || (sport == dport && src > dst);
    let tha = if rev {
        Tha {
            src: tha_addr(dst),
            dst: tha_addr(src),
            v6: src.len() == 16,
            port: u32::from(dport) << 16 | u32::from(sport),
        }
    } else {
        Tha {
            src: tha_addr(src),
            dst: tha_addr(dst),
            v6: src.len() == 16,
            port: u32::from(sport) << 16 | u32::from(dport),
        }
    };
    let th = match ndo.tcp_seq_hash.get(&tha) {
        Some(&th) if !syn => {
            if rev {
                *seq = seq.wrapping_sub(th.ack);
                *ack = ack.wrapping_sub(th.seq);
            } else {
                *seq = seq.wrapping_sub(th.seq);
                *ack = ack.wrapping_sub(th.ack);
            }
            th
        }
        _ => {
            let th = if rev {
                TcpSeq {
                    seq: ack.wrapping_sub(1),
                    ack: *seq,
                }
            } else {
                TcpSeq {
                    seq: *seq,
                    ack: ack.wrapping_sub(1),
                }
            };
            ndo.tcp_seq_hash.insert(tha, th);
            th
        }
    };
    (rev, th.seq, th.ack)
}

/// What the edges of selective acknowledgements count from.
#[derive(Clone, Copy)]
struct SackBase {
    rev: bool,
    thseq: u32,
    thack: u32,
}

/// Prints the options in the `hlen` bytes after the fixed header of `bp`.
/// print-tcp.c, tcp_print.
fn options_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    mut hlen: u32,
    base: SackBase,
    seg: Segment,
    flags: u16,
    comma: &mut bool,
) -> Result<(), Goto> {
    let mut cp = TCP_HDRLEN;
    nd_print!(ndo, ", options [")?;
    while hlen > 0 {
        if *comma {
            nd_print!(ndo, ",")?;
        }
        let opt = get_u8(bp, cp)?;
        cp += 1;
        // EOL and NOP have no length byte.
        let zerolen = opt == TCPOPT_EOL || opt == TCPOPT_NOP;
        let len = if zerolen {
            1
        } else {
            let len = u32::from(get_u8(bp, cp)?);
            cp += 1;
            if len < 2 || len > hlen {
                return Err(Goto::Bad);
            }
            hlen -= 1;
            len
        };
        hlen -= 1;

        match tok2str(TCP_OPTION_VALUES, opt) {
            Some(name) => nd_print!(ndo, "{name}")?,
            None => nd_print!(ndo, "unknown-{opt}")?,
        }
        let option = Opt {
            bp,
            cp,
            len,
            hlen,
            seg,
        };
        let datalen = option_print(ndo, option, opt, base, flags)?;
        cp += datalen as usize;
        // The data of an option never goes past the header, the checks of
        // option_print keep it within `hlen`.
        hlen = hlen.saturating_sub(datalen);

        let seen = datalen + if zerolen { 1 } else { 2 };
        if seen != len {
            nd_print!(ndo, "[len {len}]")?;
        }
        *comma = true;
        if opt == TCPOPT_EOL {
            break;
        }
    }
    nd_print!(ndo, "]")?;
    Ok(())
}

/// An option whose data starts at `cp` in `bp`, with the length byte `len`
/// and `hlen` bytes left in the header.
#[derive(Clone, Copy)]
struct Opt<'a> {
    bp: &'a [u8],
    cp: usize,
    len: u32,
    hlen: u32,
    seg: Segment<'a>,
}

/// What a TCP-MD5 signature covers besides the TCP header, the IP header
/// in front of it and the length of the data after it.
#[derive(Clone, Copy)]
struct Segment<'a> {
    ip: &'a [u8],
    length: u32,
}

impl Opt<'_> {
    /// `LENCHECK`, `l` bytes of data are left in the header and captured.
    fn lencheck(&self, l: u32) -> Result<(), Goto> {
        if l > self.hlen {
            return Err(Goto::Bad);
        }
        tcheck(self.bp, self.cp, l as usize)
    }

    fn u8_at(&self, i: u32) -> Result<u8, Truncated> {
        get_u8(self.bp, self.cp + i as usize)
    }

    fn u16_at(&self, i: u32) -> Result<u16, Truncated> {
        get_be_u16(self.bp, self.cp + i as usize)
    }

    fn u32_at(&self, i: u32) -> Result<u32, Truncated> {
        get_be_u32(self.bp, self.cp + i as usize)
    }

    /// The data after the kind and the length byte, `len - 2` bytes.
    fn rest_len(&self) -> u32 {
        self.len - 2
    }
}

/// Prints the data of one option after its name and returns how many
/// bytes of data the original takes from the header. print-tcp.c, tcp_print.
/// Checks the TCP-MD5 signature at `rcvsig` in the segment `tp` with the
/// secret of `-M`, RFC 2385. print-tcp.c, tcp_verify_signature.
fn tcp_verify_signature(
    ndo: &mut Netdissect,
    seg: Segment,
    tp: &[u8],
    rcvsig: usize,
) -> Result<u8, Goto> {
    let off = usize::from(get_u8(tp, TH_OFFX2)? >> 4) * 4;
    let Some(data) = tp.get(off..off + seg.length as usize) else {
        nd_print!(ndo, "snaplen too short, ")?;
        return Ok(CANT_CHECK_SIGNATURE);
    };
    let Some(secret) = ndo.sigsecret.clone() else {
        nd_print!(ndo, "shared secret not supplied with -M, ")?;
        return Ok(CANT_CHECK_SIGNATURE);
    };
    let ip = seg.ip;
    let mut ctx = Md5::new();
    // Step 1, the pseudo-header of IP.
    match get_u8(ip, 0)? >> 4 {
        4 => {
            ctx.update(get_bytes(ip, IP_SRC, 4)?);
            ctx.update(get_bytes(ip, IP_DST, 4)?);
            ctx.update(&[0]);
            ctx.update(&[get_u8(ip, 9)?]);
            let ihl = u16::from(get_u8(ip, 0)? & 0x0f) * 4;
            let tlen = get_be_u16(ip, 2)?.wrapping_sub(ihl);
            ctx.update(&tlen.to_be_bytes());
        }
        6 => {
            ctx.update(get_bytes(ip, IP6_SRC, 16)?);
            ctx.update(get_bytes(ip, IP6_DST, 16)?);
            ctx.update(&u32::from(get_be_u16(ip, 4)?).to_be_bytes());
            ctx.update(&[0, 0, 0, IPPROTO_TCP]);
        }
        _ => {
            nd_print!(ndo, "IP version not 4 or 6, ")?;
            return Ok(CANT_CHECK_SIGNATURE);
        }
    }
    // Step 2, the fixed TCP header with a zero checksum.
    let mut header = [0u8; TCP_HDRLEN];
    header.copy_from_slice(get_bytes(tp, 0, TCP_HDRLEN)?);
    if let Some(sum) = header.get_mut(TH_SUM..TH_SUM + 2) {
        sum.fill(0);
    }
    ctx.update(&header);
    // Steps 3 and 4, the data and the secret.
    ctx.update(data);
    ctx.update(&secret);
    let sig = ctx.finish();
    if get_bytes(tp, rcvsig, TCP_SIGLEN)? == sig {
        Ok(SIGNATURE_VALID)
    } else {
        Ok(SIGNATURE_INVALID)
    }
}

fn option_print(
    ndo: &mut Netdissect,
    o: Opt,
    opt: u8,
    base: SackBase,
    flags: u16,
) -> Result<u32, Goto> {
    let datalen = match opt {
        TCPOPT_MAXSEG => {
            o.lencheck(2)?;
            nd_print!(ndo, " {}", o.u16_at(0)?)?;
            2
        }
        TCPOPT_WSCALE => {
            o.lencheck(1)?;
            nd_print!(ndo, " {}", o.u8_at(0)?)?;
            1
        }
        TCPOPT_SACK => {
            let datalen = o.rest_len();
            if !datalen.is_multiple_of(8) {
                nd_print!(ndo, " invalid sack")?;
            } else {
                nd_print!(ndo, " {} ", datalen / 8)?;
                for i in (0..datalen).step_by(8) {
                    o.lencheck(i + 4)?;
                    let s = o.u32_at(i)?;
                    o.lencheck(i + 8)?;
                    let e = o.u32_at(i + 4)?;
                    let from = if base.rev { base.thseq } else { base.thack };
                    let (s, e) = (s.wrapping_sub(from), e.wrapping_sub(from));
                    nd_print!(ndo, "{{{s}:{e}}}")?;
                }
            }
            datalen
        }
        TCPOPT_CC | TCPOPT_CCNEW | TCPOPT_CCECHO | TCPOPT_ECHO | TCPOPT_ECHOREPLY => {
            o.lencheck(4)?;
            nd_print!(ndo, " {}", o.u32_at(0)?)?;
            4
        }
        TCPOPT_TIMESTAMP => {
            o.lencheck(8)?;
            nd_print!(ndo, " val {} ecr {}", o.u32_at(0)?, o.u32_at(4)?)?;
            8
        }
        TCPOPT_SIGNATURE => {
            let datalen = TCP_SIGLEN as u32;
            o.lencheck(datalen)?;
            nd_print!(ndo, " ")?;
            match tcp_verify_signature(ndo, o.seg, o.bp, o.cp)? {
                SIGNATURE_VALID => nd_print!(ndo, "valid")?,
                SIGNATURE_INVALID => nd_print_invalid(ndo)?,
                _ => {
                    nd_print!(ndo, "can't check - ")?;
                    for i in 0..datalen {
                        nd_print!(ndo, "{:02x}", o.u8_at(i)?)?;
                    }
                }
            }
            datalen
        }
        TCPOPT_SCPS => {
            o.lencheck(2)?;
            nd_print!(ndo, " cap {:02x} id {}", o.u8_at(0)?, o.u8_at(1)?)?;
            2
        }
        TCPOPT_TCPAO => {
            let datalen = o.rest_len();
            // RFC 5925 wants at least 4 bytes with the kind and the length.
            if datalen < 2 {
                nd_print_invalid(ndo)?;
            } else {
                o.lencheck(1)?;
                nd_print!(ndo, " keyid {}", o.u8_at(0)?)?;
                o.lencheck(2)?;
                nd_print!(ndo, " rnextkeyid {}", o.u8_at(1)?)?;
                if datalen > 2 {
                    nd_print!(ndo, " mac 0x")?;
                    for i in 2..datalen {
                        o.lencheck(i + 1)?;
                        nd_print!(ndo, "{:02x}", o.u8_at(i)?)?;
                    }
                }
            }
            datalen
        }
        TCPOPT_EOL | TCPOPT_NOP | TCPOPT_SACKOK => 0,
        TCPOPT_UTO => {
            o.lencheck(2)?;
            let utoval = u32::from(o.u16_at(0)?);
            nd_print!(ndo, " 0x{utoval:x}")?;
            // The low bit tells minutes from seconds.
            let seconds = if utoval & 1 != 0 {
                (utoval >> 1) * 60
            } else {
                utoval >> 1
            };
            nd_print!(ndo, " {seconds}")?;
            2
        }
        TCPOPT_MPTCP => {
            let datalen = o.rest_len();
            o.lencheck(datalen)?;
            // The original ends the capture at the end of the option for
            // mptcp_print, which gets the option from its kind byte on.
            let option = get_bytes(o.bp, o.cp.saturating_sub(2), o.len as usize)?;
            if !mptcp_print(ndo, option, o.len, flags)? {
                return Err(Goto::Bad);
            }
            datalen
        }
        TCPOPT_FASTOPEN => {
            let datalen = o.rest_len();
            o.lencheck(datalen)?;
            nd_print!(ndo, " ")?;
            let cookie = get_bytes(o.bp, o.cp, datalen as usize)?;
            print_tcp_fastopen_option(ndo, cookie, false)?;
            datalen
        }
        TCPOPT_EXPERIMENT2 => {
            let datalen = o.rest_len();
            o.lencheck(datalen)?;
            if datalen < 2 {
                return Err(Goto::Bad);
            }
            // RFC 6994 puts a magic number first.
            let magic = o.u16_at(0)?;
            nd_print!(ndo, "-")?;
            if magic == TFO_MAGIC {
                let cookie = get_bytes(o.bp, o.cp + 2, datalen as usize - 2)?;
                print_tcp_fastopen_option(ndo, cookie, true)?;
            } else {
                nd_print!(ndo, "{magic:04x}")?;
            }
            datalen
        }
        _ => {
            let datalen = o.rest_len();
            if datalen != 0 {
                nd_print!(ndo, " 0x")?;
            }
            for i in 0..datalen {
                o.lencheck(i + 1)?;
                nd_print!(ndo, "{:02x}", o.u8_at(i)?)?;
            }
            datalen
        }
    };
    Ok(datalen)
}

/// The printer of the payload for the ports, in the order of the checks of
/// the original, with whether a colon comes first. print-tcp.c, tcp_print.
fn port_printer(sport: u16, dport: u16) -> Option<(bool, &'static str)> {
    let is = |port: u16| sport == port || dport == port;
    // The NetBIOS and SMB ports print only with the feature `smb`, like the
    // original with ENABLE_SMB.
    let printer = if is(FTP_PORT) {
        (true, "ftp_print")
    } else if is(SSH_PORT) {
        (false, "ssh_print")
    } else if is(TELNET_PORT) {
        (false, "telnet_print")
    } else if is(SMTP_PORT) {
        (true, "smtp_print")
    } else if is(WHOIS_PORT) {
        (true, "whois_print")
    } else if is(NAMESERVER_PORT) {
        (false, "domain_print")
    } else if is(HTTP_PORT) {
        (true, "http_print")
    } else if cfg!(feature = "smb") && is(NETBIOS_SSN_PORT) {
        (false, "nbt_tcp_print")
    } else if is(BGP_PORT) {
        (false, "bgp_print")
    } else if is(RPKI_RTR_PORT) {
        (false, "rpki_rtr_print")
    } else if cfg!(feature = "smb") && is(SMB_PORT) {
        (false, "smb_tcp_print")
    } else if is(RTSP_PORT) {
        (true, "rtsp_print")
    } else if is(MSDP_PORT) {
        (false, "msdp_print")
    } else if is(LDP_PORT) {
        (false, "ldp_print")
    } else if is(PPTP_PORT) {
        (false, "pptp_print")
    } else if is(REDIS_PORT) {
        (false, "resp_print")
    } else if is(BEEP_PORT) {
        (false, "beep_print")
    } else if is(OPENFLOW_PORT_OLD) || is(OPENFLOW_PORT_IANA) {
        (false, "openflow_print")
    } else if is(HTTP_PORT_ALT) {
        (true, "http_print")
    } else if is(RTSP_PORT_ALT) {
        (true, "rtsp_print")
    } else {
        return None;
    };
    Some(printer)
}

/// Prints an NFS message after the record mark of RPC over TCP, and
/// nothing for other data. print-tcp.c, tcp_print.
fn nfs_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    ip: &[u8],
    ports: (u16, u16),
) -> PrintResult {
    let (sport, dport) = ports;
    if !(sport == NFS_PORT || dport == NFS_PORT) || length < 4 || !ttest_len(bp, 0, 4) {
        return Ok(());
    }
    // The record mark gives the length of the fragment in its low 31 bits.
    let fraglen = (get_be_u32(bp, 0)? & 0x7FFF_FFFF).min(length - 4);
    let rp = after(bp, 4);
    let Ok(direction) = get_be_u32(rp, RM_DIRECTION) else {
        return Ok(());
    };
    if dport == NFS_PORT && direction == SUNRPC_CALL {
        nd_print!(ndo, ": NFS request xid {} ", get_be_u32(rp, RM_XID)?)?;
        return nfsreq_noaddr_print(ndo, rp, fraglen, ip);
    }
    if sport == NFS_PORT && direction == SUNRPC_REPLY {
        nd_print!(ndo, ": NFS reply xid {} ", get_be_u32(rp, RM_XID)?)?;
        return nfsreply_noaddr_print(ndo, rp, fraglen, ip);
    }
    Ok(())
}

/// Prints up to 30 bytes of the data of a reset as text, which RFC 1122
/// allows to explain the reset. print-tcp.c, print_tcp_rst_data.
fn print_tcp_rst_data(ndo: &mut Netdissect, sp: &[u8], length: u32) -> PrintResult {
    let all = ttest_len(sp, 0, length as usize);
    nd_print!(ndo, "{}", if all { " [RST" } else { " [!RST" })?;
    let mut length = length;
    if length > MAX_RST_DATA_LEN {
        length = MAX_RST_DATA_LEN;
        nd_print!(ndo, "+")?;
    }
    nd_print!(ndo, " ")?;
    for &c in sp.iter().take(length as usize) {
        fn_print_char(ndo, c)?;
    }
    nd_print!(ndo, "]")
}

/// Prints the cookie of TCP Fast Open, RFC 7413, with its own name inside
/// an experimental option. print-tcp.c, print_tcp_fastopen_option.
fn print_tcp_fastopen_option(ndo: &mut Netdissect, cookie: &[u8], exp: bool) -> PrintResult {
    if exp {
        nd_print!(ndo, "tfo")?;
    }
    if cookie.is_empty() {
        return nd_print!(ndo, " cookiereq");
    }
    if !cookie.len().is_multiple_of(2) || !(4..=16).contains(&cookie.len()) {
        return nd_print_invalid(ndo);
    }
    nd_print!(ndo, " cookie ")?;
    for b in cookie {
        nd_print!(ndo, "{b:02x}")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::in_cksum::in_cksum;
    use crate::ipproto::IPPROTO_ICMP;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    const A: [u8; 4] = [10, 0, 0, 1];
    const B: [u8; 4] = [10, 0, 0, 2];

    /// A segment inside an IPv4 header, with a correct checksum.
    #[derive(Clone)]
    struct Seg {
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        /// The data offset in words, else the length of the options.
        off: Option<u8>,
        flags: u16,
        urp: u16,
        options: Vec<u8>,
        payload: Vec<u8>,
    }

    impl Default for Seg {
        fn default() -> Self {
            Seg {
                src: A,
                dst: B,
                proto: IPPROTO_TCP,
                sport: 1000,
                dport: 2000,
                seq: 0,
                ack: 0,
                off: None,
                flags: 0,
                urp: 0,
                options: Vec::new(),
                payload: Vec::new(),
            }
        }
    }

    impl Seg {
        fn bytes(&self) -> Vec<u8> {
            let off = self.off.unwrap_or((20 + self.options.len() as u8) / 4);
            let mut tcp = Vec::new();
            tcp.extend_from_slice(&self.sport.to_be_bytes());
            tcp.extend_from_slice(&self.dport.to_be_bytes());
            tcp.extend_from_slice(&self.seq.to_be_bytes());
            tcp.extend_from_slice(&self.ack.to_be_bytes());
            tcp.push(off << 4 | (self.flags >> 8) as u8);
            tcp.push(self.flags as u8);
            tcp.extend_from_slice(&512u16.to_be_bytes());
            tcp.extend_from_slice(&[0, 0]);
            tcp.extend_from_slice(&self.urp.to_be_bytes());
            tcp.extend_from_slice(&self.options);
            tcp.extend_from_slice(&self.payload);
            let mut pseudo = [self.src, self.dst].concat();
            pseudo.extend_from_slice(&[0, IPPROTO_TCP]);
            pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            let sum = in_cksum(&[&pseudo, &tcp]);
            tcp[16..18].copy_from_slice(&sum.to_be_bytes());
            let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, self.proto, 0, 0];
            ip.extend_from_slice(&self.src);
            ip.extend_from_slice(&self.dst);
            ip.extend_from_slice(&tcp);
            ip
        }
    }

    /// Prints the TCP part of each packet with its length, one line each.
    fn print_all(
        packets: &[(&[u8], u32)],
        options: impl Fn(&mut Netdissect),
    ) -> (Vec<String>, PrintResult) {
        let mut out = Vec::new();
        let mut result = Ok(());
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            options(&mut ndo);
            for &(packet, length) in packets {
                result = tcp_print(&mut ndo, &packet[20..], length, packet, false);
                nd_print!(ndo, "\n").expect("written");
            }
        }
        let text = String::from_utf8(out).expect("text");
        (text.lines().map(str::to_owned).collect(), result)
    }

    /// Prints one packet with the length of its TCP part.
    fn print(packet: &[u8], options: impl Fn(&mut Netdissect)) -> String {
        let length = packet.len() as u32 - 20;
        print_all(&[(packet, length)], options).0.concat()
    }

    /// The text after the addresses and ports.
    fn tail(packet: &[u8], options: impl Fn(&mut Netdissect)) -> String {
        let line = print(packet, options);
        line.split_once(": ").expect("ports").1.to_owned()
    }

    #[test]
    fn a_syn_shows_flags_sequence_and_options() {
        let packet = Seg {
            seq: 100,
            flags: TH_SYN,
            options: vec![
                2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
            ],
            ..Seg::default()
        }
        .bytes();
        assert_eq!(
            print(&packet, |_| {}),
            "10.0.0.1.1000 > 10.0.0.2.2000: Flags [S], seq 100, win 512, \
             options [mss 1460,sackOK,TS val 1 ecr 0,nop,wscale 7], length 0"
        );
        assert_eq!(
            print(&packet, |ndo| ndo.qflag = 1),
            "10.0.0.1.1000 > 10.0.0.2.2000: tcp 0"
        );
    }

    #[test]
    fn numbers_count_from_the_start_of_the_conversation() {
        let syn = Seg {
            sport: 2000,
            dport: 1000,
            seq: 100,
            flags: TH_SYN,
            ..Seg::default()
        };
        let syn_ack = Seg {
            src: B,
            dst: A,
            sport: 1000,
            dport: 2000,
            seq: 500,
            ack: 101,
            flags: TH_SYN | TH_ACK,
            ..Seg::default()
        };
        let data = Seg {
            seq: 101,
            ack: 501,
            flags: TH_ACK | TH_PUSH,
            payload: b"hello".to_vec(),
            ..syn.clone()
        };
        // Two blocks after the data, on the side that recorded the numbers.
        let sack = Seg {
            seq: 501,
            ack: 106,
            flags: TH_ACK,
            options: vec![1, 1, 5, 10, 0, 0, 0, 106, 0, 0, 0, 111],
            ..syn_ack.clone()
        };
        let packets = [syn.bytes(), syn_ack.bytes(), data.bytes(), sack.bytes()];
        let with_lengths: Vec<_> = packets
            .iter()
            .map(|p| (p.as_slice(), p.len() as u32 - 20))
            .collect();
        let tails = |lines: Vec<String>| -> Vec<String> {
            lines
                .iter()
                .map(|l| l.split_once(": ").expect("ports").1.to_owned())
                .collect()
        };
        let (lines, _) = print_all(&with_lengths, |_| {});
        assert_eq!(
            tails(lines),
            [
                "Flags [S], seq 100, win 512, length 0",
                "Flags [S.], seq 500, ack 101, win 512, length 0",
                "Flags [P.], seq 1:6, ack 1, win 512, length 5",
                "Flags [.], ack 6, win 512, options [nop,nop,sack 1 {6:11}], length 0",
            ]
        );
        let (lines, _) = print_all(&with_lengths, |ndo| ndo.big_sflag = 1);
        assert_eq!(
            tails(lines)[2..],
            [
                "Flags [P.], seq 101:106, ack 501, win 512, length 5",
                "Flags [.], ack 106, win 512, options [nop,nop,sack 1 {106:111}], length 0",
            ]
        );
    }

    #[test]
    fn a_syn_starts_the_conversation_again() {
        let first = Seg {
            seq: 10,
            ack: 20,
            flags: TH_ACK,
            ..Seg::default()
        };
        let again = Seg {
            seq: 1000,
            ack: 2000,
            flags: TH_SYN | TH_ACK,
            ..Seg::default()
        };
        let next = Seg {
            seq: 1001,
            ack: 2001,
            flags: TH_ACK,
            payload: b"x".to_vec(),
            ..Seg::default()
        };
        let packets = [first.bytes(), again.bytes(), next.bytes()];
        let input: Vec<_> = packets
            .iter()
            .map(|p| (p.as_slice(), p.len() as u32 - 20))
            .collect();
        let (lines, _) = print_all(&input, |_| {});
        assert!(lines[0].ends_with("Flags [.], ack 20, win 512, length 0"));
        assert!(lines[1].ends_with("Flags [S.], seq 1000, ack 2000, win 512, length 0"));
        assert!(lines[2].ends_with("Flags [.], seq 1:2, ack 2, win 512, length 1"));
    }

    #[test]
    fn bad_header_lengths_are_reported() {
        let short = Seg {
            off: Some(4),
            ..Seg::default()
        }
        .bytes();
        assert_eq!(
            print(&short, |_| {}),
            "10.0.0.1.1000 > 10.0.0.2.2000:  tcp 4 [bad hdr length 16 - too short, < 20]"
        );
        let long = Seg {
            off: Some(15),
            flags: TH_SYN,
            ..Seg::default()
        }
        .bytes();
        assert_eq!(
            tail(&long, |_| {}),
            "Flags [S] [bad hdr length 60 - too long, > 20]"
        );
        assert_eq!(
            tail(&long, |ndo| ndo.qflag = 1),
            "tcp 4294967256 [bad hdr length 60 - too long, > 20]"
        );
    }

    #[test]
    fn the_checksum_is_checked_with_v() {
        let mut packet = Seg {
            flags: TH_SYN,
            ..Seg::default()
        }
        .bytes();
        let good = u16::from_be_bytes([packet[36], packet[37]]);
        assert_eq!(
            tail(&packet, |ndo| ndo.vflag = 1),
            format!("Flags [S], cksum 0x{good:04x} (correct), seq 0, win 512, length 0")
        );
        packet[36..38].copy_from_slice(&[0x12, 0x34]);
        assert_eq!(
            tail(&packet, |ndo| ndo.vflag = 1),
            format!(
                "Flags [S], cksum 0x1234 (incorrect -> 0x{good:04x}), seq 0, win 512, length 0"
            )
        );
        assert_eq!(
            tail(&packet, |ndo| {
                ndo.vflag = 1;
                ndo.big_kflag = 1;
            }),
            "Flags [S], seq 0, win 512, length 0"
        );
    }

    #[test]
    fn stray_fields_show_from_vv_on() {
        let packet = Seg {
            ack: 5,
            urp: 3,
            ..Seg::default()
        }
        .bytes();
        let vv = |ndo: &mut Netdissect| {
            ndo.vflag = 2;
            ndo.big_kflag = 1;
        };
        assert_eq!(
            tail(&packet, vv),
            "Flags [none], seq 0, [ack 5 != 0 while ACK flag not set], win 512, \
             [urg 3 != 0 while URG flag not set], length 0"
        );
        let packet = Seg {
            urp: 3,
            flags: TH_FIN | TH_PUSH | TH_URG | TH_AE,
            ..Seg::default()
        }
        .bytes();
        assert_eq!(
            tail(&packet, |_| {}),
            "Flags [FPUe], seq 0, win 512, urg 3, length 0"
        );
    }

    /// The text of the options of a segment.
    fn options(bytes: &[u8]) -> String {
        let packet = Seg {
            options: bytes.to_vec(),
            ..Seg::default()
        }
        .bytes();
        let line = tail(&packet, |_| {});
        let start = line.find("options [").expect("options") + 9;
        let end = line.rfind(", length").unwrap_or(line.len());
        line[start..end].to_owned()
    }

    #[test]
    fn options_show_their_values() {
        assert_eq!(
            options(&[
                6, 6, 0, 0, 0, 7, 28, 4, 0, 3, 20, 4, 1, 2, 29, 6, 1, 2, 0xa, 0xb, 34, 2, 254, 4,
                0xf9, 0x89, 254, 4, 0x12, 0x34, 1, 1
            ]),
            "echo 7,uto 0x3 60,scps cap 01 id 2,tcp-ao keyid 1 rnextkeyid 2 mac 0x0a0b,\
             tfo  cookiereq,exp-tfo cookiereq,exp-1234,nop,nop]"
        );
        let mut md5 = vec![19, 18];
        md5.extend(0..16);
        md5.extend([1, 1]);
        assert_eq!(
            options(&md5),
            "md5 shared secret not supplied with -M, can't check - 000102030405060708090a0b0c0d0e0f,nop,nop]"
        );
        assert_eq!(
            options(&[34, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1]),
            "tfo  cookie 0102030405060708,nop,nop]"
        );
        assert_eq!(options(&[34, 5, 1, 2, 3, 0, 0, 0]), "tfo  (invalid),eol]");
        assert_eq!(
            options(&[5, 5, 0, 0, 0, 1, 1, 1]),
            "sack invalid sack,nop,nop,nop]"
        );
        assert_eq!(options(&[29, 3, 0, 1]), "tcp-ao (invalid),nop]");
        assert_eq!(options(&[99, 4, 0xaa, 0xbb]), "unknown-99 0xaabb]");
        assert_eq!(options(&[11, 6, 0, 0, 1, 0, 1, 1]), "cc 256,nop,nop]");
    }

    #[test]
    fn odd_options_are_reported_like_the_original() {
        // The data of sackOK is not skipped, the next option starts after
        // its length byte.
        assert_eq!(options(&[4, 3, 0, 1]), "sackOK[len 3],eol]");
        assert_eq!(options(&[2, 3, 5, 1]), "mss 1281[len 3]]");
        assert_eq!(options(&[0, 9, 9, 9]), "eol]");
        // The list stays open after a damaged first option.
        assert_eq!(options(&[3, 1, 0, 0]), "[bad opt]");
        assert_eq!(options(&[1, 3, 1, 0]), "nop,[bad opt]]");
        assert_eq!(options(&[254, 3, 0, 0]), "exp[bad opt]");
        assert_eq!(options(&[1, 2, 9, 0]), "nop,[bad opt]]");
    }

    #[test]
    fn mptcp_options() {
        assert_eq!(
            options(&[30, 4, 0x80, 1]),
            "mptcp 4 tcprst flags [none] reason MPTCP-specific error]"
        );
        assert_eq!(options(&[30, 2, 1, 1]), "mptcp[bad opt]");
        // Without SYN or ACK the capable option is damaged.
        assert_eq!(options(&[30, 4, 0, 0]), "mptcp 4 capable[bad opt]");
        // The original keeps the name of the protocol for the rest of the
        // segment.
        let packet = Seg {
            options: vec![30, 3, 0x50, 1, 2, 4, 5, 0xb4],
            ..Seg::default()
        }
        .bytes();
        let (lines, _) = print_all(&[(&packet[..46], 28)], |_| {});
        assert!(
            lines[0].ends_with("options [mptcp 3 prio non-backup,nop,mss [|mptcp]>"),
            "{}",
            lines[0]
        );
    }

    #[test]
    fn cut_options_are_truncated() {
        let packet = Seg {
            options: vec![2, 4, 5, 0xb4],
            ..Seg::default()
        }
        .bytes();
        let (lines, _) = print_all(&[(&packet[..43], 24)], |_| {});
        assert!(lines[0].ends_with("Flags [none], win 512, options [mss [|tcp]"));
        let packet = Seg {
            options: vec![1, 2, 4, 5, 0xb4, 1, 1, 1],
            ..Seg::default()
        }
        .bytes();
        let (lines, _) = print_all(&[(&packet[..44], 28)], |_| {});
        assert!(lines[0].ends_with("Flags [none], win 512, options [nop,mss [|tcp]>"));
        // A missing kind leaves the printer like the GET macros.
        let (lines, result) = print_all(&[(&packet[..41], 28)], |_| {});
        assert!(lines[0].ends_with("options [nop,"));
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn resets_show_their_data_with_v() {
        let rst = |payload: &[u8]| {
            Seg {
                flags: TH_RST,
                payload: payload.to_vec(),
                ..Seg::default()
            }
            .bytes()
        };
        let v = |ndo: &mut Netdissect| {
            ndo.vflag = 1;
            ndo.big_kflag = 1;
        };
        assert_eq!(
            tail(&rst(b"hello"), v),
            "Flags [R], seq 0:5, win 512, length 5 [RST hello]"
        );
        assert_eq!(
            tail(&rst(b"hello"), |_| {}),
            "Flags [R], seq 0:5, win 512, length 5"
        );
        assert!(tail(&rst(&[1, 0x81, 0x7f]), v).ends_with(" [RST ^AM-^A^?]"));
        let long = rst(&[b'a'; 31]);
        assert!(tail(&long, v).ends_with(&format!(" [RST+ {}]", "a".repeat(30))));

        // The declared length goes past the captured data.
        let packet = rst(b"helloworld");
        let (lines, _) = print_all(&[(&packet[..45], 30)], v);
        assert!(lines[0].ends_with("length 10 [!RST hello]"));
        let (lines, _) = print_all(&[(&packet[..45], 30)], |_| {});
        assert!(lines[0].ends_with("length 10 [|tcp]"));
    }

    #[test]
    fn a_cut_header_is_truncated() {
        let packet = Seg::default().bytes();
        assert_eq!(print(&packet[..23], |_| {}), "10.0.0.1 > 10.0.0.2: [|tcp]");
        let (lines, result) = print_all(&[(&packet[..30], 20)], |_| {});
        assert_eq!(lines[0], "10.0.0.1.1000 > 10.0.0.2.2000:  [|tcp]");
        assert!(result.is_ok());
    }

    #[test]
    fn options_past_the_capture_stop_the_payload() {
        let packet = Seg {
            options: vec![0, 0, 0, 0],
            payload: b"hello".to_vec(),
            ..Seg::default()
        }
        .bytes();
        let (lines, result) = print_all(&[(&packet[..41], 29)], |_| {});
        assert!(
            lines[0]
                .ends_with("options [eol], length 5 [remaining caplen(21) < header length(24)]")
        );
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    #[test]
    fn tcp_inside_another_protocol_shows_only_ports() {
        let packet = Seg {
            proto: IPPROTO_ICMP,
            ..Seg::default()
        }
        .bytes();
        assert_eq!(
            print(&packet, |_| {}),
            "1000 > 2000: Flags [none], win 512, length 0"
        );
    }

    #[test]
    fn ports_choose_the_printer() {
        let with = |sport, dport, payload: &[u8]| {
            let packet = Seg {
                sport,
                dport,
                payload: payload.to_vec(),
                ..Seg::default()
            }
            .bytes();
            tail(&packet, |_| {})
        };
        assert!(with(80, 9, b"x").ends_with("length 1: HTTP"));
        assert!(with(21, 80, b"x").ends_with("length 1: FTP: x"));
        assert!(with(9, 8080, b"GET").ends_with("length 3: HTTP: GET"));
        assert!(with(9, 22, b"SSH-2\n").ends_with("length 6: SSH: SSH-2"));
        assert!(
            with(6653, 9, b"x")
                .ends_with("length 1: OpenFlow\tversion unknown (0x78) (end of TCP payload)")
        );
        assert!(with(80, 9, b"").ends_with("length 0"));
        // nbt_tcp_print needs four bytes.
        let netbios = if cfg!(feature = "smb") {
            "length 1 [|nbt_tcp]"
        } else {
            "length 1"
        };
        assert!(with(139, 9, b"x").ends_with(netbios));

        let call = [0x80, 0, 0, 8, 0, 0, 0, 7, 0, 0, 0, 0];
        assert!(with(900, 2049, &call).ends_with("length 12: NFS request xid 7 8 [|nfs]"));
        let reply = [0x80, 0, 0, 8, 0, 0, 0, 7, 0, 0, 0, 1];
        assert!(with(2049, 900, &reply).ends_with("length 12: NFS reply xid 7  [|nfs]"));
        // The record mark cuts the message to its fragment.
        let mut long = call.to_vec();
        long.extend([0; 8]);
        assert!(with(900, 2049, &long).ends_with("length 20: NFS request xid 7 8 [|nfs]"));
        assert!(with(900, 2049, &reply).ends_with("length 12"));
        assert!(with(900, 2049, &call[..6]).ends_with("length 6"));
    }

    #[test]
    fn a_forced_type_chooses_the_printer() {
        let packet = Seg {
            sport: 80,
            payload: b"x".to_vec(),
            ..Seg::default()
        }
        .bytes();
        assert!(
            tail(&packet, |ndo| ndo.packettype = Some(PacketType::Resp))
                .ends_with("length 1: RESP [|resp]")
        );
        assert!(tail(&packet, |ndo| ndo.packettype = Some(PacketType::Carp)).ends_with("length 1"));
    }

    #[test]
    fn tables_match_the_original() {
        let (header, source) = (read("tcp.h"), read("print-tcp.c"));
        let defines = c_defines(&header);
        let flags = c_table_values(&source, "tcp_flag_values", &defines);
        assert_eq!(flags.len(), 9);
        assert_eq!(values(TCP_FLAG_VALUES), flags);
        let options = c_table_values(&source, "tcp_option_values", &defines);
        assert_eq!(options.len(), 19);
        assert_eq!(values(TCP_OPTION_VALUES), options);
    }

    /// The keys of tcp_print, struct tha for IPv4 and struct tha6 for IPv6,
    /// whose conversations are in two tables.
    #[test]
    fn a_conversation_has_one_key_for_both_ways() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let mut see = |src: &[u8], dst: &[u8], ports, seq, ack| {
            let (mut seq, mut ack) = (seq, ack);
            relative_seq(&mut ndo, src, dst, ports, false, &mut seq, &mut ack);
            (seq, ack, ndo.tcp_seq_hash.len())
        };
        // The first packet records its numbers, and the acknowledgement
        // less 1. The other way uses the same entry.
        assert_eq!(see(&A, &B, (80, 1000), 500, 900), (500, 900, 1));
        assert_eq!(see(&A, &B, (80, 1000), 510, 905), (10, 6, 1));
        assert_eq!(see(&B, &A, (1000, 80), 905, 510), (6, 10, 1));
        // The addresses order two equal ports.
        assert_eq!(see(&B, &A, (80, 80), 500, 900), (500, 900, 2));
        assert_eq!(see(&A, &B, (80, 80), 905, 510), (6, 10, 2));
        // The same addresses with the ports exchanged, another port and
        // another address are other conversations.
        assert_eq!(see(&B, &A, (80, 1000), 1, 1), (1, 1, 3));
        assert_eq!(see(&A, &B, (80, 1001), 1, 1), (1, 1, 4));
        assert_eq!(see(&A, &[10, 0, 0, 3], (80, 1000), 1, 1), (1, 1, 5));
        // IPv6 addresses that start with the IPv4 ones and end with zeros.
        let (a6, b6) = (tha_addr(&A), tha_addr(&B));
        assert_eq!(see(&a6, &b6, (80, 1000), 1, 1), (1, 1, 6));
        assert_eq!(see(&b6, &a6, (1000, 80), 1, 2), (1, 1, 6));
        // The last byte of an IPv6 address counts.
        let mut c6 = b6;
        c6[15] = 1;
        assert_eq!(see(&a6, &c6, (80, 1000), 1, 1), (1, 1, 7));
    }
}
