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

//! UDP datagrams and the printers of their ports, after print-udp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string, udpport_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, ttest_len};
use crate::in_cksum::in_cksum_shouldbe;
use crate::ipproto::IPPROTO_UDP;
use crate::netdissect::{Netdissect, PacketType, PrintResult, Stop, nd_print};
use crate::nfs::NFS_PORT;
use crate::ntp::FMAXINT;
use crate::print::not_implemented;
use crate::print_ahcp::ahcp_print;
use crate::print_aodv::aodv_print;
use crate::print_atalk::llap_print;
use crate::print_babel::babel_print;
use crate::print_bcm_li::bcm_li_print;
use crate::print_bfd::bfd_print;
use crate::print_bootp::bootp_print;
use crate::print_cnfp::cnfp_print;
use crate::print_dhcp6::dhcp6_print;
use crate::print_domain::domain_print;
use crate::print_geneve::geneve_print;
use crate::print_hncp::hncp_print;
use crate::print_hsrp::hsrp_print;
use crate::print_ip::{IP_DST, IP_SRC, nextproto4_cksum};
use crate::print_ip6::{IP6_DST, IP6_SRC, ip_next_proto, nextproto6_cksum};
use crate::print_isakmp::{isakmp_print, isakmp_rfc3948_print};
use crate::print_krb::krb_print;
use crate::print_l2tp::l2tp_print;
use crate::print_ldp::ldp_print;
use crate::print_lisp::lisp_print;
use crate::print_lmp::lmp_print;
use crate::print_lspping::lspping_print;
use crate::print_lwapp::{lwapp_control_print, lwapp_data_print};
use crate::print_lwres::lwres_print;
use crate::print_mpls::mpls_print;
use crate::print_nfs::{nfsreply_noaddr_print, nfsreply_print, nfsreq_noaddr_print};
use crate::print_ntp::ntp_print;
use crate::print_olsr::olsr_print;
use crate::print_pgm::pgm_print;
use crate::print_pim::cisco_autorp_print;
use crate::print_ptp::ptp_print;
use crate::print_radius::radius_print;
use crate::print_rip::rip_print;
use crate::print_ripng::ripng_print;
use crate::print_rx::rx_print;
use crate::print_sflow::sflow_print;
use crate::print_sip::sip_print;
use crate::print_snmp::snmp_print;
use crate::print_someip::someip_print;
use crate::print_sunrpc::sunrpc_print;
use crate::print_syslog::syslog_print;
use crate::print_tftp::tftp_print;
use crate::print_timed::timed_print;
use crate::print_vqp::vqp_print;
use crate::print_vxlan::vxlan_print;
use crate::print_vxlan_gpe::vxlan_gpe_print;
use crate::print_wb::wb_print;
use crate::print_zep::zep_print;
use crate::print_zephyr::zephyr_print;
use crate::rpc_msg::{RM_DIRECTION, RM_XID, SUNRPC_CALL, SUNRPC_REPLY};
use crate::udp::*;
use crate::util_print::{nd_print_trunc, printf_fixed};

/// The type of a DDP frame of AppleTalk, appletalk.h.
const LAP_DDP: u8 = 2;
/// The offset of the type in `struct LAP` of appletalk.h.
const LAP_TYPE: usize = 2;

/// Tells whether a port is in one of the ranges of DDP in UDP.
/// appletalk.h, atalk_port.
fn atalk_port(port: u16) -> bool {
    [16512..16640, 200..328, 768..896]
        .iter()
        .any(|range| range.contains(&port))
}

/// The packet types of RTCP. print-udp.c.
const RTCP_PT_SR: u16 = 200;
const RTCP_PT_RR: u16 = 201;
const RTCP_PT_SDES: u16 = 202;
const RTCP_PT_BYE: u16 = 203;
/// The sizes of `struct rtcphdr`, `struct rtcp_sr` and `struct rtcp_rr` of
/// print-udp.c.
const RTCPHDR_SIZE: usize = 8;
const RTCP_SR_SIZE: usize = 20;
const RTCP_RR_SIZE: usize = 24;

/// Prints a datagram of the vat and vt audio tools. print-udp.c, vat_print.
fn vat_print(ndo: &mut Netdissect, hdr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "vat";
    if length < 2 {
        return nd_print!(ndo, "udp/va/vat, length {length} < 2");
    }
    let ts = get_be_u16(hdr, 0)?;
    if ts & 0xf060 != 0 {
        // Probably vt.
        return nd_print!(ndo, "udp/vt {length} {} / {}", ts & 0x3ff, ts >> 10);
    }
    if length < 8 {
        return nd_print!(ndo, "udp/vat, length {length} < 8");
    }
    let i0 = get_be_u32(hdr, 0)?;
    let i1 = get_be_u32(hdr, 4)?;
    let mark = if i0 & 0x80_0000 != 0 { "*" } else { "" };
    nd_print!(ndo, "udp/vat {} c{} {i1}{mark}", length - 8, i0 & 0xffff)?;
    // The audio format.
    if i0 & 0x1f_0000 != 0 {
        nd_print!(ndo, " f{}", (i0 >> 16) & 0x1f)?;
    }
    if i0 & 0x3f00_0000 != 0 {
        nd_print!(ndo, " s{}", (i0 >> 24) & 0x3f)?;
    }
    Ok(())
}

/// Prints an RTP datagram of version 1 or 2. `ip` and `len` count 32-bit
/// words like the pointer and the length of the original.
/// print-udp.c, rtp_print.
fn rtp_print(ndo: &mut Netdissect, hdr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "rtp";
    if len < 8 {
        return nd_print!(ndo, "udp/rtp, length {len} < 8");
    }
    let i0 = get_be_u32(hdr, 0)?;
    let i1 = get_be_u32(hdr, 4)?;
    let mut dlen = len - 8;
    let mut ip: usize = 2;
    let mut len = (len >> 2) - 2;
    let (hasopt, hasext, contype, hasmarker, ptype);
    if i0 >> 30 == 1 {
        // RTP version 1, draft-ietf-avt-rtp-04.
        hasopt = i0 & 0x80_0000 != 0;
        hasext = false;
        contype = (i0 >> 16) & 0x3f;
        hasmarker = i0 & 0x40_0000 != 0;
        ptype = "rtpv1";
    } else {
        // RTP version 2, RFC 3550.
        if dlen < 4 {
            return nd_print!(ndo, "udp/rtp, length {} < 12", dlen + 8);
        }
        hasopt = false;
        hasext = i0 & 0x1000_0000 != 0;
        contype = (i0 >> 16) & 0x7f;
        hasmarker = i0 & 0x80_0000 != 0;
        dlen -= 4;
        ptype = "rtp";
        ip += 1;
        len -= 1;
    }
    let plus = if hasopt || hasext { "+" } else { "" };
    let mark = if hasmarker { "*" } else { "" };
    nd_print!(
        ndo,
        "udp/{ptype} {dlen} c{contype} {plus}{mark} {} {i1}",
        i0 & 0xffff
    )?;
    if ndo.vflag == 0 {
        return Ok(());
    }
    nd_print!(ndo, " {}", get_be_u32(hdr, 8)?)?;
    if hasopt {
        loop {
            let i2 = get_be_u32(hdr, ip * 4)?;
            let optlen = (i2 >> 16) & 0xff;
            if optlen == 0 || optlen > len {
                return nd_print!(ndo, " !opt");
            }
            ip += optlen as usize;
            len -= optlen;
            // The high bit marks the last option.
            if i2 & 0x8000_0000 != 0 {
                break;
            }
        }
    }
    if hasext {
        let i2 = get_be_u32(hdr, ip * 4)?;
        let extlen = (i2 & 0xffff) + 1;
        if extlen > len {
            return nd_print!(ndo, " !ext");
        }
        ip += extlen as usize;
    }
    // H.261.
    if contype == 0x1f {
        nd_print!(ndo, " 0x{:04x}", get_be_u32(hdr, ip * 4)? >> 16)?;
    }
    Ok(())
}

/// Prints one RTCP report at the start of `hdr` and returns the offset of
/// the next one, or `None` after the end of the capture.
/// print-udp.c, rtcp_print.
fn rtcp_print(ndo: &mut Netdissect, hdr: &[u8]) -> Result<Option<usize>, Stop> {
    ndo.protocol = "rtcp";
    if hdr.len() < RTCPHDR_SIZE {
        nd_print_trunc(ndo)?;
        return Ok(None);
    }
    let len = (u32::from(get_be_u16(hdr, 2)?) + 1) * 4;
    let flags = get_be_u16(hdr, 0)?;
    let ssrc = get_be_u32(hdr, 4)?;
    let mut cnt = u32::from(flags >> 8) & 0x1f;
    // The size of the records in the original.
    let rr_size = RTCP_RR_SIZE as u32;
    let hdr_size = RTCPHDR_SIZE as u32;
    let mut rr = RTCPHDR_SIZE;
    match flags & 0xff {
        RTCP_PT_SR => {
            nd_print!(ndo, " sr")?;
            if len != cnt * rr_size + RTCP_SR_SIZE as u32 + hdr_size {
                nd_print!(ndo, " [{len}]")?;
            }
            if ndo.vflag != 0 {
                nd_print!(ndo, " {ssrc}")?;
            }
            let sr = RTCPHDR_SIZE;
            if hdr.len() < sr + RTCP_SR_SIZE {
                nd_print_trunc(ndo)?;
                return Ok(None);
            }
            let ts =
                f64::from(get_be_u32(hdr, sr)?) + f64::from(get_be_u32(hdr, sr + 4)?) / FMAXINT;
            nd_print!(
                ndo,
                " @{} {} {}p {}b",
                printf_fixed(ts, 2),
                get_be_u32(hdr, sr + 8)?,
                get_be_u32(hdr, sr + 12)?,
                get_be_u32(hdr, sr + 16)?
            )?;
            rr = sr + RTCP_SR_SIZE;
        }
        RTCP_PT_RR => {
            nd_print!(ndo, " rr")?;
            if len != cnt * rr_size + hdr_size {
                nd_print!(ndo, " [{len}]")?;
            }
            if ndo.vflag != 0 {
                nd_print!(ndo, " {ssrc}")?;
            }
        }
        RTCP_PT_SDES | RTCP_PT_BYE => {
            let name = if flags & 0xff == RTCP_PT_SDES {
                "sdes"
            } else {
                "bye"
            };
            nd_print!(ndo, " {name} {len}")?;
            if ndo.vflag != 0 {
                nd_print!(ndo, " {ssrc}")?;
            }
            cnt = 0;
        }
        other => {
            nd_print!(ndo, " type-0x{other:x} {len}")?;
            cnt = 0;
        }
    }
    if cnt > 1 {
        nd_print!(ndo, " c{cnt}")?;
    }
    while cnt != 0 {
        if hdr.len() < rr + RTCP_RR_SIZE {
            nd_print_trunc(ndo)?;
            return Ok(None);
        }
        if ndo.vflag != 0 {
            nd_print!(ndo, " {}", get_be_u32(hdr, rr)?)?;
        }
        let ts = f64::from(get_be_u32(hdr, rr + 16)?) / 65536.0;
        let dts = f64::from(get_be_u32(hdr, rr + 20)?) / 65536.0;
        nd_print!(
            ndo,
            " {}l {}s {}j @{}+{}",
            get_be_u32(hdr, rr + 4)? & 0x00ff_ffff,
            get_be_u32(hdr, rr + 8)?,
            get_be_u32(hdr, rr + 12)?,
            printf_fixed(ts, 2),
            printf_fixed(dts, 2)
        )?;
        // The loop of print-udp.c, rtcp_print never moves rr, so the first
        // report block is printed cnt times.
        cnt -= 1;
    }
    Ok(Some(len as usize))
}

/// Prints the addresses and the ports before the text of the datagram.
/// `ports` is `None` where the header ends before them. The IPv4 header
/// `ip` may be the one of another protocol around UDP, and then only the
/// ports are printed. print-udp.c, udpipaddr_print.
fn udpipaddr_print(ndo: &mut Netdissect, ip: &[u8], ports: Option<(u16, u16)>) -> PrintResult {
    if ip_next_proto(ip)? == IPPROTO_UDP {
        let (src, dst) = if get_u8(ip, 0)? >> 4 == 6 {
            let src = get_ip6addr_string(ndo, ip, IP6_SRC)?;
            (src, get_ip6addr_string(ndo, ip, IP6_DST)?)
        } else {
            let src = get_ipaddr_string(ndo, ip, IP_SRC)?;
            (src, get_ipaddr_string(ndo, ip, IP_DST)?)
        };
        match ports {
            None => nd_print!(ndo, "{src} > {dst}: "),
            Some((sport, dport)) => {
                let sport = udpport_string(ndo, sport);
                let dport = udpport_string(ndo, dport);
                nd_print!(ndo, "{src}.{sport} > {dst}.{dport}: ")
            }
        }
    } else if let Some((sport, dport)) = ports {
        let sport = udpport_string(ndo, sport);
        let dport = udpport_string(ndo, dport);
        nd_print!(ndo, "{sport} > {dport}: ")
    } else {
        Ok(())
    }
}

/// Prints the payload `cp` with the printer that `-T` chose. A type that
/// UDP does not know prints nothing. print-udp.c, udp_print.
fn packettype_print(
    ndo: &mut Netdissect,
    packettype: PacketType,
    cp: &[u8],
    length: u32,
    ip: &[u8],
    ports: (u16, u16),
) -> PrintResult {
    match packettype {
        PacketType::Rpc => {
            // An RPC message prints its own addresses.
            if get_be_u32(cp, RM_DIRECTION)? == SUNRPC_CALL {
                return sunrpc_print(ndo, cp, length, ip);
            }
            nfsreply_print(ndo, cp, length, ip)
        }
        PacketType::Vat => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            vat_print(ndo, cp, length)
        }
        PacketType::Wb => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            wb_print(ndo, cp, length)
        }
        PacketType::Rtp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            rtp_print(ndo, cp, length)
        }
        PacketType::Rtcp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            // RTCP reports follow each other up to the end of the capture.
            let mut rest = cp;
            while !rest.is_empty() {
                match rtcp_print(ndo, rest)? {
                    Some(len) => rest = rest.get(len..).unwrap_or_default(),
                    None => break,
                }
            }
            Ok(())
        }
        PacketType::Snmp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            snmp_print(ndo, cp, length)
        }
        PacketType::Cnfp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            cnfp_print(ndo, cp)
        }
        PacketType::Tftp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            tftp_print(ndo, cp, length)
        }
        PacketType::Aodv => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            aodv_print(ndo, cp, length, get_u8(ip, 0)? >> 4 == 6)
        }
        PacketType::Radius => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            radius_print(ndo, cp, length)
        }
        PacketType::Vxlan => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            vxlan_print(ndo, cp, length)
        }
        PacketType::Pgm | PacketType::PgmZmtp1 => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            pgm_print(ndo, cp, length, ip)
        }
        PacketType::Lmp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            lmp_print(ndo, cp, length)
        }
        PacketType::Ptp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            ptp_print(ndo, cp, length)
        }
        PacketType::Someip => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            someip_print(ndo, cp, length)
        }
        PacketType::Domain => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            domain_print(ndo, cp, length, false, false)
        }
        PacketType::Carp | PacketType::Zmtp1 | PacketType::Resp => Ok(()),
    }
}

/// The printer for the ports of a datagram, in the order of the checks of
/// the original, or `None` for the plain UDP line. print-udp.c, udp_print.
fn port_printer(sport: u16, dport: u16, cp: &[u8]) -> Option<&'static str> {
    let is = |port: u16| sport == port || dport == port;
    let name = if is(NAMESERVER_PORT) {
        "domain_print"
    } else if is(BOOTPC_PORT) || is(BOOTPS_PORT) {
        "bootp_print"
    } else if is(TFTP_PORT) {
        "tftp_print"
    } else if is(KERBEROS_PORT) {
        "krb_print"
    } else if is(NTP_PORT) {
        "ntp_print"
    } else if cfg!(feature = "smb") && is(NETBIOS_NS_PORT) {
        "nbt_udp137_print"
    } else if cfg!(feature = "smb") && is(NETBIOS_DGRAM_PORT) {
        "nbt_udp138_print"
    } else if is(SNMP_PORT) || is(SNMPTRAP_PORT) {
        "snmp_print"
    } else if is(PTP_EVENT_PORT) || is(PTP_GENERAL_PORT) {
        "ptp_print"
    } else if is(CISCO_AUTORP_PORT) {
        "cisco_autorp_print"
    } else if is(ISAKMP_PORT) {
        "isakmp_print"
    } else if is(SYSLOG_PORT) {
        "syslog_print"
    } else if is(RIP_PORT) {
        "rip_print"
    } else if is(RIPNG_PORT) {
        "ripng_print"
    } else if is(TIMED_PORT) {
        "timed_print"
    } else if is(DHCP6_SERV_PORT) || is(DHCP6_CLI_PORT) {
        "dhcp6_print"
    } else if is(LDP_PORT) {
        "ldp_print"
    } else if is(AODV_PORT) {
        "aodv_print"
    } else if is(OLSR_PORT) {
        "olsr_print"
    } else if is(LMP_PORT) {
        "lmp_print"
    } else if is(KERBEROS_SEC_PORT) {
        "krb_print"
    } else if is(LWRES_PORT) {
        "lwres_print"
    } else if is(MULTICASTDNS_PORT) {
        "domain_print"
    } else if is(ISAKMP_PORT_NATT) {
        "isakmp_rfc3948_print"
    } else if is(ISAKMP_PORT_USER1) || is(ISAKMP_PORT_USER2) {
        "isakmp_print"
    } else if is(L2TP_PORT) {
        "l2tp_print"
    } else if dport == VAT_PORT {
        "vat_print"
    } else if is(ZEPHYR_SRV_PORT) || is(ZEPHYR_CLT_PORT) {
        "zephyr_print"
    } else if (RX_PORT_LOW..=RX_PORT_HIGH).contains(&sport)
        || (RX_PORT_LOW..=RX_PORT_HIGH).contains(&dport)
    {
        "rx_print"
    } else if is(AHCP_PORT) {
        "ahcp_print"
    } else if is(BABEL_PORT) || is(BABEL_PORT_OLD) {
        "babel_print"
    } else if is(HNCP_PORT) {
        "hncp_print"
    } else if dport == WB_PORT {
        "wb_print"
    } else if [
        RADIUS_PORT,
        RADIUS_NEW_PORT,
        RADIUS_ACCOUNTING_PORT,
        RADIUS_NEW_ACCOUNTING_PORT,
        RADIUS_CISCO_COA_PORT,
        RADIUS_COA_PORT,
    ]
    .into_iter()
    .any(is)
    {
        "radius_print"
    } else if dport == HSRP_PORT {
        "hsrp_print"
    } else if is(MPLS_LSP_PING_PORT) {
        "lspping_print"
    } else if [
        BFD_CONTROL_PORT,
        BFD_MULTIHOP_PORT,
        BFD_LAG_PORT,
        BFD_ECHO_PORT,
    ]
    .contains(&dport)
    {
        "bfd_print"
    } else if is(VQP_PORT) {
        "vqp_print"
    } else if is(SFLOW_PORT) {
        "sflow_print"
    } else if dport == LWAPP_CONTROL_PORT || sport == LWAPP_CONTROL_PORT {
        "lwapp_control_print"
    } else if is(LWAPP_DATA_PORT) {
        "lwapp_data_print"
    } else if is(SIP_PORT) {
        "sip_print"
    } else if is(VXLAN_LINUX_PORT) || is(VXLAN_PORT) {
        "vxlan_print"
    } else if dport == GENEVE_PORT {
        "geneve_print"
    } else if is(LISP_CONTROL_PORT) {
        "lisp_print"
    } else if is(VXLAN_GPE_PORT) {
        "vxlan_gpe_print"
    } else if is(ZEP_PORT) {
        "zep_print"
    } else if is(MPLS_PORT) {
        "mpls_print"
    } else if get_u8(cp, LAP_TYPE) == Ok(LAP_DDP) && (atalk_port(sport) || atalk_port(dport)) {
        "llap_print"
    } else if is(SOMEIP_PORT) {
        "someip_print"
    } else if sport == BCM_LI_PORT {
        "bcm_li_print"
    } else {
        return None;
    };
    Some(name)
}

/// Prints the plain line of a datagram with the length of its payload.
fn length_print(ndo: &mut Netdissect, ulen: u32, length: u32, fragmented: bool) -> PrintResult {
    if ulen > length && !fragmented {
        nd_print!(ndo, "UDP, bad length {ulen} > {length}")
    } else {
        nd_print!(ndo, "UDP, length {ulen}")
    }
}

/// Prints a UDP datagram `bp` of `length` bytes inside the IP header `bp2`.
/// `fragmented` tells whether more fragments follow, `ttl_hl` is the TTL or
/// the hop limit. print-udp.c, udp_print.
pub fn udp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    bp2: &[u8],
    fragmented: bool,
    ttl_hl: u8,
) -> PrintResult {
    ndo.protocol = "udp";
    let (Ok(sport), Ok(dport)) = (get_be_u16(bp, UH_SPORT), get_be_u16(bp, UH_DPORT)) else {
        udpipaddr_print(ndo, bp2, None)?;
        return nd_print_trunc(ndo);
    };
    let ports = Some((sport, dport));

    if length < UDP_HDRLEN as u32 {
        udpipaddr_print(ndo, bp2, ports)?;
        return nd_print!(ndo, "truncated-udp {length}");
    }
    let Ok(ulen) = get_be_u16(bp, UH_ULEN) else {
        udpipaddr_print(ndo, bp2, ports)?;
        return nd_print_trunc(ndo);
    };
    let mut ulen = u32::from(ulen);
    // An IPv6 jumbogram has the length 0, RFC 2675.
    if ulen == 0 && length > 65535 {
        ulen = length;
    }
    if ulen < UDP_HDRLEN as u32 {
        udpipaddr_print(ndo, bp2, ports)?;
        return nd_print!(ndo, "truncated-udplength {ulen}");
    }
    let ulen = ulen - UDP_HDRLEN as u32;
    let length = (length - UDP_HDRLEN as u32).min(ulen);

    if bp.len() < UDP_HDRLEN {
        udpipaddr_print(ndo, bp2, ports)?;
        return nd_print_trunc(ndo);
    }
    let cp = after(bp, UDP_HDRLEN);

    if let Some(packettype) = ndo.packettype {
        return packettype_print(ndo, packettype, cp, length, bp2, (sport, dport));
    }

    udpipaddr_print(ndo, bp2, ports)?;
    if ndo.qflag == 0
        && let Ok(direction) = get_be_u32(cp, 4)
    {
        if dport == NFS_PORT && direction == SUNRPC_CALL {
            nd_print!(ndo, "NFS request xid {} ", get_be_u32(cp, RM_XID)?)?;
            return nfsreq_noaddr_print(ndo, cp, length, bp2);
        }
        if sport == NFS_PORT && direction == SUNRPC_REPLY {
            nd_print!(ndo, "NFS reply xid {} ", get_be_u32(cp, RM_XID)?)?;
            return nfsreply_noaddr_print(ndo, cp, length, bp2);
        }
    }

    // The original checks the checksum of IPv4 only from -vv on. IPv6
    // needs the checksum, so it is checked from -v on, also when it is 0.
    let ip6 = get_u8(bp2, 0)? >> 4 == 6;
    if ndo.vflag != 0 && ndo.big_kflag == 0 && !fragmented && ip6 {
        if ttest_len(cp, 0, length as usize) {
            let len = length + UDP_HDRLEN as u32;
            let sum = nextproto6_cksum(bp2, bp, len, len as usize, IPPROTO_UDP)?;
            let udp_sum = get_be_u16(bp, UH_SUM)?;
            if sum != 0 {
                let shouldbe = in_cksum_shouldbe(udp_sum, sum);
                nd_print!(ndo, "[bad udp cksum 0x{udp_sum:04x} -> 0x{shouldbe:04x}!] ")?;
            } else {
                nd_print!(ndo, "[udp sum ok] ")?;
            }
        }
    } else if ndo.vflag > 1 && ndo.big_kflag == 0 && !fragmented {
        let udp_sum = get_be_u16(bp, UH_SUM)?;
        if udp_sum == 0 {
            nd_print!(ndo, "[no cksum] ")?;
        } else if ttest_len(cp, 0, length as usize) {
            let len = length + UDP_HDRLEN as u32;
            let sum = nextproto4_cksum(bp2, bp, len, len as usize, IPPROTO_UDP)?;
            if sum != 0 {
                let shouldbe = in_cksum_shouldbe(udp_sum, sum);
                nd_print!(ndo, "[bad udp cksum 0x{udp_sum:04x} -> 0x{shouldbe:04x}!] ")?;
            } else {
                nd_print!(ndo, "[udp sum ok] ")?;
            }
        }
    }

    if ndo.qflag != 0 {
        return length_print(ndo, ulen, length, fragmented);
    }
    match port_printer(sport, dport, cp) {
        Some("llap_print") => {
            if ndo.vflag != 0 {
                nd_print!(ndo, "kip ")?;
            }
            llap_print(ndo, cp, length)?;
            Ok(())
        }
        // The port of multicast DNS comes later in the checks.
        Some("domain_print") => {
            let is_mdns = sport != NAMESERVER_PORT && dport != NAMESERVER_PORT;
            domain_print(ndo, cp, length, false, is_mdns)
        }
        Some("bootp_print") => bootp_print(ndo, cp, length),
        Some("dhcp6_print") => dhcp6_print(ndo, cp, length),
        Some("mpls_print") => mpls_print(ndo, cp, length),
        Some("bfd_print") => bfd_print(ndo, cp, length, dport),
        Some("cisco_autorp_print") => cisco_autorp_print(ndo, cp, length),
        Some("isakmp_print") => isakmp_print(ndo, cp, length, bp2),
        Some("isakmp_rfc3948_print") => {
            let ver = u32::from(get_u8(bp2, 0)? >> 4);
            isakmp_rfc3948_print(ndo, cp, length, bp2, ver, fragmented, ttl_hl)
        }
        Some("ntp_print") => ntp_print(ndo, cp, length),
        Some("radius_print") => radius_print(ndo, cp, length),
        Some("krb_print") => krb_print(ndo, cp),
        Some("ldp_print") => ldp_print(ndo, cp, length),
        Some("l2tp_print") => l2tp_print(ndo, cp, length),
        Some("timed_print") => timed_print(ndo, cp),
        Some("tftp_print") => tftp_print(ndo, cp, length),
        Some("lspping_print") => lspping_print(ndo, cp, length),
        Some("babel_print") => babel_print(ndo, cp, length),
        Some("ahcp_print") => ahcp_print(ndo, cp, length),
        Some("hsrp_print") => hsrp_print(ndo, cp, length),
        Some("sip_print") => sip_print(ndo, cp, length),
        Some("lisp_print") => lisp_print(ndo, cp, length),
        Some("ptp_print") => ptp_print(ndo, cp, length),
        Some("rip_print") => rip_print(ndo, cp, length),
        Some("ripng_print") => ripng_print(ndo, cp, length),
        Some("syslog_print") => syslog_print(ndo, cp, length),
        Some("someip_print") => someip_print(ndo, cp, length),
        Some("vxlan_print") => vxlan_print(ndo, cp, length),
        Some("vxlan_gpe_print") => vxlan_gpe_print(ndo, cp, length),
        Some("bcm_li_print") => bcm_li_print(ndo, cp, length),
        Some("wb_print") => wb_print(ndo, cp, length),
        Some("zephyr_print") => zephyr_print(ndo, cp, length),
        Some("lmp_print") => lmp_print(ndo, cp, length),
        Some("sflow_print") => sflow_print(ndo, cp, length),
        Some("hncp_print") => hncp_print(ndo, cp, length),
        #[cfg(feature = "smb")]
        Some("nbt_udp137_print") => crate::print_smb::nbt_udp137_print(ndo, cp, length),
        #[cfg(feature = "smb")]
        Some("nbt_udp138_print") => crate::print_smb::nbt_udp138_print(ndo, cp, length),
        Some("snmp_print") => snmp_print(ndo, cp, length),
        Some("vat_print") => vat_print(ndo, cp, length),
        Some("aodv_print") => aodv_print(ndo, cp, length, get_u8(bp2, 0)? >> 4 == 6),
        Some("lwres_print") => lwres_print(ndo, cp, length),
        Some("geneve_print") => geneve_print(ndo, cp, length),
        Some("vqp_print") => vqp_print(ndo, cp, length),
        Some("rx_print") => rx_print(ndo, cp, length, sport, dport, bp2),
        Some("zep_print") => zep_print(ndo, cp, length),
        Some("lwapp_control_print") => {
            lwapp_control_print(ndo, cp, length, dport == LWAPP_CONTROL_PORT)
        }
        Some("lwapp_data_print") => lwapp_data_print(ndo, cp, length),
        Some("olsr_print") => olsr_print(ndo, cp, length, get_u8(bp2, 0)? >> 4 == 6),
        Some(name) => not_implemented(ndo, name),
        None => length_print(ndo, ulen, length, fragmented),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::in_cksum::in_cksum;
    use crate::ipproto::IPPROTO_ICMP;

    /// An IPv4 header from 10.0.0.1 to 10.0.0.2 with the protocol `proto`,
    /// followed by `udp`.
    fn datagram(proto: u8, udp: &[u8]) -> Vec<u8> {
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        ip.extend_from_slice(udp);
        ip
    }

    /// A UDP header with the ports, the length field and the checksum,
    /// followed by `payload`.
    fn udp(sport: u16, dport: u16, ulen: u16, sum: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = Vec::new();
        for field in [sport, dport, ulen, sum] {
            udp.extend_from_slice(&field.to_be_bytes());
        }
        udp.extend_from_slice(payload);
        udp
    }

    /// The datagram with a correct checksum of UDP.
    fn checked(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let ulen = (UDP_HDRLEN + payload.len()) as u16;
        let mut packet = datagram(IPPROTO_UDP, &udp(sport, dport, ulen, 0, payload));
        let mut pseudo = vec![10, 0, 0, 1, 10, 0, 0, 2, 0, IPPROTO_UDP];
        pseudo.extend_from_slice(&ulen.to_be_bytes());
        let sum = in_cksum(&[&pseudo, &packet[20..]]);
        packet[26..28].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    /// Prints the UDP part of `packet` as `length` bytes with the options.
    fn print(packet: &[u8], length: u32, options: impl Fn(&mut Netdissect)) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            options(&mut ndo);
            udp_print(&mut ndo, &packet[20..], length, packet, false, 64).expect("printed");
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn a_datagram_shows_addresses_ports_and_length() {
        let packet = checked(1000, 2000, b"abcd");
        assert_eq!(
            print(&packet, 12, |_| {}),
            "10.0.0.1.1000 > 10.0.0.2.2000: UDP, length 4"
        );
        assert_eq!(
            print(&packet, 12, |ndo| ndo.qflag = 1),
            "10.0.0.1.1000 > 10.0.0.2.2000: UDP, length 4"
        );
    }

    #[test]
    fn the_checksum_is_checked_from_vv_on() {
        let packet = checked(1000, 2000, b"abcde");
        assert_eq!(
            print(&packet, 13, |ndo| ndo.vflag = 1),
            "10.0.0.1.1000 > 10.0.0.2.2000: UDP, length 5"
        );
        assert_eq!(
            print(&packet, 13, |ndo| ndo.vflag = 2),
            "10.0.0.1.1000 > 10.0.0.2.2000: [udp sum ok] UDP, length 5"
        );
        assert_eq!(
            print(&packet, 13, |ndo| {
                ndo.vflag = 2;
                ndo.big_kflag = 1;
            }),
            "10.0.0.1.1000 > 10.0.0.2.2000: UDP, length 5"
        );

        let mut bad = packet.clone();
        let good = u16::from_be_bytes([bad[26], bad[27]]);
        bad[26..28].copy_from_slice(&0x1234u16.to_be_bytes());
        assert_eq!(
            print(&bad, 13, |ndo| ndo.vflag = 2),
            format!(
                "10.0.0.1.1000 > 10.0.0.2.2000: [bad udp cksum 0x1234 -> 0x{good:04x}!] \
                 UDP, length 5"
            )
        );

        bad[26..28].copy_from_slice(&[0, 0]);
        assert_eq!(
            print(&bad, 13, |ndo| ndo.vflag = 2),
            "10.0.0.1.1000 > 10.0.0.2.2000: [no cksum] UDP, length 5"
        );
    }

    #[test]
    fn a_payload_past_the_data_skips_the_checksum() {
        let packet = checked(1000, 2000, b"abcde");
        assert_eq!(
            print(&packet[..30], 13, |ndo| ndo.vflag = 2),
            "10.0.0.1.1000 > 10.0.0.2.2000: UDP, length 5"
        );
    }

    #[test]
    fn lengths_that_do_not_fit_are_reported() {
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, 20, 0, b"abcd"));
        assert_eq!(
            print(&packet, 12, |_| {}),
            "10.0.0.1.1 > 10.0.0.2.2: UDP, bad length 12 > 4"
        );
        assert_eq!(
            print(&packet, 7, |_| {}),
            "10.0.0.1.1 > 10.0.0.2.2: truncated-udp 7"
        );
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, 7, 0, b""));
        assert_eq!(
            print(&packet, 8, |_| {}),
            "10.0.0.1.1 > 10.0.0.2.2: truncated-udplength 7"
        );
        // A jumbogram takes the length of the IP payload.
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, 0, 0, b""));
        assert_eq!(
            print(&packet, 70000, |_| {}),
            "10.0.0.1.1 > 10.0.0.2.2: UDP, length 69992"
        );
    }

    #[test]
    fn a_cut_header_is_truncated() {
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, 12, 0, b"abcd"));
        assert_eq!(
            print(&packet[..23], 12, |_| {}),
            "10.0.0.1 > 10.0.0.2:  [|udp]"
        );
        assert_eq!(
            print(&packet[..25], 12, |_| {}),
            "10.0.0.1.1 > 10.0.0.2.2:  [|udp]"
        );
        assert_eq!(
            print(&packet[..27], 12, |_| {}),
            "10.0.0.1.1 > 10.0.0.2.2:  [|udp]"
        );
    }

    #[test]
    fn udp_inside_another_protocol_shows_only_ports() {
        // ICMP quotes the datagram it reports on.
        let packet = datagram(IPPROTO_ICMP, &udp(1, 2, 12, 0, b"abcd"));
        assert_eq!(print(&packet, 12, |_| {}), "1 > 2: UDP, length 4");
    }

    #[test]
    fn ports_choose_the_printer() {
        let name = |sport, dport, payload: &[u8]| {
            let ulen = (UDP_HDRLEN + payload.len()) as u16;
            let packet = datagram(IPPROTO_UDP, &udp(sport, dport, ulen, 0, payload));
            print(&packet, 8 + payload.len() as u32, |_| {})
        };
        // domain [length 0 < 12] (invalid), as in dns_udp.out for short data.
        assert!(name(53, 9, b"").ends_with(": domain [length 0 < 12] (invalid)"));
        assert!(name(9, 5353, b"").ends_with(": domain [length 0 < 12] (invalid)"));
        assert!(name(7005, 9, b"").ends_with(":  [|rx] (0)"));
        assert!(name(3456, 9, b"").starts_with("10.0.0.1.3456 > 10.0.0.2.9: UDP"));
        assert!(name(9, 3456, b"").ends_with(": udp/va/vat, length 0 < 2"));
        assert!(name(49152, 9, b"").ends_with(" (length 0 < 4) (invalid)"));
        assert!(name(9, 49152, b"").contains("UDP"));
        assert!(name(200, 9, &[0, 0, 2]).ends_with(" [|ddp 0]"));
        assert!(name(200, 9, &[0, 0, 3]).contains("UDP"));
        assert!(name(199, 9, &[0, 0, 2]).contains("UDP"));
    }

    #[test]
    fn appletalk_says_kip_with_v() {
        let packet = datagram(IPPROTO_UDP, &udp(16639, 9, 11, 0, &[0, 0, 2]));
        assert_eq!(
            print(&packet, 11, |ndo| ndo.vflag = 1),
            "10.0.0.1.16639 > 10.0.0.2.9: kip  [|ddp 0]"
        );
    }

    #[test]
    fn nfs_calls_and_replies_show_their_xid() {
        let call = [0, 0, 0, 7, 0, 0, 0, 0];
        let packet = datagram(IPPROTO_UDP, &udp(900, 2049, 16, 0, &call));
        assert_eq!(
            print(&packet, 16, |_| {}),
            "10.0.0.1.900 > 10.0.0.2.2049: NFS request xid 7 8 [|nfs]"
        );
        let reply = [0, 0, 0, 7, 0, 0, 0, 1];
        let packet = datagram(IPPROTO_UDP, &udp(2049, 900, 16, 0, &reply));
        assert!(print(&packet, 16, |_| {}).ends_with("NFS reply xid 7  [|nfs]"));
        // A reply to the port of NFS is no NFS request.
        let packet = datagram(IPPROTO_UDP, &udp(900, 2049, 16, 0, &reply));
        assert_eq!(
            print(&packet, 16, |_| {}),
            "10.0.0.1.900 > 10.0.0.2.2049: UDP, length 8"
        );
    }

    #[test]
    fn a_forced_type_chooses_the_printer() {
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, 16, 0, &[0, 0, 0, 7, 0, 0, 0, 0]));
        assert_eq!(
            print(&packet, 16, |ndo| ndo.packettype = Some(PacketType::Tftp)),
            "10.0.0.1.1 > 10.0.0.2.2: TFTP, length 8, tftp-#0"
        );
        let call: Vec<u8> = [0x1234, 0, 2, 100_000, 2, 3, 0, 0]
            .iter()
            .flat_map(|w: &u32| w.to_be_bytes())
            .collect();
        let rpc = datagram(IPPROTO_UDP, &udp(1, 2, 40, 0, &call));
        assert_eq!(
            print(&rpc, 40, |ndo| ndo.packettype = Some(PacketType::Rpc)),
            "10.0.0.1.0x1234 > 10.0.0.2.0x6f: 32 getport 100000.2"
        );
        assert_eq!(
            print(&packet, 16, |ndo| ndo.packettype = Some(PacketType::Carp)),
            ""
        );
        let empty = datagram(IPPROTO_UDP, &udp(1, 2, 8, 0, b""));
        assert_eq!(
            print(&empty, 8, |ndo| ndo.packettype = Some(PacketType::Rtcp)),
            "10.0.0.1.1 > 10.0.0.2.2: "
        );
    }

    /// Prints `payload` from port 1 to port 2 with the forced type `pt`.
    fn forced(payload: &[u8], pt: PacketType, vflag: u32) -> String {
        let ulen = (UDP_HDRLEN + payload.len()) as u16;
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, ulen, 0, payload));
        let out = print(&packet, u32::from(ulen), |ndo| {
            ndo.packettype = Some(pt);
            ndo.vflag = vflag;
        });
        out.strip_prefix("10.0.0.1.1 > 10.0.0.2.2: ")
            .expect("addresses")
            .to_owned()
    }

    #[test]
    fn vat_tells_vt_from_vat() {
        assert_eq!(forced(b"x", PacketType::Vat, 0), "udp/va/vat, length 1 < 2");
        // 0x1005 has a bit of 0xf060, so it is vt with 5 and 4.
        assert_eq!(forced(&[0x10, 0x05], PacketType::Vat, 0), "udp/vt 2 5 / 4");
        assert_eq!(
            forced(&[0, 1, 2], PacketType::Vat, 0),
            "udp/vat, length 3 < 8"
        );
        let vat = [0x05, 0x83, 0x00, 0x07, 0, 0, 0, 9, 0xaa];
        assert_eq!(forced(&vat, PacketType::Vat, 0), "udp/vat 1 c7 9* f3 s5");
        let plain = [0, 0, 0, 7, 0, 0, 0, 9];
        assert_eq!(forced(&plain, PacketType::Vat, 0), "udp/vat 0 c7 9");
    }

    #[test]
    fn rtp_prints_both_versions() {
        // rtp-seg-fault-2.out and rtp-seg-fault-1.out.
        assert_eq!(forced(&[0; 4], PacketType::Rtp, 1), "udp/rtp, length 4 < 8");
        let short = [0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(forced(&short, PacketType::Rtp, 1), "udp/rtp, length 9 < 12");
        let v2 = [0x80, 0x9f, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0x12, 0x34, 0, 0];
        assert_eq!(forced(&v2, PacketType::Rtp, 0), "udp/rtp 4 c31 * 5 6");
        assert_eq!(
            forced(&v2, PacketType::Rtp, 1),
            "udp/rtp 4 c31 * 5 6 7 0x1234"
        );
        // An extension of two words that fit and then the H.261 header.
        let mut ext = vec![0x90, 0x1f, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 1];
        ext.extend_from_slice(&[0; 4]);
        ext.extend_from_slice(&[0xab, 0xcd, 0, 0]);
        assert_eq!(
            forced(&ext, PacketType::Rtp, 1),
            "udp/rtp 12 c31 + 5 6 7 0xabcd"
        );
        let mut bad = ext.clone();
        bad[15] = 3;
        assert!(forced(&bad, PacketType::Rtp, 1).ends_with(" 7 !ext"));
        // Version 1 with a last option of one word.
        let v1 = [0x40, 0x80, 0, 5, 0, 0, 0, 6, 0x80, 1, 0, 0];
        assert_eq!(forced(&v1, PacketType::Rtp, 0), "udp/rtpv1 4 c0 + 5 6");
        assert_eq!(
            forced(&v1, PacketType::Rtp, 1),
            "udp/rtpv1 4 c0 + 5 6 2147549184"
        );
        let mut opt = v1;
        opt[9] = 2;
        assert!(forced(&opt, PacketType::Rtp, 1).ends_with(" !opt"));
        // The 32 bits of the time stamp are missing, and the end of the
        // capture stops the printer.
        let cut = [0x80, 0, 0, 5, 0, 0, 0, 6];
        let packet = datagram(IPPROTO_UDP, &udp(1, 2, 20, 0, &cut));
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = 1;
            ndo.packettype = Some(PacketType::Rtp);
            let result = udp_print(&mut ndo, &packet[20..], 20, &packet, false, 64);
            assert!(result.is_err());
            assert_eq!(ndo.protocol, "rtp");
        }
        let out = String::from_utf8(out).expect("text");
        assert!(out.ends_with("udp/rtp 0 c0  5 6"), "{out}");
    }

    #[test]
    fn rtcp_prints_each_report() {
        let mut sr = vec![0x81, 200, 0, 12, 0, 0, 0, 3];
        // 5.5 as the NTP time, then the media time, packets and bytes.
        sr.extend_from_slice(&[
            0, 0, 0, 5, 0x80, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0, 10,
        ]);
        // One receiver report, 0.125 and 1.5 seconds, the first with a tie.
        sr.extend_from_slice(&[0, 0, 0, 4, 0xff, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
        sr.extend_from_slice(&[0, 0, 0x20, 0, 0, 1, 0x80, 0]);
        assert_eq!(
            forced(&sr, PacketType::Rtcp, 0),
            " sr @5.50 8 9p 10b 2l 3s 4j @0.12+1.50"
        );
        assert_eq!(
            forced(&sr, PacketType::Rtcp, 1),
            " sr 3 @5.50 8 9p 10b 4 2l 3s 4j @0.12+1.50"
        );
        // A wrong length, then two more reports and a cut header.
        let mut more = vec![0x80, 201, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0];
        more.extend_from_slice(&[0x80, 202, 0, 1, 0, 0, 0, 4]);
        more.extend_from_slice(&[0x80, 203, 0, 1, 0, 0, 0, 5]);
        more.extend_from_slice(&[0x80, 7, 0, 1, 0, 0, 0, 6, 0, 0]);
        assert_eq!(
            forced(&more, PacketType::Rtcp, 1),
            " rr [12] 3 sdes 8 4 bye 8 5 type-0x7 8 [|rtcp]"
        );
        // Two receiver reports. rtcp_print prints the first block twice,
        // so a cut second block is never read.
        let mut two = vec![0x82, 201, 0, 13, 0, 0, 0, 3];
        for (n, lsr, dlsr) in [
            (1u8, [0, 0, 32, 0], [0, 1, 128, 0]),
            (2, [0, 0, 64, 0], [0, 3, 0, 0]),
        ] {
            two.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, n + 1, 0, 0, 0, n + 2, 0, 0, 0, n + 3]);
            two.extend_from_slice(&lsr);
            two.extend_from_slice(&dlsr);
        }
        assert_eq!(
            forced(&two, PacketType::Rtcp, 0),
            " rr c2 2l 3s 4j @0.12+1.50 2l 3s 4j @0.12+1.50"
        );
        let mut cut = vec![0x82, 201, 0, 12, 0, 0, 0, 3];
        cut.extend_from_slice(&[0; 24]);
        cut.extend_from_slice(&[0; 4]);
        assert_eq!(
            forced(&cut, PacketType::Rtcp, 0),
            " rr [52] c2 0l 0s 0j @0.00+0.00 0l 0s 0j @0.00+0.00"
        );
        // Without a full first block the loop stops at once.
        assert_eq!(
            forced(&cut[..20], PacketType::Rtcp, 0),
            " rr [52] c2 [|rtcp]"
        );
    }

    #[test]
    fn appletalk_ranges_match_the_macro() {
        // appletalk.h compares (p - base) as unsigned with 128.
        for port in 0..=u16::MAX {
            let c = [16512u16, 200, 768]
                .iter()
                .any(|&base| u32::from(port).wrapping_sub(u32::from(base)) < 128);
            assert_eq!(atalk_port(port), c, "port {port}");
        }
    }
}
