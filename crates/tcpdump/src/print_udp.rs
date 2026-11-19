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
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::in_cksum::in_cksum_shouldbe;
use crate::ipproto::IPPROTO_UDP;
use crate::netdissect::{Netdissect, PacketType, PrintResult, nd_print};
use crate::nfs::NFS_PORT;
use crate::print::not_implemented;
use crate::print_ahcp::ahcp_print;
use crate::print_atalk::llap_print;
use crate::print_babel::babel_print;
use crate::print_bcm_li::bcm_li_print;
use crate::print_bfd::bfd_print;
use crate::print_bootp::bootp_print;
use crate::print_dhcp6::dhcp6_print;
use crate::print_domain::domain_print;
use crate::print_hsrp::hsrp_print;
use crate::print_ip::{IP_DST, IP_SRC, nextproto4_cksum};
use crate::print_ip6::{IP6_DST, IP6_SRC, ip_next_proto, nextproto6_cksum};
use crate::print_isakmp::{isakmp_print, isakmp_rfc3948_print};
use crate::print_ldp::ldp_print;
use crate::print_lisp::lisp_print;
use crate::print_lspping::lspping_print;
use crate::print_mpls::mpls_print;
use crate::print_nfs::{nfsreply_noaddr_print, nfsreply_print, nfsreq_noaddr_print};
use crate::print_ntp::ntp_print;
use crate::print_pgm::pgm_print;
use crate::print_pim::cisco_autorp_print;
use crate::print_ptp::ptp_print;
use crate::print_radius::radius_print;
use crate::print_rip::rip_print;
use crate::print_sip::sip_print;
use crate::print_someip::someip_print;
use crate::print_syslog::syslog_print;
use crate::print_tftp::tftp_print;
use crate::print_timed::timed_print;
use crate::print_vxlan_gpe::vxlan_gpe_print;
use crate::print_wb::wb_print;
use crate::rpc_msg::{RM_DIRECTION, RM_XID, SUNRPC_CALL, SUNRPC_REPLY};
use crate::udp::*;
use crate::util_print::nd_print_trunc;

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
    let name = match packettype {
        PacketType::Rpc => {
            // An RPC message prints its own addresses.
            if get_be_u32(cp, RM_DIRECTION)? == SUNRPC_CALL {
                return not_implemented(ndo, "sunrpc_print");
            }
            return nfsreply_print(ndo, cp, length, ip);
        }
        PacketType::Vat => "vat_print",
        PacketType::Wb => "wb_print",
        PacketType::Rtp => "rtp_print",
        PacketType::Rtcp => "rtcp_print",
        PacketType::Snmp => "snmp_print",
        PacketType::Cnfp => "cnfp_print",
        PacketType::Tftp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            return tftp_print(ndo, cp, length);
        }
        PacketType::Aodv => "aodv_print",
        PacketType::Radius => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            return radius_print(ndo, cp, length);
        }
        PacketType::Vxlan => "vxlan_print",
        PacketType::Pgm | PacketType::PgmZmtp1 => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            return pgm_print(ndo, cp, length, ip);
        }
        PacketType::Lmp => "lmp_print",
        PacketType::Ptp => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            return ptp_print(ndo, cp, length);
        }
        PacketType::Someip => "someip_print",
        PacketType::Domain => {
            udpipaddr_print(ndo, ip, Some(ports))?;
            return domain_print(ndo, cp, length, false, false);
        }
        PacketType::Carp | PacketType::Zmtp1 | PacketType::Resp => return Ok(()),
    };
    udpipaddr_print(ndo, ip, Some(ports))?;
    if packettype == PacketType::Wb {
        return wb_print(ndo, cp, length);
    }
    // RTCP reports follow each other up to the end of the data.
    if packettype == PacketType::Rtcp && cp.is_empty() {
        return Ok(());
    }
    not_implemented(ndo, name)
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
    } else if is(SNMP_PORT) || is(SNMPTRAP_PORT) {
        // The NetBIOS ports come before SNMP in a build with SMB.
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
    _ttl_hl: u8,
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
        if tcheck_len(cp, 0, length as usize).is_ok() {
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
        } else if tcheck_len(cp, 0, length as usize).is_ok() {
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
        Some("isakmp_rfc3948_print") => isakmp_rfc3948_print(ndo, cp, length, bp2),
        Some("ntp_print") => ntp_print(ndo, cp, length),
        Some("radius_print") => radius_print(ndo, cp, length),
        Some("ldp_print") => ldp_print(ndo, cp, length),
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
        Some("syslog_print") => syslog_print(ndo, cp, length),
        Some("someip_print") => someip_print(ndo, cp, length),
        Some("vxlan_gpe_print") => vxlan_gpe_print(ndo, cp, length),
        Some("bcm_li_print") => bcm_li_print(ndo, cp, length),
        Some("wb_print") => wb_print(ndo, cp, length),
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
        assert!(name(7005, 9, b"").ends_with("** Not implemented: rx_print"));
        assert!(name(3456, 9, b"").starts_with("10.0.0.1.3456 > 10.0.0.2.9: UDP"));
        assert!(name(9, 3456, b"").ends_with("** Not implemented: vat_print"));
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
        assert_eq!(
            print(&packet, 16, |ndo| ndo.packettype = Some(PacketType::Rpc)),
            "** Not implemented: sunrpc_print"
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
