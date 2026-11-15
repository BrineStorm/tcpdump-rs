// Copyright (c) 1982, 1986, 1993
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//	This product includes software developed by the University of
//	California, Berkeley and its contributors.
// 4. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
//	@(#)udp.h	8.1 (Berkeley) 6/10/93
//
// Udp protocol header.
// Per RFC 768, September, 1981.

//! The UDP header and the well-known ports, after udp.h.

/// The length of the UDP header.
pub const UDP_HDRLEN: usize = 8;
/// The offsets of the header fields.
pub const UH_SPORT: usize = 0;
pub const UH_DPORT: usize = 2;
pub const UH_ULEN: usize = 4;
pub const UH_SUM: usize = 6;

// The constants below come from maint/udp_ports.py.
pub const NAMESERVER_PORT: u16 = 53;
pub const BOOTPS_PORT: u16 = 67;
pub const BOOTPC_PORT: u16 = 68;
pub const TFTP_PORT: u16 = 69;
pub const KERBEROS_PORT: u16 = 88;
pub const SUNRPC_PORT: u16 = 111;
pub const NTP_PORT: u16 = 123;
pub const NETBIOS_NS_PORT: u16 = 137;
pub const NETBIOS_DGRAM_PORT: u16 = 138;
pub const SNMP_PORT: u16 = 161;
pub const SNMPTRAP_PORT: u16 = 162;
pub const PTP_EVENT_PORT: u16 = 319;
pub const PTP_GENERAL_PORT: u16 = 320;
pub const CISCO_AUTORP_PORT: u16 = 496;
pub const ISAKMP_PORT: u16 = 500;
pub const SYSLOG_PORT: u16 = 514;
pub const RIP_PORT: u16 = 520;
pub const RIPNG_PORT: u16 = 521;
pub const TIMED_PORT: u16 = 525;
pub const DHCP6_SERV_PORT: u16 = 546;
pub const DHCP6_CLI_PORT: u16 = 547;
pub const LDP_PORT: u16 = 646;
pub const AODV_PORT: u16 = 654;
pub const OLSR_PORT: u16 = 698;
pub const LMP_PORT: u16 = 701;
pub const KERBEROS_SEC_PORT: u16 = 750;
pub const LWRES_PORT: u16 = 921;
pub const VQP_PORT: u16 = 1589;
pub const RADIUS_PORT: u16 = 1645;
pub const RADIUS_ACCOUNTING_PORT: u16 = 1646;
pub const RADIUS_CISCO_COA_PORT: u16 = 1700;
pub const L2TP_PORT: u16 = 1701;
pub const RADIUS_NEW_PORT: u16 = 1812;
pub const RADIUS_NEW_ACCOUNTING_PORT: u16 = 1813;
pub const HSRP_PORT: u16 = 1985;
pub const ZEPHYR_SRV_PORT: u16 = 2103;
pub const ZEPHYR_CLT_PORT: u16 = 2104;
pub const VAT_PORT: u16 = 3456;
pub const MPLS_LSP_PING_PORT: u16 = 3503;
pub const BFD_CONTROL_PORT: u16 = 3784;
pub const BFD_ECHO_PORT: u16 = 3785;
pub const RADIUS_COA_PORT: u16 = 3799;
pub const LISP_CONTROL_PORT: u16 = 4342;
pub const ISAKMP_PORT_NATT: u16 = 4500;
pub const WB_PORT: u16 = 4567;
pub const BFD_MULTIHOP_PORT: u16 = 4784;
pub const VXLAN_PORT: u16 = 4789;
pub const VXLAN_GPE_PORT: u16 = 4790;
pub const SIP_PORT: u16 = 5060;
pub const MULTICASTDNS_PORT: u16 = 5353;
pub const AHCP_PORT: u16 = 5359;
pub const GENEVE_PORT: u16 = 6081;
pub const SFLOW_PORT: u16 = 6343;
pub const MPLS_PORT: u16 = 6635;
pub const BABEL_PORT: u16 = 6696;
pub const BABEL_PORT_OLD: u16 = 6697;
pub const BFD_LAG_PORT: u16 = 6784;
pub const RX_PORT_LOW: u16 = 7000;
pub const RX_PORT_HIGH: u16 = 7009;
pub const ISAKMP_PORT_USER1: u16 = 7500;
pub const HNCP_PORT: u16 = 8231;
pub const VXLAN_LINUX_PORT: u16 = 8472;
pub const ISAKMP_PORT_USER2: u16 = 8500;
pub const LWAPP_DATA_PORT: u16 = 12222;
pub const LWAPP_CONTROL_PORT: u16 = 12223;
pub const ZEP_PORT: u16 = 17754;
pub const SOMEIP_PORT: u16 = 30490;
pub const BCM_LI_PORT: u16 = 49152;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    /// The `pub const ...: u16` lines of this file as name and value.
    fn rust_constants(source: &str) -> BTreeMap<&str, u32> {
        source
            .lines()
            .filter_map(|line| {
                let (name, value) = line.strip_prefix("pub const ")?.split_once(": u16 = ")?;
                Some((name, value.strip_suffix(';')?.parse().expect("a number")))
            })
            .collect()
    }

    /// The `#define ..._PORT...` lines of udp.h as name and value.
    fn c_constants(header: &str) -> BTreeMap<&str, u32> {
        header
            .lines()
            .filter_map(|line| {
                let mut words = line.strip_prefix("#define")?.split_whitespace();
                let name = words.next().filter(|n| n.contains("_PORT"))?;
                Some((name, words.next()?.parse().expect("a number")))
            })
            .collect()
    }

    #[test]
    fn ports_match_the_header_of_the_original() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/udp.h");
        let header = fs::read_to_string(path).expect("udp.h");
        let expected = c_constants(&header);
        assert_eq!(expected.len(), 68);
        assert_eq!(rust_constants(include_str!("udp.rs")), expected);
    }
}
