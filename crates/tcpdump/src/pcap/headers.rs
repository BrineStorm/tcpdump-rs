//! Values from the small headers of libpcap that the code generator reads,
//! such as ethertype.h, llc.h and ppp.h. A test compares each value with
//! its header.

/// ethertype.h
pub(super) const ETHERTYPE_IP: u32 = 0x0800;
pub(super) const ETHERTYPE_ARP: u32 = 0x0806;
pub(super) const ETHERTYPE_NS: u32 = 0x0600;
pub(super) const ETHERTYPE_MOPDL: u32 = 0x6001;
pub(super) const ETHERTYPE_MOPRC: u32 = 0x6002;
pub(super) const ETHERTYPE_DN: u32 = 0x6003;
pub(super) const ETHERTYPE_LAT: u32 = 0x6004;
pub(super) const ETHERTYPE_SCA: u32 = 0x6007;
pub(super) const ETHERTYPE_REVARP: u32 = 0x8035;
pub(super) const ETHERTYPE_ATALK: u32 = 0x809b;
pub(super) const ETHERTYPE_AARP: u32 = 0x80f3;
pub(super) const ETHERTYPE_IPX: u32 = 0x8137;
pub(super) const ETHERTYPE_IPV6: u32 = 0x86dd;
pub(super) const ETHERTYPE_LOOPBACK: u32 = 0x9000;
pub(super) const ETHERTYPE_LLDP: u32 = 0x88cc;
pub(super) const ETHERTYPE_SLOW: u32 = 0x8809;
pub(super) const ETHERTYPE_MPLS: u32 = 0x8847;
pub(super) const ETHERTYPE_TEB: u32 = 0x6558;
pub(super) const ETHERTYPE_8021Q: u32 = 0x8100;
pub(super) const ETHERTYPE_8021AD: u32 = 0x88a8;
pub(super) const ETHERTYPE_8021QINQ: u32 = 0x9100;
pub(super) const ETHERTYPE_PPPOED: u32 = 0x8863;
pub(super) const ETHERTYPE_PPPOES: u32 = 0x8864;

/// llc.h
pub(super) const LLCSAP_IP: u32 = 0x06;
pub(super) const LLCSAP_8021D: u32 = 0x42;
pub(super) const LLCSAP_SNAP: u32 = 0xaa;
pub(super) const LLCSAP_IPX: u32 = 0xe0;
pub(super) const LLCSAP_NETBEUI: u32 = 0xf0;
pub(super) const LLCSAP_ISONS: u32 = 0xfe;
pub(super) const LLC_S_FMT: u32 = 1;
pub(super) const LLC_U_FMT: u32 = 3;
pub(super) const LLC_S_CMD_MASK: u32 = 0x0f;
pub(super) const LLC_U_CMD_MASK: u32 = 0xef;

/// ppp.h
pub(super) const PPP_IP: u32 = 0x0021;
pub(super) const PPP_OSI: u32 = 0x0023;
pub(super) const PPP_NS: u32 = 0x0025;
pub(super) const PPP_DECNET: u32 = 0x0027;
pub(super) const PPP_APPLE: u32 = 0x0029;
pub(super) const PPP_IPX: u32 = 0x002b;
pub(super) const PPP_VJC: u32 = 0x002d;
pub(super) const PPP_VJNC: u32 = 0x002f;
pub(super) const PPP_BRPDU: u32 = 0x0031;
pub(super) const PPP_IPV6: u32 = 0x0057;
pub(super) const PPP_MPLS_UCAST: u32 = 0x0281;

/// arcnet.h
pub(super) const ARCTYPE_IP_OLD: u32 = 240;
pub(super) const ARCTYPE_ARP_OLD: u32 = 241;
pub(super) const ARCTYPE_IP: u32 = 212;
pub(super) const ARCTYPE_ARP: u32 = 213;
pub(super) const ARCTYPE_REVARP: u32 = 214;
pub(super) const ARCTYPE_ATALK: u32 = 221;
pub(super) const ARCTYPE_INET6: u32 = 0xc4;

/// nlpid.h
pub(super) const ISO8473_CLNP: u32 = 0x81;
pub(super) const ISO9542_ESIS: u32 = 0x82;
pub(super) const ISO10589_ISIS: u32 = 0x83;
pub(super) const ISIS_L1_LAN_IIH: u32 = 15;
pub(super) const ISIS_L2_LAN_IIH: u32 = 16;
pub(super) const ISIS_PTP_IIH: u32 = 17;
pub(super) const ISIS_L1_LSP: u32 = 18;
pub(super) const ISIS_L2_LSP: u32 = 20;
pub(super) const ISIS_L1_CSNP: u32 = 24;
pub(super) const ISIS_L2_CSNP: u32 = 25;
pub(super) const ISIS_L1_PSNP: u32 = 26;
pub(super) const ISIS_L2_PSNP: u32 = 27;
pub(super) const ISIS_PDU_TYPE_MAX: u32 = 0x1f;

/// sunatmpos.h
pub(super) const SUNATM_PKT_BEGIN_POS: u32 = 4;
pub(super) const PT_LANE: u32 = 0x01;
pub(super) const PT_LLC: u32 = 0x02;

/// atmuni31.h
pub(super) const MSG_TYPE_POS: u32 = 5;
pub(super) const CALL_PROCEED: u32 = 0x02;
pub(super) const CONNECT: u32 = 0x07;
pub(super) const CONNECT_ACK: u32 = 0x0f;
pub(super) const SETUP: u32 = 0x05;
pub(super) const RELEASE: u32 = 0x4d;
pub(super) const RELEASE_DONE: u32 = 0x5a;

/// pcap/ipnet.h
pub(super) const IPH_AF_INET: u32 = 2;
pub(super) const IPH_AF_INET6: u32 = 26;

/// pcap/sll.h
pub(super) const LINUX_SLL_P_802_3: u32 = 0x0001;
pub(super) const LINUX_SLL_P_802_2: u32 = 0x0004;

/// gencode.c
pub(super) const ETHERMTU: u32 = 1500;
pub(super) const GENEVE_PORT: u32 = 6081;
pub(super) const VXLAN_PORT: u32 = 4789;
pub(super) const IPPROTO_IGRP: u32 = 9;
pub(super) const IPPROTO_HOPOPTS: u32 = 0;
pub(super) const IPPROTO_ROUTING: u32 = 43;
pub(super) const IPPROTO_FRAGMENT: u32 = 44;
pub(super) const IPPROTO_NONE: u32 = 59;
pub(super) const IPPROTO_DSTOPTS: u32 = 60;
pub(super) const IPPROTO_ESP: u32 = 50;
pub(super) const IPPROTO_AH: u32 = 51;
pub(super) const IPPROTO_ICMPV6: u32 = 58;
pub(super) const IPPROTO_PIM: u32 = 103;
pub(super) const IPPROTO_VRRP: u32 = 112;
pub(super) const IPPROTO_CARP: u32 = 112;
pub(super) const IPPROTO_SCTP: u32 = 132;

/// The protocol numbers that gencode.c takes from the system headers. They
/// are the numbers of IANA.
pub(super) const IPPROTO_ICMP: u32 = 1;
pub(super) const IPPROTO_IGMP: u32 = 2;
pub(super) const IPPROTO_TCP: u32 = 6;
pub(super) const IPPROTO_UDP: u32 = 17;

/// AF_INET of every system but Haiku. The headers of libpcap don't
/// define it.
pub(super) const AF_INET: u32 = 2;

/// The values of AF_INET6 in a savefile of DLT_NULL, DLT_LOOP or DLT_ENC.
/// gencode.c checks them all, because the systems differ.
pub(super) const BSD_AFNUM_INET6_BSD: u32 = 24;
pub(super) const BSD_AFNUM_INET6_FREEBSD: u32 = 28;
pub(super) const BSD_AFNUM_INET6_DARWIN: u32 = 30;

/// The offset of `af` in `struct pfloghdr`, pflog.h. The field `length`
/// of one byte comes before it.
pub(super) const PFLOGHDR_AF: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::gencode::defines_in;

    #[test]
    fn values_match_the_headers_of_libpcap() {
        let groups: &[(&str, &[(&str, u32)])] = &[
            (
                "ethertype.h",
                &[
                    ("ETHERTYPE_IP", ETHERTYPE_IP),
                    ("ETHERTYPE_ARP", ETHERTYPE_ARP),
                    ("ETHERTYPE_NS", ETHERTYPE_NS),
                    ("ETHERTYPE_MOPDL", ETHERTYPE_MOPDL),
                    ("ETHERTYPE_MOPRC", ETHERTYPE_MOPRC),
                    ("ETHERTYPE_DN", ETHERTYPE_DN),
                    ("ETHERTYPE_LAT", ETHERTYPE_LAT),
                    ("ETHERTYPE_SCA", ETHERTYPE_SCA),
                    ("ETHERTYPE_REVARP", ETHERTYPE_REVARP),
                    ("ETHERTYPE_ATALK", ETHERTYPE_ATALK),
                    ("ETHERTYPE_AARP", ETHERTYPE_AARP),
                    ("ETHERTYPE_IPX", ETHERTYPE_IPX),
                    ("ETHERTYPE_IPV6", ETHERTYPE_IPV6),
                    ("ETHERTYPE_LOOPBACK", ETHERTYPE_LOOPBACK),
                    ("ETHERTYPE_MPLS", ETHERTYPE_MPLS),
                    ("ETHERTYPE_TEB", ETHERTYPE_TEB),
                    ("ETHERTYPE_8021Q", ETHERTYPE_8021Q),
                    ("ETHERTYPE_8021AD", ETHERTYPE_8021AD),
                    ("ETHERTYPE_8021QINQ", ETHERTYPE_8021QINQ),
                    ("ETHERTYPE_PPPOED", ETHERTYPE_PPPOED),
                    ("ETHERTYPE_PPPOES", ETHERTYPE_PPPOES),
                ],
            ),
            (
                "llc.h",
                &[
                    ("LLCSAP_IP", LLCSAP_IP),
                    ("LLCSAP_8021D", LLCSAP_8021D),
                    ("LLCSAP_SNAP", LLCSAP_SNAP),
                    ("LLCSAP_IPX", LLCSAP_IPX),
                    ("LLCSAP_NETBEUI", LLCSAP_NETBEUI),
                    ("LLCSAP_ISONS", LLCSAP_ISONS),
                    ("LLC_S_FMT", LLC_S_FMT),
                    ("LLC_U_FMT", LLC_U_FMT),
                    ("LLC_S_CMD_MASK", LLC_S_CMD_MASK),
                    ("LLC_U_CMD_MASK", LLC_U_CMD_MASK),
                ],
            ),
            (
                "ppp.h",
                &[
                    ("PPP_IP", PPP_IP),
                    ("PPP_OSI", PPP_OSI),
                    ("PPP_NS", PPP_NS),
                    ("PPP_DECNET", PPP_DECNET),
                    ("PPP_APPLE", PPP_APPLE),
                    ("PPP_IPX", PPP_IPX),
                    ("PPP_VJC", PPP_VJC),
                    ("PPP_VJNC", PPP_VJNC),
                    ("PPP_BRPDU", PPP_BRPDU),
                    ("PPP_IPV6", PPP_IPV6),
                    ("PPP_MPLS_UCAST", PPP_MPLS_UCAST),
                ],
            ),
            (
                "gencode.c",
                &[
                    ("ARCTYPE_IP_OLD", ARCTYPE_IP_OLD),
                    ("ARCTYPE_ARP_OLD", ARCTYPE_ARP_OLD),
                    ("ARCTYPE_IP", ARCTYPE_IP),
                    ("ARCTYPE_ARP", ARCTYPE_ARP),
                    ("ARCTYPE_REVARP", ARCTYPE_REVARP),
                    ("ARCTYPE_ATALK", ARCTYPE_ATALK),
                    ("ARCTYPE_INET6", ARCTYPE_INET6),
                ],
            ),
            (
                "gencode.c",
                &[
                    ("ISO8473_CLNP", ISO8473_CLNP),
                    ("ISO9542_ESIS", ISO9542_ESIS),
                    ("ISO10589_ISIS", ISO10589_ISIS),
                    ("ISIS_L1_LAN_IIH", ISIS_L1_LAN_IIH),
                    ("ISIS_L2_LAN_IIH", ISIS_L2_LAN_IIH),
                    ("ISIS_PTP_IIH", ISIS_PTP_IIH),
                    ("ISIS_L1_LSP", ISIS_L1_LSP),
                    ("ISIS_L2_LSP", ISIS_L2_LSP),
                    ("ISIS_L1_CSNP", ISIS_L1_CSNP),
                    ("ISIS_L2_CSNP", ISIS_L2_CSNP),
                    ("ISIS_L1_PSNP", ISIS_L1_PSNP),
                    ("ISIS_L2_PSNP", ISIS_L2_PSNP),
                    ("ISIS_PDU_TYPE_MAX", ISIS_PDU_TYPE_MAX),
                ],
            ),
            (
                "gencode.c",
                &[
                    ("SUNATM_PKT_BEGIN_POS", SUNATM_PKT_BEGIN_POS),
                    ("PT_LANE", PT_LANE),
                    ("PT_LLC", PT_LLC),
                ],
            ),
            (
                "gencode.c",
                &[
                    ("MSG_TYPE_POS", MSG_TYPE_POS),
                    ("CALL_PROCEED", CALL_PROCEED),
                    ("CONNECT", CONNECT),
                    ("CONNECT_ACK", CONNECT_ACK),
                    ("SETUP", SETUP),
                    ("RELEASE", RELEASE),
                    ("RELEASE_DONE", RELEASE_DONE),
                ],
            ),
            (
                "pcap/ipnet.h",
                &[("IPH_AF_INET", IPH_AF_INET), ("IPH_AF_INET6", IPH_AF_INET6)],
            ),
            (
                "pcap/sll.h",
                &[
                    ("LINUX_SLL_P_802_3", LINUX_SLL_P_802_3),
                    ("LINUX_SLL_P_802_2", LINUX_SLL_P_802_2),
                ],
            ),
            (
                "gencode.c",
                &[
                    ("ETHERMTU", ETHERMTU),
                    ("GENEVE_PORT", GENEVE_PORT),
                    ("VXLAN_PORT", VXLAN_PORT),
                    ("BSD_AFNUM_INET6_BSD", BSD_AFNUM_INET6_BSD),
                    ("BSD_AFNUM_INET6_FREEBSD", BSD_AFNUM_INET6_FREEBSD),
                    ("BSD_AFNUM_INET6_DARWIN", BSD_AFNUM_INET6_DARWIN),
                    ("IPPROTO_IGRP", IPPROTO_IGRP),
                    ("IPPROTO_HOPOPTS", IPPROTO_HOPOPTS),
                    ("IPPROTO_ROUTING", IPPROTO_ROUTING),
                    ("IPPROTO_FRAGMENT", IPPROTO_FRAGMENT),
                    ("IPPROTO_NONE", IPPROTO_NONE),
                    ("IPPROTO_DSTOPTS", IPPROTO_DSTOPTS),
                    ("IPPROTO_ESP", IPPROTO_ESP),
                    ("IPPROTO_AH", IPPROTO_AH),
                    ("IPPROTO_ICMPV6", IPPROTO_ICMPV6),
                    ("IPPROTO_PIM", IPPROTO_PIM),
                    ("IPPROTO_VRRP", IPPROTO_VRRP),
                    ("IPPROTO_CARP", IPPROTO_CARP),
                    ("IPPROTO_SCTP", IPPROTO_SCTP),
                ],
            ),
        ];
        for (file, values) in groups {
            let defined = defines_in("upstream-libpcap-1.11.1", &[file]);
            for (name, value) in *values {
                assert_eq!(
                    defined.get(*name),
                    Some(&i64::from(*value)),
                    "{file} {name}"
                );
            }
        }
        let pflog = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../upstream-libpcap-1.11.1/pflog.h"),
        )
        .expect("pflog.h");
        let start = pflog.find("struct pfloghdr {").expect("struct pfloghdr");
        let fields: Vec<&str> = pflog[start..].lines().skip(1).take(2).collect();
        assert_eq!(fields.len(), 2);
        assert!(fields[0].contains("uint8_t") && fields[0].contains("length;"));
        assert!(fields[1].contains("af;") && PFLOGHDR_AF == 1);
    }
}
