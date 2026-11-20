//! Values from the small headers of libpcap that the code generator reads,
//! such as ethertype.h, llc.h and ppp.h. A test compares each value with
//! its header.

/// ethertype.h
pub(super) const ETHERTYPE_IP: u32 = 0x0800;
pub(super) const ETHERTYPE_ARP: u32 = 0x0806;
pub(super) const ETHERTYPE_NS: u32 = 0x0600;
pub(super) const ETHERTYPE_DN: u32 = 0x6003;
pub(super) const ETHERTYPE_REVARP: u32 = 0x8035;
pub(super) const ETHERTYPE_ATALK: u32 = 0x809b;
pub(super) const ETHERTYPE_AARP: u32 = 0x80f3;
pub(super) const ETHERTYPE_IPX: u32 = 0x8137;
pub(super) const ETHERTYPE_IPV6: u32 = 0x86dd;

/// llc.h
pub(super) const LLCSAP_IP: u32 = 0x06;
pub(super) const LLCSAP_8021D: u32 = 0x42;
pub(super) const LLCSAP_SNAP: u32 = 0xaa;
pub(super) const LLCSAP_IPX: u32 = 0xe0;
pub(super) const LLCSAP_NETBEUI: u32 = 0xf0;
pub(super) const LLCSAP_ISONS: u32 = 0xfe;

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

/// sunatmpos.h
pub(super) const SUNATM_PKT_BEGIN_POS: u32 = 4;
pub(super) const PT_LLC: u32 = 0x02;

/// atmuni31.h
pub(super) const MSG_TYPE_POS: u32 = 5;

/// pcap/ipnet.h
pub(super) const IPH_AF_INET: u32 = 2;
pub(super) const IPH_AF_INET6: u32 = 26;

/// pcap/sll.h
pub(super) const LINUX_SLL_P_802_3: u32 = 0x0001;
pub(super) const LINUX_SLL_P_802_2: u32 = 0x0004;

/// gencode.c
pub(super) const ETHERMTU: u32 = 1500;

/// The address families of Linux, where the expected programs of the
/// tests come from. The headers of libpcap don't define them.
pub(super) const AF_INET: u32 = 2;
pub(super) const AF_INET6: u32 = 10;

/// The offset of `af` in `struct pfloghdr`, pflog.h. The field `length`
/// of one byte comes before it.
pub(super) const PFLOGHDR_AF: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::gencode::defines;

    #[test]
    fn values_match_the_headers_of_libpcap() {
        let groups: &[(&str, &[(&str, u32)])] = &[
            (
                "ethertype.h",
                &[
                    ("ETHERTYPE_IP", ETHERTYPE_IP),
                    ("ETHERTYPE_ARP", ETHERTYPE_ARP),
                    ("ETHERTYPE_NS", ETHERTYPE_NS),
                    ("ETHERTYPE_DN", ETHERTYPE_DN),
                    ("ETHERTYPE_REVARP", ETHERTYPE_REVARP),
                    ("ETHERTYPE_ATALK", ETHERTYPE_ATALK),
                    ("ETHERTYPE_AARP", ETHERTYPE_AARP),
                    ("ETHERTYPE_IPX", ETHERTYPE_IPX),
                    ("ETHERTYPE_IPV6", ETHERTYPE_IPV6),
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
                ],
            ),
            (
                "arcnet.h",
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
                "nlpid.h",
                &[
                    ("ISO8473_CLNP", ISO8473_CLNP),
                    ("ISO9542_ESIS", ISO9542_ESIS),
                    ("ISO10589_ISIS", ISO10589_ISIS),
                ],
            ),
            (
                "sunatmpos.h",
                &[
                    ("SUNATM_PKT_BEGIN_POS", SUNATM_PKT_BEGIN_POS),
                    ("PT_LLC", PT_LLC),
                ],
            ),
            ("atmuni31.h", &[("MSG_TYPE_POS", MSG_TYPE_POS)]),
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
            ("gencode.c", &[("ETHERMTU", ETHERMTU)]),
        ];
        for (file, values) in groups {
            let defined = defines(&[file]);
            for (name, value) in *values {
                assert_eq!(
                    defined.get(*name),
                    Some(&i64::from(*value)),
                    "{file} {name}"
                );
            }
        }
        let pflog = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream-libpcap/pflog.h"),
        )
        .expect("pflog.h");
        let start = pflog.find("struct pfloghdr {").expect("struct pfloghdr");
        let fields: Vec<&str> = pflog[start..].lines().skip(1).take(2).collect();
        assert_eq!(fields.len(), 2);
        assert!(fields[0].contains("uint8_t") && fields[0].contains("length;"));
        assert!(fields[1].contains("af;") && PFLOGHDR_AF == 1);
    }
}
