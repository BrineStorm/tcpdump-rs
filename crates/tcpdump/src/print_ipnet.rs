//! Solaris `DLT_IPNET`. print-ipnet.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
use crate::print_ip::ip_print;
use crate::print_ip6::ip6_print;
use crate::util_print::tok2str;

/// The size of struct ipnet_hdr.
const IPNET_HDR_LEN: u32 = 24;
// Offsets in struct ipnet_hdr.
const IPH_FAMILY: usize = 1;
const IPH_ZSRC: usize = 16;
const IPH_ZDST: usize = 20;

/// AF_INET of Solaris.
const IPH_AF_INET: u8 = 2;
/// AF_INET6 of Solaris.
const IPH_AF_INET6: u8 = 26;

const IPNET_VALUES: &[(u8, &str)] = &[(IPH_AF_INET, "IPv4"), (IPH_AF_INET6, "IPv6")];

/// print-ipnet.c, ipnet_hdr_print.
fn ipnet_hdr_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let zsrc = get_be_u32(bp, IPH_ZSRC)?;
    let zdst = get_be_u32(bp, IPH_ZDST)?;
    nd_print!(ndo, "{zsrc} > {zdst}")?;
    let family = get_u8(bp, IPH_FAMILY)?;
    let name = tok2str(IPNET_VALUES, family);
    if ndo.qflag == 0 {
        nd_print!(ndo, ", family {} ({family})", name.unwrap_or("Unknown"))?;
    } else {
        match name {
            Some(name) => nd_print!(ndo, ", {name}")?,
            None => nd_print!(ndo, ", Unknown Ethertype (0x{family:04x})")?,
        }
    }
    nd_print!(ndo, ", length {length}: ")
}

/// The printer for `DLT_IPNET`. print-ipnet.c, ipnet_if_print and
/// ipnet_print.
pub fn ipnet_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "ipnet";
    tcheck_len_longjmp(p, 0, IPNET_HDR_LEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(IPNET_HDR_LEN);
    if ndo.eflag != 0 {
        ipnet_hdr_print(ndo, p, h.len)?;
    }
    // The lengths are unsigned in the original and wrap around the same.
    let length = h.len.wrapping_sub(IPNET_HDR_LEN);
    let caplen = h.caplen.wrapping_sub(IPNET_HDR_LEN);
    let payload = after(p, IPNET_HDR_LEN as usize);
    match get_u8(p, IPH_FAMILY)? {
        IPH_AF_INET => ip_print(ndo, payload, length),
        IPH_AF_INET6 => ip6_print(ndo, payload, length),
        _ => {
            if ndo.eflag == 0 {
                ipnet_hdr_print(ndo, p, length.wrapping_add(IPNET_HDR_LEN))?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, payload, caplen)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], len: u32, setup: impl FnOnce(&mut Netdissect)) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            setup(&mut ndo);
            let h = PacketHeader {
                caplen: data.len() as u32,
                len,
                ..PacketHeader::default()
            };
            result = ipnet_if_print(&mut ndo, &h, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn header(family: u8) -> Vec<u8> {
        let mut data = vec![1, family, 0, 0];
        data.extend([0; 12]);
        data.extend(7u32.to_be_bytes());
        data.extend(9u32.to_be_bytes());
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-ipnet.c");
        let defines = c_constants(&[&source]);
        let sizes = ["IPNET_HDR_LEN", "IPH_FAMILY", "IPH_ZSRC", "IPH_ZDST"];
        let constants = module_constants(include_str!("print_ipnet.rs"));
        assert_eq!(constants.len(), 6);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        assert_eq!(
            values(IPNET_VALUES),
            c_table_values(&source, "ipnet_values", &defines)
        );
    }

    #[test]
    fn headers() {
        let mut data = header(IPH_AF_INET);
        data.push(0xab);
        let (text, _) = print(&data, 25, |ndo| ndo.eflag = 1);
        assert!(
            text.starts_with("7 > 9, family IPv4 (2), length 25: "),
            "{text}"
        );
        let (text, _) = print(&data, 25, |ndo| {
            ndo.eflag = 1;
            ndo.qflag = 1;
        });
        assert!(text.starts_with("7 > 9, IPv4, length 25: "), "{text}");
        let mut data = header(3);
        data.push(0xab);
        let (text, result) = print(&data, 25, |_| {});
        assert!(result.is_ok());
        assert!(text.starts_with("7 > 9, family Unknown (3), length 25: \n\t0x0000:  ab "));
        let (text, _) = print(&data, 25, |ndo| ndo.qflag = 1);
        assert!(text.starts_with("7 > 9, Unknown Ethertype (0x0003), length 25: \n\t0x0000:  ab "));
    }

    #[test]
    fn short_headers_are_truncated() {
        let data = header(IPH_AF_INET);
        let (text, result) = print(&data[..23], 24, |ndo| ndo.eflag = 1);
        assert_eq!(text, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
