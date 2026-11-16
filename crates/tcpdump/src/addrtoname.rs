// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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
//  Internet, ethernet, port, and protocol string to address
//  and address to string conversion routines

//! Addresses as text, after addrtoname.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_bytes};
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, Truncated};
use crate::print_fr::q922_string;

/// The MAC address at `offset` as six hexadecimal pairs.
/// addrtoname.h, get_etheraddr_string, and addrtoname.c, etheraddr_string.
pub fn get_etheraddr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let bytes = get_bytes(data, offset, MAC_ADDR_LEN)?;
    let text = bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    // Without -n the original looks the address up in /etc/ethers and
    // appends the name of the vendor from oui.c.
    if ndo.nflag == 0 {
        return Ok(format!("{text} ** Not implemented: names of MAC addresses"));
    }
    Ok(text)
}

/// The kinds of link-layer addresses. addrtoname.h, the LINKADDR_ values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkAddr {
    Ether,
    Frelay,
    Atm,
    Other,
}

/// The link-layer address of `len` bytes at `offset` as text. A MAC
/// address gets the treatment of `get_etheraddr_string`, a Frame Relay
/// address is a DLCI, and the rest are hexadecimal pairs. addrtoname.h,
/// get_linkaddr_string, and addrtoname.c, linkaddr_string.
pub fn get_linkaddr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
    kind: LinkAddr,
    len: usize,
) -> Result<String, Truncated> {
    let bytes = get_bytes(data, offset, len)?;
    if bytes.is_empty() {
        return Ok("<empty>".into());
    }
    match kind {
        LinkAddr::Ether if len == MAC_ADDR_LEN => get_etheraddr_string(ndo, data, offset),
        LinkAddr::Frelay => Ok(q922_string(
            after(data, offset),
            u32::try_from(len).unwrap_or(u32::MAX),
        )),
        _ => Ok(bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")),
    }
}

/// The IPv4 address of 4 bytes at `offset` in dotted notation.
/// addrtoname.c, ipaddr_string and intoa, through GET_IPADDR_STRING.
pub fn get_ipaddr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let mut addr = [0; 4];
    addr.copy_from_slice(get_bytes(data, offset, 4)?);
    let text = addrtostr(addr);
    // Without -n the original looks up the names of local addresses.
    if ndo.nflag == 0 {
        return Ok(format!("{text} ** Not implemented: names of IP addresses"));
    }
    Ok(text)
}

/// An IPv4 address in dotted notation. addrtostr.c, addrtostr, and
/// addrtoname.c, intoa.
pub fn addrtostr(addr: [u8; 4]) -> String {
    let [a, b, c, d] = addr;
    format!("{a}.{b}.{c}.{d}")
}

/// The IPv6 address of 16 bytes at `offset` as text. addrtoname.c,
/// ip6addr_string, through GET_IP6ADDR_STRING.
pub fn get_ip6addr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let mut addr = [0; 16];
    addr.copy_from_slice(get_bytes(data, offset, 16)?);
    let text = addrtostr6(&addr);
    // Without -n the original looks up the names of hosts.
    if ndo.nflag == 0 {
        return Ok(format!("{text} ** Not implemented: names of IP addresses"));
    }
    Ok(text)
}

/// The longest NSAP address that gets printed. addrtoname.c.
const ISONSAP_MAX_LENGTH: usize = 20;

/// An OSI NSAP address in hexadecimal, with a dot after the first byte
/// and after every two bytes that follow. addrtoname.c, isonsap_string.
pub fn isonsap_string(nsap: &[u8]) -> String {
    if nsap.is_empty() || nsap.len() > ISONSAP_MAX_LENGTH {
        return "isonsap_string: illegal length".to_string();
    }
    let mut text = String::new();
    for (i, b) in nsap.iter().enumerate() {
        text.push_str(&format!("{b:02x}"));
        if i % 2 == 0 && i + 1 < nsap.len() {
            text.push('.');
        }
    }
    text
}

/// The NSAP address of `len` bytes at `offset`. addrtoname.h,
/// GET_ISONSAP_STRING.
pub fn get_isonsap_string(data: &[u8], offset: usize, len: usize) -> Result<String, Truncated> {
    Ok(isonsap_string(get_bytes(data, offset, len)?))
}

/// An IPv6 address in the text form of RFC 4291, with `::` for the
/// longest run of zero groups, the first one of equal runs, and the
/// dotted form for an IPv4 address inside. addrtostr.c, addrtostr6.
pub fn addrtostr6(addr: &[u8; 16]) -> String {
    let (pairs, _) = addr.as_chunks::<2>();
    let words: Vec<u16> = pairs.iter().map(|&pair| u16::from_be_bytes(pair)).collect();

    // The longest run of zeros as (base, len), if it is at least 2 long.
    let mut best: Option<(usize, usize)> = None;
    let mut cur: Option<(usize, usize)> = None;
    for (i, &word) in words.iter().enumerate() {
        if word == 0 {
            cur = Some(cur.map_or((i, 1), |(base, len)| (base, len + 1)));
        } else if let Some(run) = cur.take()
            && best.is_none_or(|best| run.1 > best.1)
        {
            best = Some(run);
        }
    }
    if let Some(run) = cur
        && best.is_none_or(|best| run.1 > best.1)
    {
        best = Some(run);
    }
    let best = best.filter(|&(_, len)| len >= 2);

    let mut text = String::new();
    for (i, &word) in words.iter().enumerate() {
        if let Some((base, len)) = best
            && (base..base + len).contains(&i)
        {
            if i == base {
                text.push(':');
            }
            continue;
        }
        if i != 0 {
            text.push(':');
        }
        // An IPv4-compatible or IPv4-mapped address.
        if i == 6
            && let Some((0, len)) = best
            && (len == 6 || (len == 5 && words.get(5) == Some(&0xffff)))
        {
            let [.., a, b, c, d] = *addr;
            text.push_str(&format!("{a}.{b}.{c}.{d}"));
            break;
        }
        text.push_str(&format!("{word:x}"));
    }
    if let Some((base, len)) = best
        && base + len == words.len()
    {
        text.push(':');
    }
    text
}

/// The number of a UDP port as text. addrtoname.c, udpport_string.
pub fn udpport_string(ndo: &Netdissect, port: u16) -> String {
    // Without -n the original looks up the names of services.
    if ndo.nflag == 0 {
        return format!("{port} ** Not implemented: names of ports");
    }
    port.to_string()
}

/// The number of a TCP port as text. addrtoname.c, tcpport_string.
pub fn tcpport_string(ndo: &Netdissect, port: u16) -> String {
    // Without -n the original looks up the names of services.
    if ndo.nflag == 0 {
        return format!("{port} ** Not implemented: names of ports");
    }
    port.to_string()
}

/// The tag control information of an 802.1Q tag.
/// addrtoname.c, ieee8021q_tci_string.
pub fn ieee8021q_tci_string(tci: u16) -> String {
    let dei = if tci & 0x1000 != 0 { ", DEI" } else { "" };
    format!("vlan {}, p {}{dei}", tci & 0xfff, tci >> 13)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_addresses_are_lowercase_pairs() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        let data = [0, 0x58, 0x5e, 0x0a, 0x02, 0xf4, 0x0a];
        assert_eq!(
            get_etheraddr_string(&ndo, &data, 1).as_deref(),
            Ok("58:5e:0a:02:f4:0a")
        );
        assert_eq!(get_etheraddr_string(&ndo, &data, 2), Err(Truncated));
        assert_eq!(
            get_etheraddr_string(&ndo, &data, usize::MAX),
            Err(Truncated)
        );
    }

    #[test]
    fn ip_addresses_are_dotted_decimals() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        let data = [0, 10, 0, 255, 7];
        assert_eq!(
            get_ipaddr_string(&ndo, &data, 1).as_deref(),
            Ok("10.0.255.7")
        );
        assert_eq!(get_ipaddr_string(&ndo, &data, 2), Err(Truncated));
    }

    #[test]
    fn tci_shows_vlan_priority_and_dei() {
        // The first from arista_ether-e.out, the others from the format of
        // ieee8021q_tci_string.
        assert_eq!(ieee8021q_tci_string(0x0064), "vlan 100, p 0");
        assert_eq!(ieee8021q_tci_string(0xffff), "vlan 4095, p 7, DEI");
        assert_eq!(ieee8021q_tci_string(0xa00a), "vlan 10, p 5");
    }

    #[test]
    fn ipv6_addresses_are_printed_like_in_the_original() {
        let addr = |words: [u16; 8]| {
            let mut bytes = [0; 16];
            for (pair, word) in bytes.chunks_mut(2).zip(words) {
                pair.copy_from_slice(&word.to_be_bytes());
            }
            addrtostr6(&bytes)
        };
        assert_eq!(addr([0; 8]), "::");
        assert_eq!(addr([0, 0, 0, 0, 0, 0, 0, 1]), "::1");
        assert_eq!(addr([1, 0, 0, 0, 0, 0, 0, 0]), "1::");
        assert_eq!(
            addr([0xfe80, 0, 0, 0, 0x6aa3, 0xc4ff, 0xfef4, 0x841e]),
            "fe80::6aa3:c4ff:fef4:841e"
        );
        // The longest run of zeros, and the first one of equal runs.
        assert_eq!(addr([1, 0, 0, 2, 0, 0, 0, 3]), "1:0:0:2::3");
        assert_eq!(addr([1, 0, 0, 2, 0, 0, 3, 4]), "1::2:0:0:3:4");
        // A single zero stays.
        assert_eq!(addr([1, 0, 2, 3, 4, 5, 6, 7]), "1:0:2:3:4:5:6:7");
        // IPv4-compatible and IPv4-mapped addresses.
        assert_eq!(addr([0, 0, 0, 0, 0, 0, 0x0102, 0x0304]), "::1.2.3.4");
        assert_eq!(
            addr([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304]),
            "::ffff:1.2.3.4"
        );
        assert_eq!(
            addr([0, 0, 0, 0, 0, 0xfffe, 0x0102, 0x0304]),
            "::fffe:102:304"
        );
        assert_eq!(addr([0, 0, 0, 0, 1, 0, 0x0102, 0x0304]), "::1:0:102:304");
    }

    #[test]
    fn ipv6_addresses_need_n_for_now() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let bytes = [0; 17];
        assert_eq!(get_ip6addr_string(&ndo, &bytes, 2), Err(Truncated));
        assert_eq!(
            get_ip6addr_string(&ndo, &bytes, 1).as_deref(),
            Ok(":: ** Not implemented: names of IP addresses")
        );
        ndo.nflag = 1;
        assert_eq!(get_ip6addr_string(&ndo, &bytes, 1).as_deref(), Ok("::"));
    }
}
