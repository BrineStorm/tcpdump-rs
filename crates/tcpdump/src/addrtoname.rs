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

use crate::extract::get_bytes;
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, Truncated};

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

/// The tag control information of an 802.1Q tag.
/// addrtoname.c, ieee8021q_tci_string.
/// The IPv4 address of 4 bytes at `offset` in dotted notation.
/// addrtoname.c, ipaddr_string and intoa, through GET_IPADDR_STRING.
pub fn get_ipaddr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let bytes = get_bytes(data, offset, 4)?;
    let text = bytes
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".");
    // Without -n the original looks up the names of local addresses.
    if ndo.nflag == 0 {
        return Ok(format!("{text} ** Not implemented: names of IP addresses"));
    }
    Ok(text)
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
}
