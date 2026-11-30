// Copyright (c) 1994, 1995, 1996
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
// Contributed by Brad Parker (brad@fcr.com).

//! Novell IPX. print-ipx.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::ipxsap_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, tcheck_len_longjmp};
use crate::netdissect::{Invalid, Netdissect, PrintResult, Truncated, nd_print};
use crate::print_eigrp::eigrp_print;
use crate::util_print::{nd_print_invalid, nd_printjnp};

// Well-known sockets.
const IPX_SKT_NCP: u16 = 0x0451;
const IPX_SKT_SAP: u16 = 0x0452;
const IPX_SKT_RIP: u16 = 0x0453;
const IPX_SKT_NETBIOS: u16 = 0x0455;
const IPX_SKT_DIAGNOSTICS: u16 = 0x0456;
/// NWLink datagrams, which may contain SMB.
const IPX_SKT_NWLINK_DGM: u16 = 0x0553;
/// Cisco EIGRP over IPX.
const IPX_SKT_EIGRP: u16 = 0x85be;

// Offsets in struct ipxHdr.
const LENGTH: usize = 2;
const DST_NET: usize = 6;
const DST_SKT: usize = 16;
const SRC_NET: usize = 18;
const SRC_SKT: usize = 28;

const IPX_SIZE: u32 = 30;

/// Prints the IPX datagram at `p`. The length comes from its header.
/// print-ipx.c, ipx_print.
pub fn ipx_print(ndo: &mut Netdissect, p: &[u8], _length: u32) -> PrintResult {
    ndo.protocol = "ipx";
    if ndo.eflag == 0 {
        nd_print!(ndo, "IPX ")?;
    }
    let src = ipxaddr_string(p, SRC_NET)?;
    let src_skt = get_be_u16(p, SRC_SKT)?;
    nd_print!(ndo, "{src}.{src_skt:04x} > ")?;
    let dst = ipxaddr_string(p, DST_NET)?;
    let dst_skt = get_be_u16(p, DST_SKT)?;
    nd_print!(ndo, "{dst}.{dst_skt:04x}: ")?;
    let length = u32::from(get_be_u16(p, LENGTH)?);
    if length < IPX_SIZE {
        nd_print!(ndo, "[length {length} < {IPX_SIZE}]")?;
        return nd_print_invalid(ndo);
    }
    ipx_decode(ndo, dst_skt, after(p, IPX_SIZE as usize), length - IPX_SIZE)
}

/// The network and node of an IPX address at `offset`.
/// print-ipx.c, ipxaddr_string.
fn ipxaddr_string(data: &[u8], offset: usize) -> Result<String, Truncated> {
    let net = get_be_u32(data, offset)?;
    let node = get_bytes(data, offset + 4, 6)?;
    let node: Vec<String> = node.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{net:08x}.{}", node.join(":")))
}

/// The SMB inside NetBIOS and NWLink, which the original prints only with
/// ENABLE_SMB. print-ipx.c, ipx_decode.
#[cfg(feature = "smb")]
fn ipx_netbios(ndo: &mut Netdissect, datap: &[u8], length: u32) -> PrintResult {
    crate::print_smb::ipx_netbios_print(ndo, datap, length)
}

#[cfg(not(feature = "smb"))]
fn ipx_netbios(_ndo: &mut Netdissect, _datap: &[u8], _length: u32) -> PrintResult {
    Ok(())
}

/// print-ipx.c, ipx_decode.
fn ipx_decode(ndo: &mut Netdissect, dst_skt: u16, datap: &[u8], length: u32) -> PrintResult {
    let result = match dst_skt {
        IPX_SKT_NCP => return nd_print!(ndo, "ipx-ncp {length}"),
        IPX_SKT_SAP => ipx_sap_print(ndo, datap, length),
        IPX_SKT_RIP => ipx_rip_print(ndo, datap, length),
        IPX_SKT_NETBIOS => {
            nd_print!(ndo, "ipx-netbios {length}")?;
            return ipx_netbios(ndo, datap, length);
        }
        IPX_SKT_DIAGNOSTICS => return nd_print!(ndo, "ipx-diags {length}"),
        IPX_SKT_NWLINK_DGM => {
            nd_print!(ndo, "ipx-nwlink-dgm {length}")?;
            return ipx_netbios(ndo, datap, length);
        }
        IPX_SKT_EIGRP => return eigrp_print(ndo, datap, length),
        _ => return nd_print!(ndo, "ipx-#{dst_skt:x} {length}"),
    };
    match result {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => nd_print_invalid(ndo),
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// `ND_ICHECK_U(length, <, 2)`, which the SAP and RIP printers start with.
fn icheck_command(ndo: &mut Netdissect, length: u32) -> Result<(), Invalid> {
    if length < 2 {
        nd_print!(ndo, " [length {length} < 2]")?;
        return Err(Invalid::Jump);
    }
    Ok(())
}

/// print-ipx.c, ipx_sap_print.
fn ipx_sap_print(ndo: &mut Netdissect, ipx: &[u8], length: u32) -> Result<(), Invalid> {
    let command = get_be_u16(ipx, 0)?;
    icheck_command(ndo, length)?;
    let mut p = 2usize;
    let mut length = length - 2;
    match command {
        1 | 3 => {
            if command == 1 {
                nd_print!(ndo, "ipx-sap-req")?;
            } else {
                nd_print!(ndo, "ipx-sap-nearest-req")?;
            }
            let service = get_be_u16(ipx, p)?;
            nd_print!(ndo, " {}", ipxsap_string(ndo, service))?;
        }
        2 | 4 => {
            if command == 2 {
                nd_print!(ndo, "ipx-sap-resp")?;
            } else {
                nd_print!(ndo, "ipx-sap-nearest-resp")?;
            }
            for _ in 0..8 {
                if length == 0 {
                    break;
                }
                let service = get_be_u16(ipx, p)?;
                if length < 2 {
                    return Err(Invalid::Jump);
                }
                nd_print!(ndo, " {} '", ipxsap_string(ndo, service))?;
                p += 2;
                length -= 2;
                if length < 48 {
                    nd_print!(ndo, "'")?;
                    return Err(Invalid::Jump);
                }
                nd_printjnp(ndo, ipx, p, 48)?;
                nd_print!(ndo, "'")?;
                p += 48;
                length -= 48;
                // 10 bytes of IPX address.
                tcheck_len_longjmp(ipx, p, 10)?;
                if length < 10 {
                    return Err(Invalid::Jump);
                }
                nd_print!(ndo, " addr {}", ipxaddr_string(ipx, p)?)?;
                p += 10;
                length -= 10;
                // The socket and the number of intermediate networks.
                tcheck_len_longjmp(ipx, p, 4)?;
                if length < 4 {
                    return Err(Invalid::Jump);
                }
                p += 4;
                length -= 4;
            }
        }
        _ => nd_print!(ndo, "ipx-sap-?{command:x}")?,
    }
    Ok(())
}

/// One route of RIP, the network and its numbers of hops and ticks.
fn rip_route(ndo: &mut Netdissect, ipx: &[u8], p: usize) -> Result<(), Invalid> {
    let net = get_be_u32(ipx, p)?;
    let hops = get_be_u16(ipx, p + 4)?;
    let ticks = get_be_u16(ipx, p + 6)?;
    nd_print!(ndo, " {net:08x}/{hops}.{ticks}")?;
    Ok(())
}

/// print-ipx.c, ipx_rip_print.
fn ipx_rip_print(ndo: &mut Netdissect, ipx: &[u8], length: u32) -> Result<(), Invalid> {
    let command = get_be_u16(ipx, 0)?;
    icheck_command(ndo, length)?;
    let mut p = 2usize;
    let mut length = length - 2;
    match command {
        1 => {
            nd_print!(ndo, "ipx-rip-req")?;
            if length != 0 {
                if length < 8 {
                    return Err(Invalid::Jump);
                }
                rip_route(ndo, ipx, p)?;
            }
        }
        2 => {
            nd_print!(ndo, "ipx-rip-resp")?;
            for _ in 0..50 {
                if length == 0 {
                    break;
                }
                if length < 8 {
                    return Err(Invalid::Jump);
                }
                rip_route(ndo, ipx, p)?;
                p += 8;
                length -= 8;
            }
        }
        _ => nd_print!(ndo, "ipx-rip-?{command:x}")?,
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, module_constants, read};

    fn print_with(data: &[u8], nflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = nflag;
            result = ipx_print(&mut ndo, data, data.len() as u32);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, 1);
        assert!(result.is_ok(), "{text}");
        text
    }

    /// A header from net 1 node 2 socket 0x0453 to `skt` with `payload`.
    fn datagram(skt: u16, payload: &[u8]) -> Vec<u8> {
        let mut data = vec![0xff, 0xff];
        data.extend((30 + payload.len() as u16).to_be_bytes());
        data.extend([0, 0x11]);
        data.extend([0xa8, 0xf8, 0x79, 0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        data.extend(skt.to_be_bytes());
        data.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x04, 0x53]);
        data.extend(payload);
        data
    }

    const ADDRS: &str = "IPX 00000001.00:00:00:00:00:02.0453 > a8f87967.ff:ff:ff:ff:ff:ff";

    #[test]
    fn constants_match_the_original() {
        let source = read("print-ipx.c");
        let defines = c_constants(&[&source]);
        let sizes = [
            "LENGTH", "DST_NET", "DST_SKT", "SRC_NET", "SRC_SKT", "IPX_SIZE",
        ];
        let constants = module_constants(include_str!("print_ipx.rs"));
        assert_eq!(constants.len(), 13);
        for (name, value) in constants {
            if !sizes.contains(&name) {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        assert_eq!(defines.get("ipxSize"), Some(&u64::from(IPX_SIZE)));
    }

    #[test]
    fn sockets() {
        assert_eq!(
            print(&datagram(0x0455, &[0; 50])),
            format!("{ADDRS}.0455: ipx-netbios 50")
        );
        assert_eq!(
            print(&datagram(0x0451, &[])),
            format!("{ADDRS}.0451: ipx-ncp 0")
        );
        assert_eq!(
            print(&datagram(0x1234, &[0; 3])),
            format!("{ADDRS}.1234: ipx-#1234 3")
        );
        let mut data = datagram(0x0451, &[]);
        data[3] = 29;
        assert_eq!(
            print(&data),
            format!("{ADDRS}.0451: [length 29 < 30] (invalid)")
        );
    }

    #[test]
    fn rip() {
        let routes = [
            0, 2, 0xa8, 0xf8, 0x79, 0x67, 0, 1, 0, 2, 0, 0, 0, 5, 0, 3, 1, 0,
        ];
        assert_eq!(
            print(&datagram(0x0453, &routes)),
            format!("{ADDRS}.0453: ipx-rip-resp a8f87967/1.2 00000005/3.256")
        );
        assert_eq!(
            print(&datagram(0x0453, &routes[..12])),
            format!("{ADDRS}.0453: ipx-rip-resp a8f87967/1.2 (invalid)")
        );
        assert_eq!(
            print(&datagram(0x0453, &[0, 1])),
            format!("{ADDRS}.0453: ipx-rip-req")
        );
        assert_eq!(
            print(&datagram(0x0453, &[0, 9])),
            format!("{ADDRS}.0453: ipx-rip-?9")
        );
        // The command is read before the length is checked.
        let mut data = datagram(0x0453, &[0, 1]);
        data[3] = 31;
        assert_eq!(
            print(&data),
            format!("{ADDRS}.0453:  [length 1 < 2] (invalid)")
        );
    }

    #[test]
    fn sap() {
        let mut entry = vec![0, 2, 0, 4];
        let name = *b"server";
        entry.extend(name);
        entry.extend([0; 42]);
        entry.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x04, 0x51, 0, 1]);
        assert_eq!(
            print(&datagram(0x0452, &entry)),
            format!(
                "{ADDRS}.0452: ipx-sap-resp 0004 'server' \
                 addr 00000001.00:00:00:00:00:02"
            )
        );
        let (text, _) = print_with(&datagram(0x0452, &entry), 0);
        assert!(text.ends_with("ipx-sap-resp FileServer 'server' addr 00000001.00:00:00:00:00:02"));
        assert_eq!(
            print(&datagram(0x0452, &entry[..20])),
            format!("{ADDRS}.0452: ipx-sap-resp 0004 '' (invalid)")
        );
        assert_eq!(
            print(&datagram(0x0452, &[0, 3, 0x02, 0x78])),
            format!("{ADDRS}.0452: ipx-sap-nearest-req 0278")
        );
    }

    #[test]
    fn the_end_of_the_capture_stops_the_packet() {
        let data = datagram(0x0453, &[0, 2, 0xa8, 0xf8, 0x79, 0x67, 0, 1, 0, 2]);
        for end in 0..data.len() {
            let (text, result) = print_with(&data[..end], 1);
            assert!(matches!(result, Err(Stop::Truncated)), "{end} {text}");
            assert!(!text.contains("a8f87967/"), "{text}");
        }
    }
}
