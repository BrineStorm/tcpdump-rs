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
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, Truncated, name_text};
use crate::oui::OUI_VALUES;
use crate::print_fr::q922_string;
use crate::util_print::tok2str;

/// The MAC address at `offset` by name. addrtoname.h,
/// get_etheraddr_string.
pub fn get_etheraddr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let bytes = get_bytes(data, offset, MAC_ADDR_LEN)?;
    let mut addr = [0; MAC_ADDR_LEN];
    addr.copy_from_slice(bytes);
    Ok(etheraddr_string(ndo, &addr))
}

/// A MAC address by name. Without `-n` it is the name from the system,
/// or six hexadecimal pairs and the vendor. addrtoname.c, etheraddr_string.
pub fn etheraddr_string(ndo: &Netdissect, addr: &[u8; MAC_ADDR_LEN]) -> String {
    if let Some(name) = ndo.ether_names.borrow().get(addr) {
        return name.clone();
    }
    let found = if ndo.nflag == 0 {
        (ndo.ether_name)(addr)
    } else {
        None
    };
    let name = match found {
        Some(name) => name_text(&name),
        None => {
            let mut text = addr
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            if ndo.nflag == 0 {
                let oui = u32::from_be_bytes([0, addr[0], addr[1], addr[2]]);
                let vendor = tok2str(OUI_VALUES, oui).unwrap_or("Unknown");
                text.push_str(&format!(" (oui {vendor})"));
            }
            text
        }
    };
    ndo.ether_names.borrow_mut().insert(*addr, name.clone());
    name
}

/// Fills the names of MAC addresses that the system gives at the start.
/// addrtoname.c, init_etherarray.
pub fn init_etherarray(ndo: &mut Netdissect) {
    // Without ether_ntohost the original reads the whole ethers file.
    let ethers = if tcpdump_sys::HAS_ETHER_NTOHOST {
        None
    } else {
        crate::pcap::etherent::read_ethers()
    };
    fill_ethers(ndo, ethers);
}

fn fill_ethers(ndo: &mut Netdissect, ethers: Option<Vec<u8>>) {
    let names = ndo.ether_names.get_mut();
    if let Some(text) = ethers {
        // A later line wins.
        for (addr, name) in crate::pcap::etherent::etherents(&text) {
            names.insert(addr, name_text(&name));
        }
    }
    // etherlist. The name from the system goes first.
    const BROADCAST: [u8; MAC_ADDR_LEN] = [0xff; MAC_ADDR_LEN];
    let ether_name = ndo.ether_name;
    names.entry(BROADCAST).or_insert_with(|| {
        ether_name(&BROADCAST).map_or_else(|| "Broadcast".into(), |n| name_text(&n))
    });
}

/// The 8 byte address at `offset`, stored least significant byte first,
/// as hexadecimal pairs from the last byte to the first. addrtoname.h,
/// GET_LE64ADDR_STRING, and addrtoname.c, le64addr_string.
pub fn get_le64addr_string(data: &[u8], offset: usize) -> Result<String, Truncated> {
    let bytes = get_bytes(data, offset, 8)?;
    Ok(bytes
        .iter()
        .rev()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":"))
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

/// The IPv4 address of 4 bytes at `offset` as a name or in dotted
/// notation, through GET_IPADDR_STRING.
pub fn get_ipaddr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let mut addr = [0; 4];
    addr.copy_from_slice(get_bytes(data, offset, 4)?);
    Ok(ipaddr_string(ndo, addr))
}

/// The name of an IPv4 address without `-n`, when the resolver knows it
/// and the address is in the network of `-f`, and the dotted notation
/// otherwise. addrtoname.c, ipaddr_string.
pub fn ipaddr_string(ndo: &Netdissect, addr: [u8; 4]) -> String {
    if ndo.nflag != 0 {
        return addrtostr(addr);
    }
    if let Some(text) = ndo.ipv4_names.borrow().get(&addr) {
        return text.clone();
    }
    let local = u32::from_ne_bytes(addr) & ndo.f_netmask == ndo.f_localnet;
    let name = if local { (ndo.host_name)(&addr) } else { None };
    let text = match name {
        Some(name) => host_text(ndo, &name),
        None => addrtostr(addr),
    };
    ndo.ipv4_names.borrow_mut().insert(addr, text.clone());
    text
}

/// A name from the resolver, up to the first dot with `-N`. The original
/// prints the bytes as they are. The port takes them as UTF-8, which DNS
/// names are.
fn host_text(ndo: &Netdissect, name: &[u8]) -> String {
    let name = match name.iter().position(|&b| b == b'.') {
        Some(dot) if ndo.big_nflag != 0 => name.get(..dot).unwrap_or_default(),
        _ => name,
    };
    name_text(name)
}

/// An IPv4 address in dotted notation. addrtostr.c, addrtostr, and
/// addrtoname.c, intoa.
pub fn addrtostr(addr: [u8; 4]) -> String {
    // By hand, since every IPv4 packet prints two addresses.
    let mut text = String::with_capacity(15);
    for (i, b) in addr.into_iter().enumerate() {
        if i > 0 {
            text.push('.');
        }
        if b >= 100 {
            text.push(char::from(b'0' + b / 100));
        }
        if b >= 10 {
            text.push(char::from(b'0' + b / 10 % 10));
        }
        text.push(char::from(b'0' + b % 10));
    }
    text
}

/// The IPv6 address of 16 bytes at `offset` as a name or as text,
/// through GET_IP6ADDR_STRING.
pub fn get_ip6addr_string(
    ndo: &Netdissect,
    data: &[u8],
    offset: usize,
) -> Result<String, Truncated> {
    let mut addr = [0; 16];
    addr.copy_from_slice(get_bytes(data, offset, 16)?);
    Ok(ip6addr_string(ndo, &addr))
}

/// The name of an IPv6 address without `-n`, when the resolver knows it,
/// and the text of addrtostr6 otherwise. `-f` leaves IPv6 alone.
/// addrtoname.c, ip6addr_string.
pub fn ip6addr_string(ndo: &Netdissect, addr: &[u8; 16]) -> String {
    if ndo.nflag != 0 {
        return addrtostr6(addr);
    }
    if let Some(text) = ndo.ipv6_names.borrow().get(addr) {
        return text.clone();
    }
    let text = match (ndo.host_name6)(addr) {
        Some(name) => host_text(ndo, &name),
        None => addrtostr6(addr),
    };
    ndo.ipv6_names.borrow_mut().insert(*addr, text.clone());
    text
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

/// The name of a UDP port, or its number. addrtoname.c, udpport_string.
pub fn udpport_string(ndo: &Netdissect, port: u16) -> String {
    ndo.udp_ports
        .get(&port)
        .cloned()
        .unwrap_or_else(|| port.to_string())
}

/// The name of a TCP port, or its number. addrtoname.c, tcpport_string.
pub fn tcpport_string(ndo: &Netdissect, port: u16) -> String {
    ndo.tcp_ports
        .get(&port)
        .cloned()
        .unwrap_or_else(|| port.to_string())
}

/// Fills the names of TCP and UDP ports from the services file. The first
/// entry for a port wins. addrtoname.c, init_servarray.
pub fn init_servarray(ndo: &mut Netdissect) {
    #[cfg(windows)]
    let services = crate::getservent::services();
    #[cfg(unix)]
    let services = tcpdump_sys::services();
    #[cfg(not(any(windows, unix)))]
    let services: Vec<tcpdump_sys::Service> = Vec::new();
    fill_ports(ndo, services);
}

fn fill_ports(ndo: &mut Netdissect, services: Vec<tcpdump_sys::Service>) {
    for service in services {
        let table = match service.proto.as_slice() {
            b"tcp" => &mut ndo.tcp_ports,
            b"udp" => &mut ndo.udp_ports,
            _ => continue,
        };
        table
            .entry(service.port)
            .or_insert_with(|| name_text(&service.name));
    }
}

/// The names of the IPX services. addrtoname.c, ipxsap_db.
const IPXSAP_DB: &[(u16, &str)] = &[
    (0x0000, "Unknown"),
    (0x0001, "User"),
    (0x0002, "User Group"),
    (0x0003, "PrintQueue"),
    (0x0004, "FileServer"),
    (0x0005, "JobServer"),
    (0x0006, "Gateway"),
    (0x0007, "PrintServer"),
    (0x0008, "ArchiveQueue"),
    (0x0009, "ArchiveServer"),
    (0x000a, "JobQueue"),
    (0x000b, "Administration"),
    (0x000f, "Novell TI-RPC"),
    (0x0017, "Diagnostics"),
    (0x0020, "NetBIOS"),
    (0x0021, "NAS SNA Gateway"),
    (0x0023, "NACS AsyncGateway"),
    (0x0024, "RemoteBridge/RoutingService"),
    (0x0026, "BridgeServer"),
    (0x0027, "TCP/IP Gateway"),
    (0x0028, "Point-to-point X.25 BridgeServer"),
    (0x0029, "3270 Gateway"),
    (0x002a, "CHI Corp"),
    (0x002c, "PC Chalkboard"),
    (0x002d, "TimeSynchServer"),
    (0x002e, "ARCserve5.0/PalindromeBackup"),
    (0x0045, "DI3270 Gateway"),
    (0x0047, "AdvertisingPrintServer"),
    (0x004a, "NetBlazerModems"),
    (0x004b, "BtrieveVAP"),
    (0x004c, "NetwareSQL"),
    (0x004d, "XtreeNetwork"),
    (0x0050, "BtrieveVAP4.11"),
    (0x0052, "QuickLink"),
    (0x0053, "PrintQueueUser"),
    (0x0058, "Multipoint X.25 Router"),
    (0x0060, "STLB/NLM"),
    (0x0064, "ARCserve"),
    (0x0066, "ARCserve3.0"),
    (0x0072, "WAN CopyUtility"),
    (0x007a, "TES-NetwareVMS"),
    (0x0092, "WATCOM Debugger/EmeraldTapeBackupServer"),
    (0x0095, "DDA OBGYN"),
    (0x0098, "NetwareAccessServer"),
    (0x009a, "Netware for VMS II/NamedPipeServer"),
    (0x009b, "NetwareAccessServer"),
    (0x009e, "PortableNetwareServer/SunLinkNVT"),
    (0x00a1, "PowerchuteAPC UPS"),
    (0x00aa, "LAWserve"),
    (0x00ac, "CompaqIDA StatusMonitor"),
    (0x0100, "PIPE STAIL"),
    (0x0102, "LAN ProtectBindery"),
    (0x0103, "OracleDataBaseServer"),
    (0x0107, "Netware386/RSPX RemoteConsole"),
    (0x010f, "NovellSNA Gateway"),
    (0x0111, "TestServer"),
    (0x0112, "HP PrintServer"),
    (0x0114, "CSA MUX"),
    (0x0115, "CSA LCA"),
    (0x0116, "CSA CM"),
    (0x0117, "CSA SMA"),
    (0x0118, "CSA DBA"),
    (0x0119, "CSA NMA"),
    (0x011a, "CSA SSA"),
    (0x011b, "CSA STATUS"),
    (0x011e, "CSA APPC"),
    (0x0126, "SNA TEST SSA Profile"),
    (0x012a, "CSA TRACE"),
    (0x012b, "NetwareSAA"),
    (0x012e, "IKARUS VirusScan"),
    (0x0130, "CommunicationsExecutive"),
    (0x0133, "NNS DomainServer/NetwareNamingServicesDomain"),
    (0x0135, "NetwareNamingServicesProfile"),
    (0x0137, "Netware386 PrintQueue/NNS PrintQueue"),
    (0x0141, "LAN SpoolServer"),
    (0x0152, "IRMALAN Gateway"),
    (0x0154, "NamedPipeServer"),
    (0x0166, "NetWareManagement"),
    (0x0168, "Intel PICKIT CommServer/Intel CAS TalkServer"),
    (0x0173, "Compaq"),
    (0x0174, "Compaq SNMP Agent"),
    (0x0175, "Compaq"),
    (0x0180, "XTreeServer/XTreeTools"),
    (0x018a, "NASI ServicesBroadcastServer"),
    (0x01b0, "GARP Gateway"),
    (0x01b1, "Binfview"),
    (0x01bf, "IntelLanDeskManager"),
    (0x01ca, "AXTEC"),
    (0x01cb, "ShivaNetModem/E"),
    (0x01cc, "ShivaLanRover/E"),
    (0x01cd, "ShivaLanRover/T"),
    (0x01ce, "ShivaUniversal"),
    (0x01d8, "CastelleFAXPressServer"),
    (0x01da, "CastelleLANPressPrintServer"),
    (0x01dc, "CastelleFAX/Xerox7033 FaxServer/ExcelLanFax"),
    (0x01f0, "LEGATO"),
    (0x01f5, "LEGATO"),
    (0x0233, "NMS Agent/NetwareManagementAgent"),
    (0x0237, "NMS IPX Discovery/LANternReadWriteChannel"),
    (0x0238, "NMS IP Discovery/LANternTrapAlarmChannel"),
    (0x023a, "LANtern"),
    (0x023c, "MAVERICK"),
    (0x023f, "NovellSMDR"),
    (0x024e, "NetwareConnect"),
    (0x024f, "NASI ServerBroadcast Cisco"),
    (0x026a, "NMS ServiceConsole"),
    (0x026b, "TimeSynchronizationServer Netware 4.x"),
    (0x0278, "DirectoryServer Netware 4.x"),
    (0x027b, "NetwareManagementAgent"),
    (0x0280, "Novell File and Printer Sharing Service for PC"),
    (0x0304, "NovellSAA Gateway"),
    (0x0308, "COM/VERMED"),
    (0x030a, "GalacticommWorldgroupServer"),
    (0x030c, "IntelNetport2/HP JetDirect/HP Quicksilver"),
    (0x0320, "AttachmateGateway"),
    (0x0327, "MicrosoftDiagnostics"),
    (0x0328, "WATCOM SQL Server"),
    (0x0335, "MultiTechSystems MultisynchCommServer"),
    (0x0343, "Xylogics RemoteAccessServer/LANModem"),
    (0x0355, "ArcadaBackupExec"),
    (0x0358, "MSLCD1"),
    (0x0361, "NETINELO"),
    (0x037e, "Powerchute UPS Monitoring"),
    (0x037f, "ViruSafeNotify"),
    (0x0386, "HP Bridge"),
    (0x0387, "HP Hub"),
    (0x0394, "NetWare SAA Gateway"),
    (0x039b, "LotusNotes"),
    (0x03b7, "CertusAntiVirus"),
    (0x03c4, "ARCserve4.0"),
    (0x03c7, "LANspool3.5"),
    (0x03d7, "LexmarkPrinterServer"),
    (0x03d8, "LexmarkXLE PrinterServer"),
    (0x03dd, "BanyanENS NetwareClient"),
    (0x03de, "GuptaSequelBaseServer/NetWareSQL"),
    (0x03e1, "UnivelUnixware"),
    (0x03e4, "UnivelUnixware"),
    (0x03fc, "IntelNetport"),
    (0x03fd, "PrintServerQueue"),
    (0x040a, "ipnServer"),
    (0x040d, "LVERRMAN"),
    (0x040e, "LVLIC"),
    (0x0414, "NET Silicon (DPI)/Kyocera"),
    (0x0429, "SiteLockVirus"),
    (0x0432, "UFHELPR???"),
    (0x0433, "Synoptics281xAdvancedSNMPAgent"),
    (0x0444, "MicrosoftNT SNA Server"),
    (0x0448, "Oracle"),
    (0x044c, "ARCserve5.01"),
    (0x0457, "CanonGP55"),
    (0x045a, "QMS Printers"),
    (0x045b, "DellSCSI Array"),
    (0x0491, "NetBlazerModems"),
    (0x04ac, "OnTimeScheduler"),
    (0x04b0, "CD-Net"),
    (0x0513, "EmulexNQA"),
    (0x0520, "SiteLockChecks"),
    (0x0529, "SiteLockChecks"),
    (0x052d, "CitrixOS2 AppServer"),
    (0x0535, "Tektronix"),
    (0x0536, "Milan"),
    (0x055d, "Attachmate SNA gateway"),
    (0x056b, "IBM8235 ModemServer"),
    (0x056c, "ShivaLanRover/E PLUS"),
    (0x056d, "ShivaLanRover/T PLUS"),
    (0x0580, "McAfeeNetShield"),
    (
        0x05b8,
        "NLM to workstation communication (Revelation Software)",
    ),
    (0x05ba, "CompatibleSystemsRouters"),
    (0x05be, "CheyenneHierarchicalStorageManager"),
    (0x0606, "JCWatermarkImaging"),
    (0x060c, "AXISNetworkPrinter"),
    (0x0610, "AdaptecSCSIManagement"),
    (0x0621, "IBM AntiVirus"),
    (0x0640, "Windows95 RemoteRegistryService"),
    (0x064e, "MicrosoftIIS"),
    (
        0x067b,
        "Microsoft Win95/98 File and Print Sharing for NetWare",
    ),
    (
        0x067c,
        "Microsoft Win95/98 File and Print Sharing for NetWare",
    ),
    (0x076c, "Xerox"),
    (0x079b, "ShivaLanRover/E 115"),
    (0x079c, "ShivaLanRover/T 115"),
    (0x07b4, "CubixWorldDesk"),
    (0x07c2, "Quarterdeck IWare Connect V2.x NLM"),
    (0x07c1, "Quarterdeck IWare Connect V3.x NLM"),
    (0x0810, "ELAN License Server Demo"),
    (0x0824, "ShivaLanRoverAccessSwitch/E"),
    (0x086a, "ISSC Collector"),
    (0x087f, "ISSC DAS AgentAIX"),
    (0x0880, "Intel Netport PRO"),
    (0x0881, "Intel Netport PRO"),
    (0x0b29, "SiteLock"),
    (0x0c29, "SiteLockApplications"),
    (0x0c2c, "LicensingServer"),
    (0x2101, "PerformanceTechnologyInstantInternet"),
    (0x2380, "LAI SiteLock"),
    (0x238c, "MeetingMaker"),
    (0x4808, "SiteLockServer/SiteLockMetering"),
    (0x5555, "SiteLockUser"),
    (0x6312, "Tapeware"),
    (0x6f00, "RabbitGateway"),
    (0x7703, "MODEM"),
    (0x8002, "NetPortPrinters"),
    (0x8008, "WordPerfectNetworkVersion"),
    (0x85be, "Cisco EIGRP"),
    (0x8888, "WordPerfectNetworkVersion/QuickNetworkManagement"),
    (0x9000, "McAfeeNetShield"),
    (0x9604, "CSA-NT_MON"),
    (0xb6a8, "OceanIsleReachoutRemoteControl"),
    (0xf11f, "SiteLockMetering"),
    (0xf1ff, "SiteLock"),
    (0xf503, "Microsoft SQL Server"),
    (0xf905, "IBM TimeAndPlace"),
    (0xfbfb, "TopCallIII FaxServer"),
    (0xffff, "AnyService/Wildcard"),
];

/// The name of an IPX service, or its number in hex with -n or when the
/// table lacks it. addrtoname.c, ipxsap_string.
pub fn ipxsap_string(ndo: &Netdissect, port: u16) -> String {
    // The names are loaded only without -n, init_addrtoname. The first
    // row of a value wins, like the hash chain of the original.
    let name = IPXSAP_DB.iter().find(|&&(value, _)| value == port);
    match name {
        Some((_, name)) if ndo.nflag == 0 => (*name).to_string(),
        _ => format!("{port:04x}"),
    }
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
    use crate::upstream_test::{c_table_values, read, values};
    use std::collections::BTreeMap;

    #[test]
    fn ipv4_addresses_are_dotted_decimals() {
        assert_eq!(addrtostr([0, 9, 10, 99]), "0.9.10.99");
        assert_eq!(addrtostr([100, 199, 200, 255]), "100.199.200.255");
    }

    #[test]
    fn ipx_services_match_the_original() {
        let source = read("addrtoname.c");
        assert_eq!(
            values(IPXSAP_DB),
            c_table_values(&source, "ipxsap_db", &BTreeMap::new())
        );
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        assert_eq!(ipxsap_string(&ndo, 0x0004), "FileServer");
        assert_eq!(ipxsap_string(&ndo, 0xf905), "IBM TimeAndPlace");
        assert_eq!(ipxsap_string(&ndo, 0xabcd), "abcd");
        ndo.nflag = 1;
        assert_eq!(ipxsap_string(&ndo, 0x0004), "0004");
    }

    /// A system that names the MAC addresses with a last byte of 1.
    fn ether_names(addr: &[u8; 6]) -> Option<Vec<u8>> {
        (addr[5] == 1).then(|| format!("mac{:x}", addr[0]).into_bytes())
    }

    #[test]
    fn mac_addresses_take_the_name_of_the_system_or_of_the_vendor() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.ether_name = ether_names;
        assert_eq!(etheraddr_string(&ndo, &[0xaa, 0, 0, 0, 0, 1]), "macaa");
        // oui.c, oui_values.
        assert_eq!(
            etheraddr_string(&ndo, &[0, 0, 0x0c, 1, 2, 3]),
            "00:00:0c:01:02:03 (oui Cisco)"
        );
        assert_eq!(
            etheraddr_string(&ndo, &[2, 0, 0, 0, 0, 2]),
            "02:00:00:00:00:02 (oui Unknown)"
        );
        // A name stays once found.
        ndo.ether_name = |_| Some(b"other".to_vec());
        assert_eq!(etheraddr_string(&ndo, &[0xaa, 0, 0, 0, 0, 1]), "macaa");
    }

    /// The original prints a name with `%s`, so its bytes go out as they
    /// are, and `%-8s` pads to 8 bytes.
    #[test]
    fn names_print_as_their_bytes() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.ether_name = |_| Some(b"a\xe9\xff".to_vec());
        let latin1 = etheraddr_string(&ndo, &[0xaa, 0, 0, 0, 0, 1]);
        let utf8 = name_text("\u{e9}".as_bytes());
        crate::netdissect::nd_print!(ndo, "{latin1:<8}|{utf8:<8}|\u{e9}").expect("printed");
        assert_eq!(out, b"a\xe9\xff     |\xc3\xa9      |\xc3\xa9");
    }

    #[test]
    fn the_ethers_file_and_broadcast_fill_the_names_at_the_start() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.ether_name = |_| None;
        let file = b"0:0:0:0:0:3 a\r\n0:0:0:0:0:3 b\n".to_vec();
        fill_ethers(&mut ndo, Some(file));
        assert_eq!(etheraddr_string(&ndo, &[0, 0, 0, 0, 0, 3]), "b");
        assert_eq!(etheraddr_string(&ndo, &[0xff; 6]), "Broadcast");
        // A name from the file or from the system goes before Broadcast.
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        fill_ethers(&mut ndo, Some(b"ff:ff:ff:ff:ff:ff all\n".to_vec()));
        assert_eq!(etheraddr_string(&ndo, &[0xff; 6]), "all");
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.ether_name = |_| Some(b"bcast".to_vec());
        fill_ethers(&mut ndo, None);
        assert_eq!(etheraddr_string(&ndo, &[0xff; 6]), "bcast");
    }

    #[test]
    fn mac_addresses_are_lowercase_pairs() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        // With -n the system is not asked.
        ndo.ether_name = |_| panic!("asked with -n");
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

    /// The lookups of the stub resolver so far, which make each name it
    /// gives new.
    static LOOKUPS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    /// A resolver that knows the addresses with a first byte of 10 or 0x20
    /// and names them anew on each call.
    fn names(first: u8) -> Option<Vec<u8>> {
        let n = LOOKUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (first == 10 || first == 0x20).then(|| format!("h{n}.example.com").into_bytes())
    }

    fn resolving(out: &mut Vec<u8>) -> Netdissect<'_> {
        let mut ndo = Netdissect::new(out);
        ndo.host_name = |addr| names(addr[0]);
        ndo.host_name6 = |addr| names(addr[0]);
        ndo
    }

    fn is_name(text: &str) -> bool {
        text.starts_with('h') && text.ends_with(".example.com")
    }

    #[test]
    fn ip_addresses_take_the_names_of_the_resolver() {
        let mut out = Vec::new();
        let ndo = resolving(&mut out);
        let name = ipaddr_string(&ndo, [10, 0, 0, 1]);
        assert!(is_name(&name), "{name}");
        assert_eq!(ipaddr_string(&ndo, [192, 0, 2, 1]), "192.0.2.1");
        let mut v6 = [0; 16];
        assert_eq!(ip6addr_string(&ndo, &v6), "::");
        v6[0] = 0x20;
        let name6 = ip6addr_string(&ndo, &v6);
        assert!(is_name(&name6), "{name6}");
        // Each address is looked up once and keeps its first name.
        assert_eq!(ipaddr_string(&ndo, [10, 0, 0, 1]), name);
        assert_eq!(ip6addr_string(&ndo, &v6), name6);
    }

    #[test]
    fn big_n_cuts_the_domain_and_n_skips_the_resolver() {
        let mut out = Vec::new();
        let mut ndo = resolving(&mut out);
        ndo.big_nflag = 1;
        let name = ipaddr_string(&ndo, [10, 0, 0, 1]);
        assert!(name.starts_with('h') && !name.contains('.'), "{name}");
        let mut out = Vec::new();
        let mut ndo = resolving(&mut out);
        ndo.nflag = 1;
        assert_eq!(ipaddr_string(&ndo, [10, 0, 0, 1]), "10.0.0.1");
        let bytes = [0x20; 17];
        assert_eq!(get_ip6addr_string(&ndo, &bytes, 2), Err(Truncated));
        assert_eq!(
            get_ip6addr_string(&ndo, &bytes, 1).as_deref(),
            Ok("2020:2020:2020:2020:2020:2020:2020:2020")
        );
    }

    #[test]
    fn ports_take_the_first_name_of_their_protocol() {
        let service = |name: &str, port, proto: &str| tcpdump_sys::Service {
            name: name.into(),
            port,
            proto: proto.into(),
        };
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        fill_ports(
            &mut ndo,
            vec![
                service("http", 80, "tcp"),
                service("www", 80, "tcp"),
                service("dns", 53, "udp"),
                service("x", 81, "sctp"),
            ],
        );
        assert_eq!(tcpport_string(&ndo, 80), "http");
        assert_eq!(udpport_string(&ndo, 80), "80");
        assert_eq!(udpport_string(&ndo, 53), "dns");
        assert_eq!(tcpport_string(&ndo, 53), "53");
        assert_eq!(tcpport_string(&ndo, 81), "81");
    }

    #[test]
    fn f_looks_up_only_the_local_network() {
        let mut out = Vec::new();
        let mut ndo = resolving(&mut out);
        ndo.f_localnet = u32::from_ne_bytes([10, 1, 0, 0]);
        ndo.f_netmask = u32::from_ne_bytes([255, 255, 0, 0]);
        assert_eq!(ipaddr_string(&ndo, [10, 2, 0, 1]), "10.2.0.1");
        assert!(is_name(&ipaddr_string(&ndo, [10, 1, 0, 1])));
    }
}
