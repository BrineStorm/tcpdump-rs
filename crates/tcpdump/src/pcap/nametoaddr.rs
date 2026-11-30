// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 1998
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

//! Name to number translation for the code generator, after nametoaddr.c.
//!
//! The C code asks the resolver of the system, which reads the services
//! and protocols files. The port reads the same files itself, so a name
//! gives the number that libpcap gives on the same system.

use std::net::{IpAddr, ToSocketAddrs};

use super::headers::*;

/// The name databases that the code generator asks. The C code asks the
/// resolver of the system through getaddrinfo, ether_hostton and
/// getnetbyname.
pub trait Names: std::fmt::Debug {
    /// The addresses of a host in the order of the resolver, or None for
    /// an unknown host. nametoaddr.c, pcap_nametoaddrinfo.
    fn addrinfo(&self, name: &str) -> Option<Vec<IpAddr>>;
    /// The MAC address of a host. nametoaddr.c, pcap_ether_hostton.
    fn ether_hostton(&self, name: &str) -> Option<[u8; 6]>;
    /// The number of an IPv4 network, or 0 for an unknown network.
    /// nametoaddr.c, pcap_nametonetaddr.
    fn nametonetaddr(&self, name: &str) -> u32;
}

/// The databases of the system. The resolver of the system finds the
/// hosts, and the port reads the ethers and networks files like glibc,
/// which the expected outputs of tcpdump come from. On Windows the ethers
/// file is read like libpcap reads it there.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemNames;

impl Names for SystemNames {
    fn addrinfo(&self, name: &str) -> Option<Vec<IpAddr>> {
        // getaddrinfo for a stream socket of any address family, as the C
        // code asks.
        let addrs = (name, 0).to_socket_addrs().ok()?;
        Some(addrs.map(|addr| addr.ip()).collect())
    }

    fn ether_hostton(&self, name: &str) -> Option<[u8; 6]> {
        if cfg!(windows) {
            super::etherent::hostton(&super::etherent::read_ethers()?, name)
        } else {
            find_ether(&system_file("/etc/ethers", "ethers"), name)
        }
    }

    fn nametonetaddr(&self, name: &str) -> u32 {
        find_network(&system_file("/etc/networks", "networks"), name)
    }
}

/// The MAC address of the first line of an ethers file with the name,
/// which compares without case. Each line is `address name`, the address
/// is six hexadecimal bytes with colons, `#` starts a comment.
/// files-ethers.c of glibc.
pub fn find_ether(text: &str, name: &str) -> Option<[u8; 6]> {
    text.lines().find_map(|line| {
        let mut fields = line.split('#').next()?.split_whitespace();
        let addr = fields.next()?;
        if !fields.next()?.eq_ignore_ascii_case(name) {
            return None;
        }
        let mut octets = [0u8; 6];
        let mut parts = addr.split(':');
        for octet in &mut octets {
            *octet = u8::from_str_radix(parts.next()?, 16).ok()?;
        }
        parts.next().is_none().then_some(octets)
    })
}

/// The network of the first line of a networks file with the name or an
/// alias, which compare without case. Each line is `name number aliases`,
/// `#` starts a comment. files-network.c of glibc, which pads the number
/// to four parts with zeros.
pub fn find_network(text: &str, name: &str) -> u32 {
    text.lines()
        .find_map(|line| {
            let mut fields = line.split('#').next()?.split_whitespace();
            let official = fields.next()?;
            let number = fields.next()?;
            if !(official.eq_ignore_ascii_case(name)
                || fields.any(|a| a.eq_ignore_ascii_case(name)))
            {
                return None;
            }
            let dots = number.matches('.').count().min(3);
            Some(inet_network(&format!("{number}{}", ".0".repeat(3 - dots))))
        })
        .unwrap_or(0)
}

/// The value of up to four parts separated by dots, each decimal, octal
/// with a leading 0 or hexadecimal with a leading 0x, as `inet_network` of
/// glibc reads them. An invalid number gives `INADDR_NONE`.
fn inet_network(s: &str) -> u32 {
    const INADDR_NONE: u32 = 0xffff_ffff;
    let mut parts = Vec::new();
    for part in s.split('.') {
        let (digits, base) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if let Some(octal) = part.strip_prefix('0').filter(|rest| !rest.is_empty()) {
                (octal, 8)
            } else {
                (part, 10)
            };
        match u32::from_str_radix(digits, base) {
            Ok(v) if v <= 0xff && parts.len() < 4 && !digits.starts_with('+') => parts.push(v),
            _ => return INADDR_NONE,
        }
    }
    parts.iter().fold(0, |acc, part| (acc << 8) | part)
}

/// A transport protocol of a port name in the services file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn name(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }
}

/// The files of the system resolver. The C library reads them for
/// getaddrinfo and getprotobyname.
fn system_file(unix: &str, windows: &str) -> String {
    let bytes = if cfg!(windows) {
        read_windows_etc(windows)
    } else {
        std::fs::read(unix).ok()
    };
    // A missing file finds no names, as with the resolver.
    bytes
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// A file of the folder of Windows that has hosts, such as `services` or
/// `ethers`. Only an administrator writes there. The folder comes from the
/// system, since `%SystemRoot%` is a variable that any caller may set.
pub(crate) fn read_windows_etc(name: &str) -> Option<Vec<u8>> {
    let path = tcpdump_sys::system_directory()?
        .join("drivers")
        .join("etc")
        .join(name);
    std::fs::read(path).ok()
}

/// The port of a service for one transport protocol, or None. gencode.c,
/// nametoport, which calls getaddrinfo.
pub(super) fn service_port(name: &str, transport: Transport) -> Option<u32> {
    if !name.is_empty() && name.bytes().all(|c| c.is_ascii_digit()) {
        // glibc getaddrinfo keeps the strtoul value of a decimal service in
        // an int. A value that is not negative is the port, cut to 16 bits.
        // A negative one, or ULONG_MAX on overflow, is looked up as a name.
        let num = name.parse::<u64>().map_or(-1, |n| n as u32 as i32);
        if let Ok(num) = u32::try_from(num) {
            return Some(num & 0xffff);
        }
    }
    find_service(&system_file("/etc/services", "services"), name, transport)
}

/// The first line of a services file with the name or an alias and the
/// protocol. Each line is `name port/protocol aliases`, `#` starts a
/// comment.
fn find_service(text: &str, name: &str, transport: Transport) -> Option<u32> {
    text.lines().find_map(|line| {
        let mut fields = line.split('#').next()?.split_whitespace();
        let official = fields.next()?;
        let (port, protocol) = fields.next()?.split_once('/')?;
        if protocol != transport.name() || !(official == name || fields.any(|a| a == name)) {
            return None;
        }
        port.parse::<u16>().ok().map(u32::from)
    })
}

/// The port of a service and its protocol, None when TCP and UDP give the
/// same port. nametoaddr.c, pcap_nametoport.
pub(super) fn nametoport(name: &str) -> Option<(u32, Option<u32>)> {
    let tcp = service_port(name, Transport::Tcp);
    let udp = service_port(name, Transport::Udp);
    match (tcp, udp) {
        (Some(tcp), Some(udp)) if tcp == udp => Some((tcp, None)),
        // The C code keeps the TCP port when the ports differ.
        (Some(tcp), _) => Some((tcp, Some(IPPROTO_TCP))),
        (None, Some(udp)) => Some((udp, Some(IPPROTO_UDP))),
        (None, None) => None,
    }
}

/// The number of an IP protocol. nametoaddr.c, pcap_nametoproto, which
/// calls getprotobyname.
pub(super) fn nametoproto(name: &str) -> Option<u32> {
    find_protocol(&system_file("/etc/protocols", "protocol"), name)
}

/// The first line of a protocols file with the name or an alias. Each line
/// is `name number aliases`, `#` starts a comment.
fn find_protocol(text: &str, name: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let mut fields = line.split('#').next()?.split_whitespace();
        let official = fields.next()?;
        let number = fields.next()?;
        if !(official == name || fields.any(|a| a == name)) {
            return None;
        }
        number.parse::<u8>().ok().map(u32::from)
    })
}

/// nametoaddr.c, eproto_db.
const EPROTO_DB: &[(&str, u32)] = &[
    ("aarp", ETHERTYPE_AARP),
    ("arp", ETHERTYPE_ARP),
    ("atalk", ETHERTYPE_ATALK),
    ("decnet", ETHERTYPE_DN),
    ("ip", ETHERTYPE_IP),
    ("ip6", ETHERTYPE_IPV6),
    ("lat", ETHERTYPE_LAT),
    ("lldp", ETHERTYPE_LLDP),
    ("loopback", ETHERTYPE_LOOPBACK),
    ("mopdl", ETHERTYPE_MOPDL),
    ("moprc", ETHERTYPE_MOPRC),
    ("rarp", ETHERTYPE_REVARP),
    ("sca", ETHERTYPE_SCA),
    ("slow", ETHERTYPE_SLOW),
];

/// nametoaddr.c, llc_db.
const LLC_DB: &[(&str, u32)] = &[
    ("iso", LLCSAP_ISONS),
    ("stp", LLCSAP_8021D),
    ("ipx", LLCSAP_IPX),
    ("netbeui", LLCSAP_NETBEUI),
];

/// An Ethernet type by name. nametoaddr.c, pcap_nametoeproto.
pub(super) fn nametoeproto(name: &str) -> Option<u32> {
    EPROTO_DB.iter().find(|e| e.0 == name).map(|e| e.1)
}

/// An LLC SAP by name. nametoaddr.c, pcap_nametollc.
pub(super) fn nametollc(name: &str) -> Option<u32> {
    LLC_DB.iter().find(|e| e.0 == name).map(|e| e.1)
}

/// A dotted IPv4 address or network with one to four parts, and its
/// length in bits. nametoaddr.c, __pcap_atoin.
///
/// Like the C code, it does not check the digits. The scanner gives only
/// digits and dots.
pub(super) fn atoin(s: &str) -> Option<(u32, u32)> {
    let mut addr = 0u32;
    let mut len = 0u32;
    for part in s.split('.') {
        let mut n = 0u32;
        for c in part.bytes() {
            if n > 25 {
                // The part goes over 255.
                return None;
            }
            n = n
                .wrapping_mul(10)
                .wrapping_add(u32::from(c))
                .wrapping_sub(u32::from(b'0'));
        }
        if n > 255 {
            return None;
        }
        addr = addr << 8 | n;
        len += 8;
    }
    Some((addr, len))
}

/// A MAC-48 address as `xxxxxxxxxxxx`, `xxxx.xxxx.xxxx` or six bytes of one
/// or two hex digits with one of `:`, `.` and `-` between them.
/// nametoaddr.c, pcapint_atomac48.
pub(super) fn atomac48(s: &str) -> Option<[u8; 6]> {
    let hex = |part: &str| part.bytes().all(|c| c.is_ascii_hexdigit());
    let digits: String = if s.len() == 12 && hex(s) {
        s.into()
    } else if s.len() == 14 && s.split('.').map(str::len).eq([4, 4, 4]) && hex(&s.replace('.', ""))
    {
        s.replace('.', "")
    } else {
        let sep = s.chars().find(|c| ":.-".contains(*c))?;
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() != 6 || !parts.iter().all(|p| (1..=2).contains(&p.len()) && hex(p)) {
            return None;
        }
        parts.iter().map(|p| format!("{p:0>2}")).collect()
    };
    let mut addr = [0; 6];
    for (i, byte) in addr.iter_mut().enumerate() {
        *byte = u8::from_str_radix(digits.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(addr)
}

/// An ARCnet address, `$` and one or two hex digits. nametoaddr.c,
/// pcapint_atoan.
pub(super) fn atoan(s: &str) -> Option<u8> {
    let digits = s.strip_prefix('$')?;
    if !(1..=2).contains(&digits.len()) || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(digits, 16).ok()
}

/// A DECnet address `area.node`, a 6-bit area and a 10-bit node in
/// decimal digits only. nametoaddr.c, pcapint_atodn.
pub(super) fn atodn(s: &str) -> Option<u16> {
    const AREASHIFT: u32 = 10;
    const NODEMASK: u32 = 0o1777;
    const AREAMAX: u32 = 0o176000 >> AREASHIFT;
    let (area, node) = s.split_once('.')?;
    let number = |digits: &str, max: u32| -> Option<u32> {
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        // The C code stops at the first digit that goes over the maximum.
        digits.bytes().try_fold(0u32, |acc, c| {
            let acc = acc * 10 + u32::from(c - b'0');
            (acc <= max).then_some(acc)
        })
    };
    let area = number(area, AREAMAX)?;
    let node = number(node, NODEMASK)?;
    u16::try_from(area << AREASHIFT | node).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::gencode::defines;

    /// The strings in single quotes on a line of TESTrun.
    fn quoted(line: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut chars = line.chars();
        while chars.by_ref().any(|c| c == '\'') {
            let mut s = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => s.extend(chars.next()),
                    '\'' => break,
                    _ => s.push(c),
                }
            }
            out.push(s);
        }
        out
    }

    /// The output of translatetest.c for the functions that the port has,
    /// `OK: ...` or the text after `ERROR: `. None for other functions.
    fn translatetest(cfunc: &str, arg: &str) -> Option<Result<String, &'static str>> {
        let undef = |v: Option<u32>, width: usize| {
            Ok(v.map_or("PROTO_UNDEF".to_string(), |v| format!("{v:#0width$x}")))
        };
        Some(match cfunc {
            "pcap_nametoeproto" => undef(nametoeproto(arg), 6),
            "pcap_nametollc" => undef(nametollc(arg), 4),
            "pcapint_atoan" => atoan(arg).map(|v| format!("${v:02x}")).ok_or("0"),
            "pcapint_atodn" => atodn(arg)
                .map(|v| format!("{}.{}", v >> 10, v & 0x3ff))
                .ok_or("0"),
            "pcap_ether_aton" => atomac48(arg)
                .map(|a| {
                    let hex: Vec<String> = a.iter().map(|b| format!("{b:02x}")).collect();
                    hex.join(":")
                })
                .ok_or("NULL"),
            _ => return None,
        })
    }

    /// The translate tests of testprogs/TESTrun of libpcap, the blocks
    /// written out before the generated ones.
    #[test]
    fn translate_tests_of_libpcap() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = std::fs::read_to_string(root.join("upstream-libpcap/testprogs/TESTrun"))
            .expect("TESTrun of libpcap");
        let start = text
            .find("my @translate_accept_blocks = (")
            .expect("the blocks");
        let end = text
            .find("##### more pcapint_parsesrcstr_ex()")
            .expect("the end");
        let (mut passed, mut skipped, mut failed) = (0, 0, Vec::new());
        let mut block: Vec<(String, Vec<String>)> = Vec::new();
        let mut aliases: Option<Vec<String>> = None;
        for line in text[start..end].lines().map(str::trim) {
            if let Some(list) = aliases.as_mut() {
                if line.starts_with(']') {
                    block.push(("aliases".into(), aliases.take().expect("a list")));
                } else {
                    list.extend(quoted(line));
                }
                continue;
            }
            if let Some((key, value)) = line.split_once(" => ") {
                if value == "[" {
                    aliases = Some(Vec::new());
                } else {
                    block.push((key.to_string(), quoted(value)));
                }
                continue;
            }
            if !line.starts_with('}') {
                continue;
            }
            let get = |key: &str| block.iter().find(|(k, _)| k == key).map(|(_, v)| v);
            let one = |key: &str| get(key).and_then(|v| v.first().cloned());
            let name = one("name").expect("a name");
            let cfunc = one("cfunc").expect("a function");
            // `arg => undef` has no string, and only functions the port
            // lacks take it.
            let arg = get("arg").map(|v| v.first().cloned().unwrap_or_default());
            let cases: Vec<(String, Result<String, String>)> = match (get("aliases"), arg) {
                (Some(args), _) => {
                    let expect = one("expect").expect("an expectation");
                    args.iter()
                        .map(|a| (a.clone(), Ok(expect.clone())))
                        .collect()
                }
                (None, Some(arg)) => vec![(arg, Err(one("errstr").expect("an error")))],
                (None, None) => panic!("{name}: no arguments"),
            };
            block.clear();
            for (arg, expected) in cases {
                let Some(got) = translatetest(&cfunc, &arg) else {
                    skipped += 1;
                    continue;
                };
                let ok = match (&got, &expected) {
                    (Ok(got), Ok(expected)) => got == expected,
                    (Err(got), Err(expected)) => got.contains(expected.as_str()),
                    _ => false,
                };
                if ok {
                    passed += 1;
                } else {
                    failed.push(format!("{name} `{arg}`: {got:?}, expected {expected:?}"));
                }
            }
        }
        eprintln!(
            "translate tests: {passed} passed, {} failed, {skipped} skipped",
            failed.len()
        );
        assert!(failed.is_empty(), "{:#?}", &failed[..failed.len().min(5)]);
        assert!(passed >= 90, "only {passed} translate tests ran");
    }

    /// Lines of the formats of services(5) and protocols(5).
    const SERVICES: &str = "# comment\n\
        smtp\t\t25/tcp\t\tmail\n\
        domain\t\t53/tcp\n\
        domain\t\t53/udp\n\
        bootps\t\t67/udp\n\
        odd\t\t70/udp\n\
        odd\t\t71/tcp # odd\n\
        bad\t\t70000/tcp\n";
    const PROTOCOLS: &str = "ip\t0\tIP\t\t# internet protocol\n\
        tcp\t6\tTCP\n\
        ipv6-icmp 58\tIPv6-ICMP\n";

    /// The forms of pcapint_atomac48 and the strings its state machines
    /// reject.
    #[test]
    fn mac48_forms() {
        let mac = Some([0x00, 0x11, 0x22, 0xaa, 0xbb, 0x0c]);
        assert_eq!(atomac48("001122aabb0c"), mac);
        assert_eq!(atomac48("0011.22aA.bb0c"), mac);
        assert_eq!(atomac48("0:11:22:aa:BB:c"), mac);
        assert_eq!(atomac48("00-11-22-aa-bb-0c"), mac);
        assert_eq!(atomac48("0.11.22.aa.bb.c"), mac);
        for bad in [
            "",
            "001122aabb0",
            "001122aabb0g",
            "0011.22aa.bb0",
            "0011:22aa:bb0c",
            "00:11:22:aa:bb",
            "00:11:22:aa:bb:0c:",
            ":00:11:22:aa:bb",
            "00:11-22:aa:bb:0c",
            "000:11:22:aa:bb:0c",
            "00::11:22:aa:bb",
        ] {
            assert_eq!(atomac48(bad), None, "{bad}");
        }
    }

    /// pcapint_atoan takes `$` and one or two hex digits.
    #[test]
    fn arcnet_addresses() {
        assert_eq!(atoan("$0"), Some(0));
        assert_eq!(atoan("$Fe"), Some(0xfe));
        for bad in ["", "$", "0", "$100", "$g", "$+1", "1$"] {
            assert_eq!(atoan(bad), None, "{bad}");
        }
    }

    #[test]
    fn services_by_name_and_alias() {
        assert_eq!(find_service(SERVICES, "smtp", Transport::Tcp), Some(25));
        assert_eq!(find_service(SERVICES, "mail", Transport::Tcp), Some(25));
        assert_eq!(find_service(SERVICES, "smtp", Transport::Udp), None);
        assert_eq!(find_service(SERVICES, "domain", Transport::Udp), Some(53));
        assert_eq!(find_service(SERVICES, "comment", Transport::Tcp), None);
        assert_eq!(find_service(SERVICES, "odd", Transport::Tcp), Some(71));
        assert_eq!(find_service(SERVICES, "bad", Transport::Tcp), None);
        assert_eq!(find_service(SERVICES, "SMTP", Transport::Tcp), None);
    }

    #[test]
    fn protocols_by_name_and_alias() {
        assert_eq!(find_protocol(PROTOCOLS, "ip"), Some(0));
        assert_eq!(find_protocol(PROTOCOLS, "TCP"), Some(6));
        assert_eq!(find_protocol(PROTOCOLS, "IPv6-ICMP"), Some(58));
        assert_eq!(find_protocol(PROTOCOLS, "internet"), None);
    }

    #[test]
    fn decimal_services() {
        assert_eq!(service_port("25", Transport::Tcp), Some(25));
        assert_eq!(service_port("65537", Transport::Udp), Some(1));
        assert_eq!(service_port("4294967297", Transport::Udp), Some(1));
        assert_eq!(service_port("2147483648", Transport::Tcp), None);
        assert_eq!(service_port("18446744073709551616", Transport::Tcp), None);
    }

    /// The entries of a table `{ "name", NAME }` in nametoaddr.c.
    fn c_table(start: &str) -> Vec<(String, String)> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../upstream-libpcap/nametoaddr.c");
        let text = std::fs::read_to_string(path).expect("nametoaddr.c");
        let from = text.find(start).expect(start);
        let body = &text[from..];
        let body = &body[..body.find("};").expect("the end of the table")];
        body.lines()
            .filter_map(|line| {
                let entry = line.trim().strip_prefix("{ \"")?;
                let (name, rest) = entry.split_once("\", ")?;
                let define = rest.split_once(' ')?.0;
                Some((name.to_string(), define.to_string()))
            })
            .collect()
    }

    #[test]
    fn tables_match_nametoaddr() {
        let headers = defines(&["ethertype.h", "llc.h"]);
        for (start, table, lookup) in [
            (
                "eproto_db[] = {",
                EPROTO_DB,
                nametoeproto as fn(&str) -> Option<u32>,
            ),
            ("llc_db[] = {", LLC_DB, nametollc),
        ] {
            let c = c_table(start);
            assert_eq!(c.len(), table.len(), "{start}");
            for ((name, define), (ours, value)) in c.iter().zip(table) {
                assert_eq!(name, ours);
                assert_eq!(headers.get(define), Some(&i64::from(*value)), "{define}");
                assert_eq!(lookup(name), Some(*value));
            }
        }
    }

    /// The results of __pcap_atoin, worked out from its C code.
    #[test]
    fn dotted_ipv4_addresses() {
        assert_eq!(atoin("1.2.3.4"), Some((0x0102_0304, 32)));
        assert_eq!(atoin("10"), Some((10, 8)));
        assert_eq!(atoin("172.16"), Some((0xac10, 16)));
        assert_eq!(atoin("1..2"), Some((0x01_0002, 24)));
        assert_eq!(atoin("1.255"), Some((0x01ff, 16)));
        // 256 goes over 255 at the end, 2600 stops at the fourth digit.
        assert_eq!(atoin("1.256"), None);
        assert_eq!(atoin("1.2600"), None);
    }

    /// The results of pcapint_atodn.
    #[test]
    fn decnet_addresses() {
        assert_eq!(atodn("50.764"), Some(50 << 10 | 764));
        assert_eq!(atodn("63.1023"), Some(0xffff));
        assert_eq!(atodn("64.1"), None);
        assert_eq!(atodn("1.1024"), None);
        assert_eq!(atodn("1.2x"), None);
        assert_eq!(atodn(" 1.2"), None);
        assert_eq!(atodn("1"), None);
        assert_eq!(atodn("1."), None);
        assert_eq!(atodn(".2"), None);
        assert_eq!(atodn("1.2.3"), None);
    }

    /// Lines of the format of ethers(5), which glibc reads without case.
    #[test]
    fn ethers_lines() {
        let text = "# comment\n\
            aa:00:04:00:14:0e first.example # host\n\
            1:2:3:4:5 short.example\n\
            1:2:3:4:5:6:7 long.example\n\
            0:1:2:3:4:100 wide.example\n\
            aa:bb:cc:dd:ee:ff first.example\n";
        assert_eq!(
            find_ether(text, "FIRST.example"),
            Some([0xaa, 0, 4, 0, 0x14, 0x0e])
        );
        assert_eq!(find_ether(text, "host"), None);
        assert_eq!(find_ether(text, "short.example"), None);
        assert_eq!(find_ether(text, "long.example"), None);
        assert_eq!(find_ether(text, "wide.example"), None);
        assert_eq!(find_ether(text, "missing"), None);
    }

    /// Lines of the format of networks(5). glibc pads the number to four
    /// parts and reads it with inet_network.
    #[test]
    fn networks_lines() {
        let text = "# comment\n\
            net-a 10.20 alias-a # 10.30\n\
            net-b 10.20.30.0\n\
            net-c 012.0x14\n\
            net-d 256.1\n\
            net-e 1.2.3.4.5\n\
            net-f 10.\n\
            net-g +1.2\n";
        assert_eq!(find_network(text, "NET-A"), 0x0a14_0000);
        assert_eq!(find_network(text, "Alias-A"), 0x0a14_0000);
        assert_eq!(find_network(text, "net-b"), 0x0a14_1e00);
        assert_eq!(find_network(text, "net-c"), 0x0a14_0000);
        assert_eq!(find_network(text, "net-d"), 0xffff_ffff);
        assert_eq!(find_network(text, "net-e"), 0xffff_ffff);
        assert_eq!(find_network(text, "net-f"), 0xffff_ffff);
        assert_eq!(find_network(text, "net-g"), 0xffff_ffff);
        assert_eq!(find_network(text, "10.30"), 0);
        assert_eq!(find_network(text, "missing"), 0);
    }
}
