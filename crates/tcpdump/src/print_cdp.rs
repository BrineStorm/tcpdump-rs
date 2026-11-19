// Copyright (c) 1992, 1993, 1994, 1995, 1996, 1997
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
// Code by Gert Doering, SpaceNet GmbH, gert@space.net
//
// Reference documentation:
//    https://web.archive.org/web/20000914194913/http://www.cisco.com/univercd/cc/td/doc/product/lan/trsrb/frames.pdf

//! Cisco Discovery Protocol (CDP). print-cdp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::nlpid::NLPID_IP;
use crate::util_print::{
    bittok2str_or, fn_print_char, nd_print_invalid, nd_printn_get, print_unknown_data,
};

const CDP_HEADER_LEN: u32 = 4;
const CDP_HEADER_VERSION_OFFSET: usize = 0;
const CDP_HEADER_TTL_OFFSET: usize = 1;
const CDP_HEADER_CHECKSUM_OFFSET: usize = 2;

const CDP_TLV_HEADER_LEN: u32 = 4;
const CDP_TLV_TYPE_OFFSET: usize = 0;
const CDP_TLV_LEN_OFFSET: usize = 2;

const CDP_CAPABILITY_VALUES: &[(u8, &str)] = &[
    (0x01, "Router"),
    (0x02, "Transparent Bridge"),
    (0x04, "Source Route Bridge"),
    (0x08, "L2 Switch"),
    (0x10, "L3 capable"),
    (0x20, "IGMP snooping"),
    (0x40, "L1 capable"),
];

const T_DEV_ID: u16 = 0x01;
const T_MAX: u16 = 0x17;

/// The protocol type holds an OSI NLPID.
const PT_NLPID: u8 = 1;
/// The protocol type holds an IEEE 802.2 LLC header.
const PT_IEEE_802_2: u8 = 2;

/// The LLC and SNAP header of IPv6.
const PROT_IPV6: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x86, 0xdd];

/// Prints the value of `len` bytes at the start of the slice.
type TlvPrinter = fn(&mut Netdissect, &[u8], u32) -> PrintResult;

/// print-cdp.c, struct cdp_tlvinfo. A bound of -1 means none.
struct TlvInfo {
    name: Option<&'static str>,
    printer: Option<TlvPrinter>,
    min_len: i32,
    max_len: i32,
}

const fn tlv(
    name: &'static str,
    printer: Option<TlvPrinter>,
    min_len: i32,
    max_len: i32,
) -> TlvInfo {
    TlvInfo {
        name: Some(name),
        printer,
        min_len,
        max_len,
    }
}

/// The empty slots of the C array, which still count as known types.
const NO_TLV: TlvInfo = TlvInfo {
    name: None,
    printer: None,
    min_len: 0,
    max_len: 0,
};

/// print-cdp.c, cdptlvs.
const CDPTLVS: [TlvInfo; T_MAX as usize + 1] = [
    NO_TLV,
    tlv("Device-ID", Some(cdp_print_string), -1, -1),
    tlv("Address", Some(cdp_print_addr), -1, -1),
    tlv("Port-ID", Some(cdp_print_string), -1, -1),
    tlv("Capability", Some(cdp_print_capability), 4, 4),
    tlv("Version String", Some(cdp_print_version), -1, -1),
    tlv("Platform", Some(cdp_print_string), -1, -1),
    tlv("Prefixes", Some(cdp_print_prefixes), -1, -1),
    tlv("Protocol-Hello option", None, -1, -1),
    tlv("VTP Management Domain", Some(cdp_print_string), -1, -1),
    tlv("Native VLAN ID", Some(cdp_print_uint16), 2, 2),
    tlv("Duplex", Some(cdp_print_duplex), 1, 1),
    NO_TLV,
    NO_TLV,
    tlv("ATA-186 VoIP VLAN assignment", Some(cdp_print_ata186), 3, 3),
    tlv("ATA-186 VoIP VLAN request", Some(cdp_print_ata186), 2, 3),
    tlv("power consumption", Some(cdp_print_power), 1, 3),
    tlv("MTU", Some(cdp_print_mtu), 4, 4),
    tlv("AVVID trust bitmap", Some(cdp_print_uint8x), 1, 1),
    tlv("AVVID untrusted ports CoS", Some(cdp_print_uint8x), 1, 1),
    tlv("System Name", Some(cdp_print_string), -1, -1),
    tlv("System Object ID (not decoded)", None, -1, -1),
    tlv("Management Addresses", Some(cdp_print_addr), 4, -1),
    tlv("Physical Location", Some(cdp_print_phys_loc), 1, -1),
];

fn plural(n: u32) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Prints a CDP packet of `length` bytes. print-cdp.c, cdp_print.
pub fn cdp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "cdp";
    let orig_length = length;
    if length < CDP_HEADER_LEN {
        nd_print!(ndo, " (packet length {length} < {CDP_HEADER_LEN})")?;
        return invalid(ndo, bp, 0, length);
    }
    let version = get_u8(bp, CDP_HEADER_VERSION_OFFSET)?;
    let ttl = get_u8(bp, CDP_HEADER_TTL_OFFSET)?;
    nd_print!(ndo, "CDPv{version}, ttl: {ttl}s")?;
    let checksum = get_be_u16(bp, CDP_HEADER_CHECKSUM_OFFSET)?;
    if ndo.vflag != 0 {
        nd_print!(
            ndo,
            ", checksum: 0x{checksum:04x} (unverified), length {orig_length}"
        )?;
    }
    let mut off = CDP_HEADER_LEN as usize;
    let mut length = length - CDP_HEADER_LEN;
    while length != 0 {
        if length < CDP_TLV_HEADER_LEN {
            nd_print!(
                ndo,
                " (remaining packet length {length} < {CDP_TLV_HEADER_LEN})"
            )?;
            return invalid(ndo, bp, off, length);
        }
        let t = get_be_u16(bp, off + CDP_TLV_TYPE_OFFSET)?;
        // The length includes the header.
        let len = u32::from(get_be_u16(bp, off + CDP_TLV_LEN_OFFSET)?);
        let info = CDPTLVS.get(usize::from(t));
        let name = info
            .and_then(|info| info.name)
            .unwrap_or("unknown field type");
        if len < CDP_TLV_HEADER_LEN {
            if ndo.vflag != 0 {
                nd_print!(
                    ndo,
                    "\n\t{name} (0x{t:02x}), TLV length: {len} byte{} (too short)",
                    plural(len)
                )?;
            } else {
                nd_print!(ndo, ", {name} TLV length {len} too short")?;
            }
            return invalid(ndo, bp, off, length);
        }
        if len > length {
            nd_print!(ndo, " (TLV length {len} > {length})")?;
            return invalid(ndo, bp, off, length);
        }
        off += CDP_TLV_HEADER_LEN as usize;
        length -= CDP_TLV_HEADER_LEN;
        let len = len - CDP_TLV_HEADER_LEN;
        // Without -v only the device id prints.
        if ndo.vflag == 0 && t == T_DEV_ID {
            nd_print!(ndo, ", Device-ID ")?;
        } else if ndo.vflag != 0 {
            nd_print!(
                ndo,
                "\n\t{name} (0x{t:02x}), value length: {len} byte{}: ",
                plural(len)
            )?;
        }
        let mut covered = false;
        if let Some(info) = info {
            let bound = |b: i32| u32::try_from(b).ok().filter(|&b| b > 0);
            if bound(info.min_len).is_some_and(|min| len < min)
                || bound(info.max_len).is_some_and(|max| len > max)
            {
                nd_print!(ndo, " (malformed TLV)")?;
            } else if ndo.vflag != 0 || t == T_DEV_ID {
                match info.printer {
                    Some(printer) => printer(ndo, after(bp, off), len)?,
                    None => tcheck_len(bp, off, len as usize)?,
                }
                // A known type with no printer gets no hex dump.
                covered = true;
            }
        }
        if ndo.vflag != 0 && !covered {
            tcheck_len(bp, off, len as usize)?;
            print_unknown_data(ndo, bp, off, "\n\t  ", len)?;
        }
        off += len as usize;
        length -= len;
    }
    if ndo.vflag < 1 {
        nd_print!(ndo, ", length {orig_length}")?;
    }
    Ok(())
}

/// print-cdp.c, the label `invalid` of cdp_print.
fn invalid(ndo: &mut Netdissect, bp: &[u8], off: usize, length: u32) -> PrintResult {
    nd_print_invalid(ndo)?;
    tcheck_len(bp, off, length as usize)?;
    Ok(())
}

/// print-cdp.c, cdp_print_string.
fn cdp_print_string(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "'")?;
    nd_printn_get(ndo, cp, 0, len)?;
    nd_print!(ndo, "'")
}

/// print-cdp.c, cdp_print_power.
fn cdp_print_power(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let val = match len {
        1 => get_u8(cp, 0)?.into(),
        2 => get_be_u16(cp, 0)?.into(),
        3 => get_be_u24(cp, 0)?,
        _ => 0,
    };
    nd_print!(ndo, "{:.2}W", f64::from(val) / 1000.0)
}

/// print-cdp.c, cdp_print_capability.
fn cdp_print_capability(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let val = get_be_u32(cp, 0)?;
    let names = bittok2str_or(CDP_CAPABILITY_VALUES, val, "none");
    nd_print!(ndo, "(0x{val:08x}): {names}")
}

/// Prints the version string with each line indented. print-cdp.c,
/// cdp_print_version.
fn cdp_print_version(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "\n\t  ")?;
    for i in 0..len as usize {
        match get_u8(cp, i)? {
            b'\n' => nd_print!(ndo, "\n\t  ")?,
            c => fn_print_char(ndo, c)?,
        }
    }
    Ok(())
}

/// print-cdp.c, cdp_print_uint16.
fn cdp_print_uint16(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "{}", get_be_u16(cp, 0)?)
}

/// print-cdp.c, cdp_print_duplex.
fn cdp_print_duplex(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    let duplex = if get_u8(cp, 0)? != 0 { "full" } else { "half" };
    nd_print!(ndo, "{duplex}")
}

/// The requests of two bytes have an unknown meaning. The others hold an
/// application type and a VLAN id. print-cdp.c, cdp_print_ata186.
fn cdp_print_ata186(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len == 2 {
        nd_print!(ndo, "unknown 0x{:04x}", get_be_u16(cp, 0)?)
    } else {
        let (app, vlan) = (get_u8(cp, 0)?, get_be_u16(cp, 1)?);
        nd_print!(ndo, "app {app}, vlan {vlan}")
    }
}

/// print-cdp.c, cdp_print_mtu.
fn cdp_print_mtu(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "{} bytes", get_be_u32(cp, 0)?)
}

/// print-cdp.c, cdp_print_uint8x.
fn cdp_print_uint8x(ndo: &mut Netdissect, cp: &[u8], _len: u32) -> PrintResult {
    nd_print!(ndo, "0x{:02x}", get_u8(cp, 0)?)
}

/// print-cdp.c, cdp_print_phys_loc.
fn cdp_print_phys_loc(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    nd_print!(ndo, "0x{:02x}", get_u8(cp, 0)?)?;
    if len > 1 {
        nd_print!(ndo, "/")?;
        nd_printn_get(ndo, cp, 1, len - 1)?;
    }
    Ok(())
}

/// Prints the bytes from `off` on as hex, each after a space.
fn bytes_print(ndo: &mut Netdissect, p: &[u8], off: usize, n: u32) -> PrintResult {
    for i in 0..n as usize {
        nd_print!(ndo, " {:02x}", get_u8(p, off + i)?)?;
    }
    Ok(())
}

/// Prints the list of addresses. A malformed list stops quietly unless
/// the capture is short. print-cdp.c, cdp_print_addr.
fn cdp_print_addr(ndo: &mut Netdissect, p: &[u8], l: u32) -> PrintResult {
    let (mut off, mut l) = (0, l);
    let error = 'list: {
        if l < 4 {
            break 'list " (not enough space for num)";
        }
        let mut num = get_be_u32(p, 0)?;
        off = 4;
        l -= 4;
        while num != 0 {
            if l < 2 {
                break 'list " (not enough space for PT+PL)";
            }
            // The type and the length of the protocol field.
            let pt = get_u8(p, off)?;
            let pl = get_u8(p, off + 1)?;
            off += 2;
            l -= 2;
            if l < u32::from(pl) + 2 {
                break 'list " (not enough space for P+AL)";
            }
            let al = get_be_u16(p, off + usize::from(pl))?;
            if pt == PT_NLPID && pl == 1 && get_u8(p, off)? == NLPID_IP && al == 4 {
                off += usize::from(pl) + 2;
                l -= u32::from(pl) + 2;
                if l < u32::from(al) {
                    break 'list " (not enough space for A)";
                }
                nd_print!(ndo, "IPv4 ({num}) {}", get_ipaddr_string(ndo, p, off)?)?;
            } else if pt == PT_IEEE_802_2
                && pl == 8
                && get_bytes(p, off, PROT_IPV6.len())? == PROT_IPV6
                && al == 16
            {
                off += usize::from(pl) + 2;
                l -= u32::from(pl) + 2;
                if l < u32::from(al) {
                    break 'list " (not enough space for A)";
                }
                nd_print!(ndo, "IPv6 ({num}) {}", get_ip6addr_string(ndo, p, off)?)?;
            } else {
                // Any other address prints as raw data.
                nd_print!(ndo, "pt=0x{pt:02x}, pl={pl}, pb=")?;
                bytes_print(ndo, p, off, pl.into())?;
                off += usize::from(pl);
                l -= u32::from(pl);
                nd_print!(ndo, ", al={al}, a=")?;
                off += 2;
                l -= 2;
                if l < u32::from(al) {
                    break 'list " (not enough space for A)";
                }
                bytes_print(ndo, p, off, al.into())?;
            }
            off += usize::from(al);
            l -= u32::from(al);
            num -= 1;
            if num != 0 {
                nd_print!(ndo, " ")?;
            }
        }
        if l != 0 {
            nd_print!(ndo, " ({l} bytes of stray data)")?;
        }
        return Ok(());
    };
    nd_print!(ndo, "{error}")?;
    tcheck_len(p, off, l as usize)?;
    Ok(())
}

/// print-cdp.c, cdp_print_prefixes.
fn cdp_print_prefixes(ndo: &mut Netdissect, p: &[u8], l: u32) -> PrintResult {
    if !l.is_multiple_of(5) {
        nd_print!(ndo, " [length {l} is not a multiple of 5]")?;
        tcheck_len(p, 0, l as usize)?;
        return Ok(());
    }
    nd_print!(ndo, " IPv4 Prefixes ({}):", l / 5)?;
    for off in (0..l as usize).step_by(5) {
        let b: Vec<u8> = (off..off + 5)
            .map(|i| get_u8(p, i))
            .collect::<Result<_, _>>()?;
        if let [a, b, c, d, m] = b[..] {
            nd_print!(ndo, " {a}.{b}.{c}.{d}/{m}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], length: u32, vflag: u32) -> (String, bool) {
        let mut out = Vec::new();
        let ok;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ok = cdp_print(&mut ndo, data, length).is_ok();
        }
        (String::from_utf8(out).expect("text"), ok)
    }

    fn packet(tlvs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut data = vec![2, 180, 0x12, 0x34];
        for (t, value) in tlvs {
            data.extend(t.to_be_bytes());
            data.extend((value.len() as u16 + 4).to_be_bytes());
            data.extend(*value);
        }
        data
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-cdp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_cdp.rs"));
        assert_eq!(constants.len(), 11);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(CDP_CAPABILITY_VALUES),
            c_table_values(&source, "cdp_capability_values", &defines)
        );
        // Each line of cdptlvs reads [ index ] = { "name", printer, min, max }.
        let mut seen = 0;
        for line in source.lines().filter(|l| l.contains("] = { \"")) {
            let (index, rest) = line
                .trim()
                .trim_start_matches('[')
                .split_once(']')
                .expect("index");
            let index = match index.trim() {
                "T_DEV_ID" => usize::from(T_DEV_ID),
                hex => usize::from_str_radix(hex.trim_start_matches("0x"), 16).expect("hex"),
            };
            let fields: Vec<&str> = rest
                .trim_start_matches(" = {")
                .trim_end_matches(" },")
                .rsplitn(4, ',')
                .map(str::trim)
                .collect();
            let info = &CDPTLVS[index];
            assert_eq!(info.name, Some(fields[3].trim_matches('"')), "{index}");
            assert_eq!(info.printer.is_some(), fields[2] != "NULL", "{index}");
            assert_eq!(info.min_len.to_string(), fields[1], "{index}");
            assert_eq!(info.max_len.to_string(), fields[0], "{index}");
            seen += 1;
        }
        assert_eq!(
            seen,
            CDPTLVS.iter().filter(|info| info.name.is_some()).count()
        );
    }

    #[test]
    fn terse_output_shows_the_device_id() {
        let data = packet(&[(T_DEV_ID, b"sw1"), (6, b"x"), (4, &[0, 0, 0, 1])]);
        let length = data.len() as u32;
        assert_eq!(
            print(&data, length, 0).0,
            format!("CDPv2, ttl: 180s, Device-ID 'sw1', length {length}")
        );
        let data = packet(&[(T_DEV_ID, b"")]);
        assert_eq!(
            print(&data, 8, 0).0,
            "CDPv2, ttl: 180s, Device-ID '', length 8"
        );
        assert_eq!(print(&data, 3, 0).0, " (packet length 3 < 4) (invalid)");
        assert_eq!(
            print(&data, 6, 0).0,
            "CDPv2, ttl: 180s (remaining packet length 2 < 4) (invalid)"
        );
        assert_eq!(
            print(&data, 7, 0).0,
            "CDPv2, ttl: 180s (remaining packet length 3 < 4) (invalid)"
        );
        let long = packet(&[(T_DEV_ID, b"abc")]);
        assert_eq!(
            print(&long, 10, 0).0,
            "CDPv2, ttl: 180s (TLV length 7 > 6) (invalid)"
        );
        let mut short = data.clone();
        short[7] = 3;
        assert_eq!(
            print(&short, 8, 0).0,
            "CDPv2, ttl: 180s, Device-ID TLV length 3 too short (invalid)"
        );
        assert_eq!(
            print(&short, 8, 1).0,
            "CDPv2, ttl: 180s, checksum: 0x1234 (unverified), length 8\n\t\
             Device-ID (0x01), TLV length: 3 bytes (too short) (invalid)"
        );
        assert_eq!(print(&data[..7], 8, 0), ("CDPv2, ttl: 180s".into(), false));
        let data = packet(&[(T_DEV_ID, b"abc")]);
        assert_eq!(
            print(&data[..10], 11, 0),
            ("CDPv2, ttl: 180s, Device-ID 'ab".into(), false)
        );
    }

    #[test]
    fn verbose_values() {
        let data = packet(&[
            (4, &[0, 0, 0, 0x29]),
            (5, b"a\nb"),
            (0x0a, &[0, 7]),
            (0x0b, &[1]),
            (0x0e, &[1, 0, 5]),
            (0x0f, &[0x20, 0]),
            (0x10, &[0x1d, 0x4c]),
            (0x11, &[0, 0, 5, 0xdc]),
            (0x12, &[0]),
            (0x17, &[2, b'x']),
            (0x08, &[9]),
            (0x0c, &[9]),
            (0x18, &[9]),
            (0x0a, &[9]),
        ]);
        let length = data.len() as u32;
        let (text, ok) = print(&data, length, 1);
        assert!(ok);
        let expected = [
            "\n\tCapability (0x04), value length: 4 bytes: (0x00000029): Router, L2 Switch, IGMP snooping",
            "\n\tVersion String (0x05), value length: 3 bytes: \n\t  a\n\t  b",
            "\n\tNative VLAN ID (0x0a), value length: 2 bytes: 7",
            "\n\tDuplex (0x0b), value length: 1 byte: full",
            "\n\tATA-186 VoIP VLAN assignment (0x0e), value length: 3 bytes: app 1, vlan 5",
            "\n\tATA-186 VoIP VLAN request (0x0f), value length: 2 bytes: unknown 0x2000",
            "\n\tpower consumption (0x10), value length: 2 bytes: 7.50W",
            "\n\tMTU (0x11), value length: 4 bytes: 1500 bytes",
            "\n\tAVVID trust bitmap (0x12), value length: 1 byte: 0x00",
            "\n\tPhysical Location (0x17), value length: 2 bytes: 0x02/x",
            "\n\tProtocol-Hello option (0x08), value length: 1 byte: ",
            "\n\tunknown field type (0x0c), value length: 1 byte: ",
            "\n\tunknown field type (0x18), value length: 1 byte: \n\t  0x0000:  09",
            "\n\tNative VLAN ID (0x0a), value length: 1 byte:  (malformed TLV)\n\t  0x0000:  09",
        ]
        .concat();
        assert_eq!(
            text,
            format!("CDPv2, ttl: 180s, checksum: 0x1234 (unverified), length {length}{expected}")
        );
    }

    #[test]
    fn addresses_and_prefixes() {
        let mut addrs = vec![0, 0, 0, 3, 1, 1, 0xcc, 0, 4, 10, 0, 0, 1];
        addrs.extend([2, 8, 0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd, 0, 16]);
        addrs.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        addrs.extend([9, 1, 0x77, 0, 2, 0xab, 0xcd, 0xee]);
        let data = packet(&[(2, &addrs), (7, &[10, 1, 2, 0, 24]), (7, &[1])]);
        let length = data.len() as u32;
        let (text, ok) = print(&data, length, 1);
        assert!(ok);
        assert!(text.contains(
            ": IPv4 (3) 10.0.0.1 IPv6 (2) 2001:db8::1 pt=0x09, pl=1, pb= 77, al=2, a= ab cd \
             (1 bytes of stray data)\n\t"
        ));
        assert!(text.contains(":  IPv4 Prefixes (1): 10.1.2.0/24\n\t"));
        assert!(text.ends_with(":  [length 1 is not a multiple of 5]"));
        let data = packet(&[(0x16, &[0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10])]);
        let (text, ok) = print(&data, 18, 1);
        assert!(ok);
        assert!(text.ends_with(":  (not enough space for A)"));
        let data = packet(&[(0x16, &[0, 0, 0, 1, 1])]);
        assert!(
            print(&data, 13, 1)
                .0
                .ends_with(":  (not enough space for PT+PL)")
        );
        let data = packet(&[(0x16, &[0, 0, 0])]);
        assert!(
            print(&data, 11, 1)
                .0
                .contains(":  (malformed TLV)\n\t  0x0000: ")
        );
        let data = packet(&[(2, &[0, 0, 0])]);
        assert!(
            print(&data, 11, 1)
                .0
                .ends_with(":  (not enough space for num)")
        );
    }
}
