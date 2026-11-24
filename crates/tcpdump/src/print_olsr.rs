// Copyright (c) 1998-2007 The TCPDUMP project
// Copyright (c) 2009  Florian Forster
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.
//
// Original code by Hannes Gredler <hannes@gredler.at>
// IPv6 additions by Florian Forster <octo at verplant.org>
//
// specification: RFC 3626

//! OLSR, the Optimized Link State Routing Protocol of RFC 3626, after
//! print-olsr.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, Truncated, nd_print, tcheck, trunc_here};
use crate::util_print::{
    mask2plen, mask62plen, nd_print_protocol_caps, nd_printn_get, print_unknown_data, printf_fixed,
    tok2str,
};

const OLSR_HELLO_MSG: u8 = 1;
const OLSR_TC_MSG: u8 = 2;
const OLSR_MID_MSG: u8 = 3;
const OLSR_HNA_MSG: u8 = 4;
const OLSR_POWERINFO_MSG: u8 = 128;
const OLSR_NAMESERVICE_MSG: u8 = 130;
const OLSR_HELLO_LQ_MSG: u8 = 201;
const OLSR_TC_LQ_MSG: u8 = 202;

const OLSR_MSG_VALUES: &[(u8, &str)] = &[
    (OLSR_HELLO_MSG, "Hello"),
    (OLSR_TC_MSG, "TC"),
    (OLSR_MID_MSG, "MID"),
    (OLSR_HNA_MSG, "HNA"),
    (OLSR_POWERINFO_MSG, "Powerinfo"),
    (OLSR_NAMESERVICE_MSG, "Nameservice"),
    (OLSR_HELLO_LQ_MSG, "Hello-LQ"),
    (OLSR_TC_LQ_MSG, "TC-LQ"),
];

/// The sizes of the structures of print-olsr.c. A message header has the
/// address of its originator in the middle.
const OLSR_COMMON_SIZE: usize = 4;
const OLSR_MSG4_SIZE: usize = 12;
const OLSR_MSG6_SIZE: usize = 24;
const OLSR_HELLO_SIZE: usize = 4;
const OLSR_HELLO_LINK_SIZE: usize = 4;
const OLSR_TC_SIZE: usize = 4;
const OLSR_HNA4_SIZE: usize = 8;
const OLSR_HNA6_SIZE: usize = 32;
const OLSR_LQ_NEIGHBOR4_SIZE: usize = 8;
const OLSR_LQ_NEIGHBOR6_SIZE: usize = 20;

/// The flags of a smart gateway, `enum gateway_hna_flags`.
const GW_HNA_FLAG_LINKSPEED: u8 = 1 << 0;
const GW_HNA_FLAG_IPV4: u8 = 1 << 1;
const GW_HNA_FLAG_IPV4_NAT: u8 = 1 << 2;
const GW_HNA_FLAG_IPV6: u8 = 1 << 3;
const GW_HNA_FLAG_IPV6PREFIX: u8 = 1 << 4;

/// The bytes of a smart gateway in the netmask of an HNA entry,
/// `enum gateway_hna_fields`.
const GW_HNA_PAD: usize = 0;
const GW_HNA_FLAGS: usize = 1;
const GW_HNA_UPLINK: usize = 2;
const GW_HNA_DOWNLINK: usize = 3;

const OLSR_LINK_TYPE_VALUES: &[(u8, &str)] = &[
    (0, "Unspecified"),
    (1, "Asymmetric"),
    (2, "Symmetric"),
    (3, "Lost"),
];

const OLSR_NEIGHBOR_TYPE_VALUES: &[(u8, &str)] =
    &[(0, "Not-Neighbor"), (1, "Symmetric"), (2, "Symmetric-MPR")];

const MAX_SMARTGW_SPEED: u32 = 320000000;

/// The speed in kbit/s of a byte with 5 bits of mantissa and 3 bits of
/// exponent. print-olsr.c, deserialize_gw_speed.
fn deserialize_gw_speed(value: u8) -> u32 {
    match value {
        0 => 0,
        u8::MAX => MAX_SMARTGW_SPEED,
        _ => (0..value & 7).fold(u32::from(value >> 3) + 1, |speed, _| speed * 10),
    }
}

/// A time of 4 bits of mantissa and 4 bits of exponent in seconds.
/// print-olsr.c, ME_TO_DOUBLE.
fn me_to_double(me: u8) -> f64 {
    const VTIME_SCALE_FACTOR: f64 = 0.0625;
    VTIME_SCALE_FACTOR * (1.0 + f64::from(me >> 4) / 16.0) * f64::from(1u32 << (me & 0x0f))
}

/// The text of `printf` for `%#06x`, which leaves out the prefix of zero.
fn alt_hex6(value: u16) -> String {
    if value == 0 {
        "000000".to_owned()
    } else {
        format!("{value:#06x}")
    }
}

/// Prints the neighbors of a message with the link quality extensions.
/// print-olsr.c, olsr_print_lq_neighbor4 and olsr_print_lq_neighbor6.
fn olsr_print_lq_neighbor(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    mut hello_len: u32,
    is_ipv6: bool,
) -> Result<(), Goto> {
    let size = if is_ipv6 {
        OLSR_LQ_NEIGHBOR6_SIZE
    } else {
        OLSR_LQ_NEIGHBOR4_SIZE
    };
    let addr_size = size - 4;
    while hello_len as usize >= size {
        tcheck(data, off, size)?;
        let neighbor = if is_ipv6 {
            get_ip6addr_string(ndo, data, off)?
        } else {
            get_ipaddr_string(ndo, data, off)?
        };
        let lq = f64::from(get_u8(data, off + addr_size)?) / 2.55;
        let nlq = f64::from(get_u8(data, off + addr_size + 1)?) / 2.55;
        nd_print!(
            ndo,
            "\n\t      neighbor {neighbor}, link-quality {}%, neighbor-link-quality {}%",
            printf_fixed(lq, 2),
            printf_fixed(nlq, 2)
        )?;
        off += size;
        hello_len -= size as u32;
    }
    Ok(())
}

/// Prints a list of IPv4 neighbors. print-olsr.c, olsr_print_neighbor.
fn olsr_print_neighbor(
    ndo: &mut Netdissect,
    data: &[u8],
    mut off: usize,
    mut hello_len: u32,
) -> PrintResult {
    nd_print!(ndo, "\n\t      neighbor\n\t\t")?;
    // The original means to print 4 neighbors per line, but its counter
    // stays at 1, so all of them go on one line.
    while hello_len >= 4 {
        let neighbor = get_ipaddr_string(ndo, data, off)?;
        nd_print!(ndo, "{neighbor} ")?;
        off += 4;
        hello_len -= 4;
    }
    Ok(())
}

/// Prints an OLSR packet of `length` bytes. print-olsr.c, olsr_print.
pub fn olsr_print(ndo: &mut Netdissect, pptr: &[u8], length: u32, is_ipv6: bool) -> PrintResult {
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| olsr_print_body(ndo, pptr, length, is_ipv6))
}

fn olsr_print_body(
    ndo: &mut Netdissect,
    pptr: &[u8],
    length: u32,
    is_ipv6: bool,
) -> Result<(), Goto> {
    ndo.protocol = "olsr";
    nd_print_protocol_caps(ndo)?;
    nd_print!(ndo, "v{}", if is_ipv6 { 6 } else { 4 })?;
    if (length as usize) < OLSR_COMMON_SIZE {
        return Err(Goto::Trunc);
    }
    tcheck(pptr, 0, OLSR_COMMON_SIZE)?;
    let length = length.min(u32::from(get_be_u16(pptr, 0)?));
    nd_print!(ndo, ", seq 0x{:04x}, length {length}", get_be_u16(pptr, 2)?)?;
    // Without -v only the version is printed.
    if ndo.vflag < 1 {
        return Ok(());
    }

    let (msg_size, addr_size) = if is_ipv6 {
        (OLSR_MSG6_SIZE, 16)
    } else {
        (OLSR_MSG4_SIZE, 4)
    };
    let mut tptr = OLSR_COMMON_SIZE;
    while tptr < length as usize {
        tcheck(pptr, tptr, msg_size)?;
        let msg_type = get_u8(pptr, tptr)?;
        let msg_len = u32::from(get_be_u16(pptr, tptr + 2)?);
        let msg_len_valid = msg_len >= msg_size as u32 && msg_len <= length;
        // The check against an endless loop.
        if msg_type == 0 || msg_len == 0 {
            return Ok(());
        }
        let originator = if is_ipv6 {
            get_ip6addr_string(ndo, pptr, tptr + 4)?
        } else {
            get_ipaddr_string(ndo, pptr, tptr + 4)?
        };
        let after = tptr + 4 + addr_size;
        nd_print!(
            ndo,
            "\n\t{} Message ({:#04x}), originator {originator}, ttl {}, hop {}\
             \n\t  vtime {}s, msg-seq 0x{:04x}, length {msg_len}{}",
            tok2str(OLSR_MSG_VALUES, msg_type).unwrap_or("Unknown"),
            msg_type,
            get_u8(pptr, after)?,
            get_u8(pptr, after + 1)?,
            printf_fixed(me_to_double(get_u8(pptr, tptr + 1)?), 3),
            get_be_u16(pptr, after + 2)?,
            if msg_len_valid { "" } else { " (invalid)" }
        )?;
        if !msg_len_valid {
            return Ok(());
        }
        let msg_tlen = msg_len - msg_size as u32;
        let msg_data = tptr + msg_size;
        match msg_type {
            OLSR_HELLO_MSG | OLSR_HELLO_LQ_MSG => {
                hello_print(ndo, pptr, msg_data, msg_tlen, msg_type, is_ipv6)?;
            }
            OLSR_TC_MSG | OLSR_TC_LQ_MSG => {
                if (msg_tlen as usize) < OLSR_TC_SIZE {
                    return Err(Goto::Trunc);
                }
                tcheck(pptr, msg_data, OLSR_TC_SIZE)?;
                nd_print!(
                    ndo,
                    "\n\t    advertised neighbor seq 0x{:04x}",
                    get_be_u16(pptr, msg_data)?
                )?;
                let (data, tlen) = (msg_data + OLSR_TC_SIZE, msg_tlen - OLSR_TC_SIZE as u32);
                if msg_type == OLSR_TC_MSG {
                    olsr_print_neighbor(ndo, pptr, data, tlen)?;
                } else {
                    olsr_print_lq_neighbor(ndo, pptr, data, tlen, is_ipv6)?;
                }
            }
            OLSR_MID_MSG => {
                let (mut data, mut tlen) = (msg_data, msg_tlen);
                while tlen as usize >= addr_size {
                    tcheck(pptr, data, addr_size)?;
                    let address = if is_ipv6 {
                        get_ip6addr_string(ndo, pptr, data)?
                    } else {
                        get_ipaddr_string(ndo, pptr, data)?
                    };
                    nd_print!(ndo, "\n\t  interface address {address}")?;
                    data += addr_size;
                    tlen -= addr_size as u32;
                }
            }
            OLSR_HNA_MSG => hna_print(ndo, pptr, msg_data, msg_tlen, is_ipv6)?,
            OLSR_NAMESERVICE_MSG => nameservice_print(ndo, pptr, msg_data, msg_tlen, is_ipv6)?,
            // Power information and other types have no printer in the
            // original.
            _ => {
                print_unknown_data(ndo, pptr, msg_data, "\n\t    ", msg_tlen)?;
            }
        }
        tptr += msg_len as usize;
    }
    Ok(())
}

/// Prints a HELLO message with its links. print-olsr.c, olsr_print.
fn hello_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut msg_data: usize,
    mut msg_tlen: u32,
    msg_type: u8,
    is_ipv6: bool,
) -> Result<(), Goto> {
    if (msg_tlen as usize) < OLSR_HELLO_SIZE {
        return Err(Goto::Trunc);
    }
    tcheck(pptr, msg_data, OLSR_HELLO_SIZE)?;
    nd_print!(
        ndo,
        "\n\t  hello-time {}s, MPR willingness {}",
        printf_fixed(me_to_double(get_u8(pptr, msg_data + 2)?), 3),
        get_u8(pptr, msg_data + 3)?
    )?;
    msg_data += OLSR_HELLO_SIZE;
    msg_tlen -= OLSR_HELLO_SIZE as u32;

    let link_size = OLSR_HELLO_LINK_SIZE as u32;
    while msg_tlen >= link_size {
        tcheck(pptr, msg_data, OLSR_HELLO_LINK_SIZE)?;
        let mut hello_len = u32::from(get_be_u16(pptr, msg_data + 2)?);
        let link_code = get_u8(pptr, msg_data)?;
        let hello_len_valid = hello_len <= msg_tlen && hello_len >= link_size;
        nd_print!(
            ndo,
            "\n\t    link-type {}, neighbor-type {}, len {hello_len}{}",
            tok2str(OLSR_LINK_TYPE_VALUES, link_code & 0x3).unwrap_or("Unknown"),
            tok2str(OLSR_NEIGHBOR_TYPE_VALUES, link_code >> 2).unwrap_or("Unknown"),
            if hello_len_valid { "" } else { " (invalid)" }
        )?;
        if !hello_len_valid {
            break;
        }
        msg_data += OLSR_HELLO_LINK_SIZE;
        msg_tlen -= link_size;
        hello_len -= link_size;
        tcheck(pptr, msg_data, hello_len as usize)?;
        if msg_type == OLSR_HELLO_MSG {
            olsr_print_neighbor(ndo, pptr, msg_data, hello_len)?;
        } else {
            olsr_print_lq_neighbor(ndo, pptr, msg_data, hello_len, is_ipv6)?;
        }
        msg_data += hello_len as usize;
        msg_tlen -= hello_len;
    }
    Ok(())
}

/// Prints the networks of an HNA message, where an IPv4 entry may announce
/// a smart gateway. print-olsr.c, olsr_print.
fn hna_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut msg_data: usize,
    mut msg_tlen: u32,
    is_ipv6: bool,
) -> Result<(), Goto> {
    let size = if is_ipv6 {
        OLSR_HNA6_SIZE
    } else {
        OLSR_HNA4_SIZE
    };
    nd_print!(
        ndo,
        "\n\t  Advertised networks (total {})",
        msg_tlen as usize / size
    )?;
    let mut col = 0;
    while msg_tlen as usize >= size {
        tcheck(pptr, msg_data, size)?;
        if is_ipv6 {
            // The original never counts the entries.
            let network = get_ip6addr_string(ndo, pptr, msg_data)?;
            let plen = mask62plen(get_bytes(pptr, msg_data + 16, 16)?);
            nd_print!(ndo, "\n\t    #0: {network}/{plen}")?;
        } else {
            // 4 prefixes per line.
            let indent = if col == 0 { "\n\t    " } else { ", " };
            let network = get_be_u32(pptr, msg_data)?;
            let mask = msg_data + 4;
            let flags = get_u8(pptr, mask + GW_HNA_FLAGS)?;
            if network == 0 && get_u8(pptr, mask + GW_HNA_PAD)? == 0 && flags != 0 {
                let flag = |bit: u8, name| if flags & bit != 0 { name } else { "" };
                let speed = |field| -> Result<u32, Truncated> {
                    if flags & GW_HNA_FLAG_LINKSPEED != 0 {
                        Ok(deserialize_gw_speed(get_u8(pptr, mask + field)?))
                    } else {
                        Ok(0)
                    }
                };
                nd_print!(
                    ndo,
                    "{indent}Smart-Gateway:{}{}{}{}{} {}/{}",
                    flag(GW_HNA_FLAG_LINKSPEED, " LINKSPEED"),
                    flag(GW_HNA_FLAG_IPV4, " IPV4"),
                    flag(GW_HNA_FLAG_IPV4_NAT, " IPV4-NAT"),
                    flag(GW_HNA_FLAG_IPV6, " IPV6"),
                    flag(GW_HNA_FLAG_IPV6PREFIX, " IPv6-PREFIX"),
                    speed(GW_HNA_UPLINK)?,
                    speed(GW_HNA_DOWNLINK)?
                )?;
            } else {
                // A normal route. A mask of ones that are not contiguous
                // gives -1, which the original prints unsigned.
                let address = get_ipaddr_string(ndo, pptr, msg_data)?;
                let plen = mask2plen(get_be_u32(pptr, mask)?) as u32;
                nd_print!(ndo, "{indent}{address}/{plen}")?;
            }
            col = (col + 1) % 4;
        }
        msg_data += size;
        msg_tlen -= size as u32;
    }
    Ok(())
}

/// Prints the names of a name service message. print-olsr.c, olsr_print.
fn nameservice_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    mut msg_data: usize,
    mut msg_tlen: u32,
    is_ipv6: bool,
) -> Result<(), Goto> {
    if msg_tlen < 4 {
        return Err(Goto::Trunc);
    }
    let name_entries = u32::from(get_be_u16(pptr, msg_data + 2)?);
    let addr_size: u32 = if is_ipv6 { 16 } else { 4 };
    let name_entries_valid = name_entries > 0 && name_entries * (4 + addr_size) <= msg_tlen;
    nd_print!(
        ndo,
        "\n\t  Version {}, Entries {name_entries}{}",
        get_be_u16(pptr, msg_data)?,
        if name_entries_valid { "" } else { " (invalid)" }
    )?;
    if !name_entries_valid {
        return Ok(());
    }
    msg_data += 4;
    msg_tlen -= 4;

    for i in 0..name_entries {
        if msg_tlen < 4 {
            break;
        }
        let name_entry_type = get_be_u16(pptr, msg_data)?;
        let name_entry_len = u32::from(get_be_u16(pptr, msg_data + 2)?);
        msg_data += 4;
        msg_tlen -= 4;
        let name_entry_len_valid = name_entry_len > 0 && addr_size + name_entry_len <= msg_tlen;
        nd_print!(
            ndo,
            "\n\t    #{i}: type {}, length {name_entry_len}{}",
            alt_hex6(name_entry_type),
            if name_entry_len_valid {
                ""
            } else {
                " (invalid)"
            }
        )?;
        if !name_entry_len_valid {
            break;
        }
        // The names are padded to 32 bits.
        let padding = (4 - name_entry_len % 4) % 4;
        let entry = addr_size + name_entry_len + padding;
        if msg_tlen < entry {
            return Err(Goto::Trunc);
        }
        tcheck(pptr, msg_data, entry as usize)?;
        let address = if is_ipv6 {
            get_ip6addr_string(ndo, pptr, msg_data)?
        } else {
            get_ipaddr_string(ndo, pptr, msg_data)?
        };
        nd_print!(ndo, ", address {address}, name \"")?;
        nd_printn_get(ndo, pptr, msg_data + addr_size as usize, name_entry_len)?;
        nd_print!(ndo, "\"")?;
        msg_data += entry as usize;
        msg_tlen -= entry;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_eval, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], length: u32, vflag: u32, is_ipv6: bool) -> (String, bool) {
        let mut out = Vec::new();
        let ok;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ok = olsr_print(&mut ndo, data, length, is_ipv6).is_ok();
        }
        (String::from_utf8(out).expect("text"), ok)
    }

    /// An IPv4 packet with the messages `msgs` of the given types and
    /// bodies, each from 10.0.0.1 with vtime 0x01, ttl 2, hop 3 and
    /// sequence 7.
    fn packet4(msgs: &[(u8, &[u8])]) -> Vec<u8> {
        let mut data = vec![0, 0, 0x12, 0x34];
        for &(ty, body) in msgs {
            let len = (OLSR_MSG4_SIZE + body.len()) as u16;
            data.extend_from_slice(&[ty, 0x01]);
            data.extend_from_slice(&len.to_be_bytes());
            data.extend_from_slice(&[10, 0, 0, 1, 2, 3, 0, 7]);
            data.extend_from_slice(body);
        }
        let len = data.len() as u16;
        data.get_mut(..2)
            .expect("header")
            .copy_from_slice(&len.to_be_bytes());
        data
    }

    const HEAD: &str = "OLSRv4, seq 0x1234, length ";

    fn message(name: &str, ty: u8, len: usize) -> String {
        format!(
            "\n\t{name} Message ({ty:#04x}), originator 10.0.0.1, ttl 2, hop 3\
             \n\t  vtime 0.125s, msg-seq 0x0007, length {len}"
        )
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-olsr.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_olsr.rs"));
        let mut checked = 0;
        for (name, value) in constants {
            if name.ends_with("_SIZE") {
                continue;
            }
            // The flags and the fields of a smart gateway are an enum.
            let expected = if name.starts_with("GW_HNA_") {
                let line = source
                    .lines()
                    .find(|line| line.trim_start().starts_with(&format!("{name} ")))
                    .expect(name);
                let expression = line.split_once('=').expect(name).1;
                c_eval(expression.trim().trim_end_matches(','), &defines)
            } else {
                defines.get(name).copied()
            };
            assert_eq!(expected, Some(value), "{name}");
            checked += 1;
        }
        assert_eq!(checked, 18);
        let table = |name| c_table_values(&source, name, &defines);
        assert_eq!(values(OLSR_MSG_VALUES), table("olsr_msg_values"));
        assert_eq!(
            values(OLSR_LINK_TYPE_VALUES),
            table("olsr_link_type_values")
        );
        assert_eq!(
            values(OLSR_NEIGHBOR_TYPE_VALUES),
            table("olsr_neighbor_type_values")
        );
    }

    #[test]
    fn helpers_follow_the_macros() {
        assert_eq!(deserialize_gw_speed(0), 0);
        assert_eq!(deserialize_gw_speed(255), 320000000);
        // A mantissa of 31 + 1 and an exponent of 6.
        assert_eq!(deserialize_gw_speed(0xfe), 32_000_000);
        assert_eq!(deserialize_gw_speed(0x08), 2);
        // 0.0625 * (1 + 15/16) * 2^15.
        assert_eq!(me_to_double(0xff), 3968.0);
        assert_eq!(me_to_double(0x01), 0.125);
        assert_eq!(alt_hex6(0), "000000");
        assert_eq!(alt_hex6(1), "0x0001");
        assert_eq!(mask62plen(&[0xff, 0xff, 0xf0, 0xff]), 20);
        assert_eq!(mask62plen(&[0xff, 0x81, 0xff]), 8);
        assert_eq!(mask62plen(&[0xff; 16]), 128);
    }

    #[test]
    fn terse_output_shows_the_header() {
        let data = packet4(&[(OLSR_MID_MSG, &[10, 0, 0, 5])]);
        assert_eq!(print(&data, 100, 0, false), (format!("{HEAD}20"), true));
        assert_eq!(
            print(data.get(..3).expect("cut"), 3, 0, false),
            ("OLSRv4 [|olsr]".into(), true)
        );
        assert_eq!(
            print(data.get(..3).expect("cut"), 4, 0, true),
            ("OLSRv6 [|olsr]".into(), true)
        );
    }

    #[test]
    fn mid_lists_the_interfaces() {
        let data = packet4(&[(OLSR_MID_MSG, &[10, 0, 0, 5, 10, 0, 0, 6, 9])]);
        let expected = format!(
            "{HEAD}25{}\n\t  interface address 10.0.0.5\n\t  interface address 10.0.0.6",
            message("MID", 3, 21)
        );
        assert_eq!(print(&data, 25, 1, false), (expected, true));
    }

    #[test]
    fn bad_message_lengths_stop_the_loop() {
        let mut data = packet4(&[(OLSR_MID_MSG, &[])]);
        data.splice(6..8, [0, 11]);
        let expected = format!("{HEAD}16{} (invalid)", message("MID", 3, 11));
        assert_eq!(print(&data, 16, 1, false), (expected, true));
        data.splice(7..8, [0]);
        assert_eq!(print(&data, 16, 1, false), (format!("{HEAD}16"), true));
        // The header of a message is cut. Every check of the original goes
        // to the label, which marks the cut and returns normally.
        let data = packet4(&[(OLSR_MID_MSG, &[])]);
        assert_eq!(
            print(data.get(..15).expect("cut"), 16, 1, false),
            (format!("{HEAD}16 [|olsr]"), true)
        );
    }

    #[test]
    fn hello_lists_the_links() {
        // A link to two neighbors, then a link too long for the message.
        let body = [
            0, 0, 0x01, 3, 0x06, 0, 0, 12, 10, 0, 0, 8, 10, 0, 0, 9, 0x01, 0, 0, 9,
        ];
        let data = packet4(&[(OLSR_HELLO_MSG, &body)]);
        let expected = format!(
            "{HEAD}36{}\n\t  hello-time 0.125s, MPR willingness 3\
             \n\t    link-type Symmetric, neighbor-type Symmetric, len 12\
             \n\t      neighbor\n\t\t10.0.0.8 10.0.0.9 \
             \n\t    link-type Asymmetric, neighbor-type Not-Neighbor, len 9 (invalid)",
            message("Hello", 1, 32)
        );
        assert_eq!(print(&data, 36, 1, false), (expected, true));
        let short = packet4(&[(OLSR_HELLO_MSG, &body[..3])]);
        let (out, ok) = print(&short, 19, 1, false);
        assert!(ok && out.ends_with(" [|olsr]"), "{out}");
    }

    #[test]
    fn link_quality_is_a_percentage() {
        let body = [0, 0, 0x01, 3, 0x0b, 0, 0, 12, 10, 0, 0, 8, 255, 128, 0, 0];
        let data = packet4(&[(OLSR_HELLO_LQ_MSG, &body)]);
        let (out, ok) = print(&data, 32, 1, false);
        assert!(ok);
        assert!(out.ends_with(
            "\n\t    link-type Lost, neighbor-type Symmetric-MPR, len 12\
             \n\t      neighbor 10.0.0.8, link-quality 100.00%, neighbor-link-quality 50.20%"
        ));
        let tc = [0, 9, 0, 0, 10, 0, 0, 8, 1, 2, 0, 0];
        let data = packet4(&[(OLSR_TC_LQ_MSG, &tc)]);
        let (out, _) = print(&data, 28, 1, false);
        assert!(out.ends_with(
            "\n\t    advertised neighbor seq 0x0009\
             \n\t      neighbor 10.0.0.8, link-quality 0.39%, neighbor-link-quality 0.78%"
        ));
    }

    #[test]
    fn hna_shows_routes_and_smart_gateways() {
        let mut body = vec![10, 1, 0, 0, 255, 255, 0, 0, 10, 2, 0, 0, 255, 0, 255, 0];
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0x1f, 0xfe, 0x08]);
        let data = packet4(&[(OLSR_HNA_MSG, &body)]);
        let expected = format!(
            "{HEAD}40{}\n\t  Advertised networks (total 3)\
             \n\t    10.1.0.0/16, 10.2.0.0/4294967295, \
             Smart-Gateway: LINKSPEED IPV4 IPV4-NAT IPV6 IPv6-PREFIX 32000000/2",
            message("HNA", 4, 36)
        );
        assert_eq!(print(&data, 40, 1, false), (expected, true));
    }

    #[test]
    fn nameservice_shows_the_names() {
        let body = [0, 1, 0, 1, 0, 0, 0, 3, 10, 0, 0, 4, b'a', b'b', b'c', 0];
        let data = packet4(&[(OLSR_NAMESERVICE_MSG, &body)]);
        let expected = format!(
            "{HEAD}32{}\n\t  Version 1, Entries 1\
             \n\t    #0: type 000000, length 3, address 10.0.0.4, name \"abc\"",
            message("Nameservice", 130, 28)
        );
        assert_eq!(print(&data, 32, 1, false), (expected, true));
        // The padding of the name is missing.
        let data = packet4(&[(OLSR_NAMESERVICE_MSG, &body[..15])]);
        let (out, ok) = print(&data, 31, 1, false);
        assert!(ok && out.ends_with(" [|olsr]"), "{out}");
        let data = packet4(&[(OLSR_NAMESERVICE_MSG, &body[..4])]);
        let (out, ok) = print(&data, 20, 1, false);
        assert!(ok && out.ends_with("Version 1, Entries 1 (invalid)"));
    }

    #[test]
    fn other_messages_are_dumped() {
        let data = packet4(&[(OLSR_POWERINFO_MSG, &[1, 2])]);
        let (out, ok) = print(&data, 18, 1, false);
        assert!(ok);
        assert!(out.ends_with("\n\t    0x0000:  0102"), "{out}");
    }
}
