// Copyright (c) 1998-2006 The TCPDUMP project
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
// Original code by Hannes Gredler (hannes@gredler.at)
//! IEEE 802.1ag Connectivity Fault Management (CFM). print-cfm.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_etheraddr_string, get_ip6addr_string, get_ipaddr_string};
use crate::af::{AF_VALUES, AFNUM_INET, AFNUM_INET6};
use crate::extract::{get_be_u16, get_be_u24, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::oui::OUI_VALUES;
use crate::print_ascii::hex_print;
use crate::util_print::{
    bittok2str_or, nd_printjnp, print_unknown_data, printf_fixed, tok2str, tok2str_or_else,
};

const CFM_VERSION: u8 = 0;

const CFM_OPCODE_CCM: u8 = 1;
const CFM_OPCODE_LBR: u8 = 2;
const CFM_OPCODE_LBM: u8 = 3;
const CFM_OPCODE_LTR: u8 = 4;
const CFM_OPCODE_LTM: u8 = 5;

const CFM_OPCODE_VALUES: &[(u8, &str)] = &[
    (CFM_OPCODE_CCM, "Continuity Check Message"),
    (CFM_OPCODE_LBR, "Loopback Reply"),
    (CFM_OPCODE_LBM, "Loopback Message"),
    (CFM_OPCODE_LTR, "Linktrace Reply"),
    (CFM_OPCODE_LTM, "Linktrace Message"),
];

/// The CCM intervals in seconds, as the floats of the original.
const CCM_INTERVAL_BASE: [f32; 8] = [0.0, 0.003333, 0.01, 0.1, 1.0, 10.0, 60.0, 600.0];
const CCM_INTERVAL_MIN_MULTIPLIER: f64 = 3.25;
const CCM_INTERVAL_MAX_MULTIPLIER: f64 = 3.5;

const CFM_CCM_RDI_FLAG: u8 = 0x80;

const CFM_CCM_MD_FORMAT_8021: u8 = 0;
const CFM_CCM_MD_FORMAT_NONE: u8 = 1;
const CFM_CCM_MD_FORMAT_DNS: u8 = 2;
const CFM_CCM_MD_FORMAT_MAC: u8 = 3;
const CFM_CCM_MD_FORMAT_CHAR: u8 = 4;

const CFM_MD_NAMEFORMAT_VALUES: &[(u8, &str)] = &[
    (CFM_CCM_MD_FORMAT_8021, "IEEE 802.1"),
    (CFM_CCM_MD_FORMAT_NONE, "No MD Name present"),
    (CFM_CCM_MD_FORMAT_DNS, "DNS string"),
    (CFM_CCM_MD_FORMAT_MAC, "MAC + 16Bit Integer"),
    (CFM_CCM_MD_FORMAT_CHAR, "Character string"),
];

const CFM_CCM_MA_FORMAT_8021: u8 = 0;
const CFM_CCM_MA_FORMAT_VID: u8 = 1;
const CFM_CCM_MA_FORMAT_CHAR: u8 = 2;
const CFM_CCM_MA_FORMAT_INT: u8 = 3;
const CFM_CCM_MA_FORMAT_VPN: u8 = 4;

const CFM_MA_NAMEFORMAT_VALUES: &[(u8, &str)] = &[
    (CFM_CCM_MA_FORMAT_8021, "IEEE 802.1"),
    (CFM_CCM_MA_FORMAT_VID, "Primary VID"),
    (CFM_CCM_MA_FORMAT_CHAR, "Character string"),
    (CFM_CCM_MA_FORMAT_INT, "16Bit Integer"),
    (CFM_CCM_MA_FORMAT_VPN, "RFC2685 VPN-ID"),
];

const CFM_LTM_FLAG_VALUES: &[(u8, &str)] = &[(0x80, "Use Forwarding-DB only")];

const CFM_LTR_FLAG_VALUES: &[(u8, &str)] = &[
    (0x80, "UseFDB Only"),
    (0x40, "FwdYes"),
    (0x20, "Terminal MEP"),
];

const CFM_LTR_REPLAY_ACTION_VALUES: &[(u8, &str)] =
    &[(1, "Exact Match"), (2, "Filtering DB"), (3, "MIP CCM DB")];

const CFM_TLV_END: u8 = 0;
const CFM_TLV_SENDER_ID: u8 = 1;
const CFM_TLV_PORT_STATUS: u8 = 2;
const CFM_TLV_INTERFACE_STATUS: u8 = 3;
const CFM_TLV_DATA: u8 = 4;
const CFM_TLV_REPLY_INGRESS: u8 = 5;
const CFM_TLV_REPLY_EGRESS: u8 = 6;
const CFM_TLV_PRIVATE: u8 = 31;

const CFM_TLV_VALUES: &[(u8, &str)] = &[
    (CFM_TLV_END, "End"),
    (CFM_TLV_SENDER_ID, "Sender ID"),
    (CFM_TLV_PORT_STATUS, "Port status"),
    (CFM_TLV_INTERFACE_STATUS, "Interface status"),
    (CFM_TLV_DATA, "Data"),
    (CFM_TLV_REPLY_INGRESS, "Reply Ingress"),
    (CFM_TLV_REPLY_EGRESS, "Reply Egress"),
    (CFM_TLV_PRIVATE, "Organization Specific"),
];

const CFM_TLV_PORT_STATUS_VALUES: &[(u8, &str)] = &[(1, "Blocked"), (2, "Up")];

const CFM_TLV_INTERFACE_STATUS_VALUES: &[(u8, &str)] = &[
    (1, "Up"),
    (2, "Down"),
    (3, "Testing"),
    (5, "Dormant"),
    (6, "not present"),
    (7, "lower Layer down"),
];

const CFM_CHASSIS_ID_CHASSIS_COMPONENT: u8 = 1;
const CFM_CHASSIS_ID_INTERFACE_ALIAS: u8 = 2;
const CFM_CHASSIS_ID_PORT_COMPONENT: u8 = 3;
const CFM_CHASSIS_ID_MAC_ADDRESS: u8 = 4;
const CFM_CHASSIS_ID_NETWORK_ADDRESS: u8 = 5;
const CFM_CHASSIS_ID_INTERFACE_NAME: u8 = 6;
const CFM_CHASSIS_ID_LOCAL: u8 = 7;

const CFM_TLV_SENDERID_CHASSISID_VALUES: &[(u8, &str)] = &[
    (0, "Reserved"),
    (CFM_CHASSIS_ID_CHASSIS_COMPONENT, "Chassis component"),
    (CFM_CHASSIS_ID_INTERFACE_ALIAS, "Interface alias"),
    (CFM_CHASSIS_ID_PORT_COMPONENT, "Port component"),
    (CFM_CHASSIS_ID_MAC_ADDRESS, "MAC address"),
    (CFM_CHASSIS_ID_NETWORK_ADDRESS, "Network address"),
    (CFM_CHASSIS_ID_INTERFACE_NAME, "Interface name"),
    (CFM_CHASSIS_ID_LOCAL, "Locally assigned"),
];

/// The sizes of the structures of the original.
struct Size;

impl Size {
    const COMMON_HEADER: u32 = 4;
    const CCM: u32 = 70;
    const CCM_NAMES: u32 = 48;
    const LTM: u32 = 17;
    const LTR: u32 = 6;
    const TLV_HEADER: u32 = 3;
}

/// Prints a network address of `length` bytes at `off` and returns whether
/// the TLV needs a hex dump. print-cfm.c, cfm_network_addr_print.
fn cfm_network_addr_print(
    ndo: &mut Netdissect,
    data: &[u8],
    off: usize,
    length: u32,
) -> Result<bool, Stop> {
    // 802.1ab gives the address family a single octet.
    if length < 1 {
        nd_print!(ndo, "\n\t  Network Address Type (invalid, no data")?;
        return Ok(false);
    }
    let network_addr_type = get_u8(data, off)?;
    nd_print!(
        ndo,
        "\n\t  Network Address Type {} ({network_addr_type})",
        tok2str(AF_VALUES, u16::from(network_addr_type)).unwrap_or("Unknown")
    )?;
    let (want, addr) = match u16::from(network_addr_type) {
        AFNUM_INET => (4, "IPv4"),
        AFNUM_INET6 => (16, "IPv6"),
        _ => return Ok(true),
    };
    if length != 1 + want {
        nd_print!(ndo, "(invalid {addr} address length {})", length - 1)?;
        return Ok(true);
    }
    let text = if want == 4 {
        get_ipaddr_string(ndo, data, off + 1)?
    } else {
        get_ip6addr_string(ndo, data, off + 1)?
    };
    nd_print!(ndo, ", {text}")?;
    Ok(false)
}

/// Prints the body of a Continuity Check Message at `off`. False means the
/// original returns from the printer. print-cfm.c, cfm_print.
fn ccm_print(ndo: &mut Netdissect, data: &[u8], off: usize, flags: u8) -> Result<bool, Stop> {
    let ccm_interval = flags & 0x07;
    let rdi = if flags & CFM_CCM_RDI_FLAG != 0 {
        ", RDI"
    } else {
        ""
    };
    nd_print!(ndo, ", Flags [CCM Interval {ccm_interval}{rdi}]")?;
    if ccm_interval != 0 {
        // The original multiplies the float by a double.
        let base = CCM_INTERVAL_BASE
            .get(usize::from(ccm_interval))
            .map_or(0.0, |&b| f64::from(b));
        nd_print!(
            ndo,
            "\n\t  CCM Interval {}s, min CCM Lifetime {}s, max CCM Lifetime {}s",
            printf_fixed(base, 3),
            printf_fixed(base * CCM_INTERVAL_MIN_MULTIPLIER, 3),
            printf_fixed(base * CCM_INTERVAL_MAX_MULTIPLIER, 3)
        )?;
    }
    nd_print!(
        ndo,
        "\n\t  Sequence Number 0x{:08x}, MA-End-Point-ID 0x{:04x}",
        get_be_u32(data, off)?,
        get_be_u16(data, off + 4)?
    )?;

    let mut namesp = off + 6;
    let mut names_data_remaining = Size::CCM_NAMES;

    let md_nameformat = get_u8(data, namesp)?;
    namesp += 1;
    names_data_remaining -= 1;
    let md_format_name = tok2str(CFM_MD_NAMEFORMAT_VALUES, md_nameformat).unwrap_or("Unknown");
    if md_nameformat != CFM_CCM_MD_FORMAT_NONE {
        let md_namelength = u32::from(get_u8(data, namesp)?);
        namesp += 1;
        names_data_remaining -= 1;
        nd_print!(
            ndo,
            "\n\t  MD Name Format {md_format_name} ({md_nameformat}), MD Name length {md_namelength}"
        )?;
        // Leaves room for the MA name format, its length and one byte of it.
        if md_namelength > names_data_remaining - 3 {
            nd_print!(ndo, " (too large, must be <= {})", names_data_remaining - 2)?;
            return Ok(false);
        }
        nd_print!(ndo, "\n\t  MD Name: ")?;
        match md_nameformat {
            CFM_CCM_MD_FORMAT_DNS | CFM_CCM_MD_FORMAT_CHAR => {
                nd_printjnp(ndo, data, namesp, md_namelength)?;
            }
            CFM_CCM_MD_FORMAT_MAC => {
                if md_namelength == 6 {
                    let mac = get_etheraddr_string(ndo, data, namesp)?;
                    nd_print!(ndo, "\n\t  MAC {mac}")?;
                } else {
                    nd_print!(ndo, "\n\t  MAC (length invalid)")?;
                }
            }
            _ => {
                print_unknown_data(ndo, data, namesp, "\n\t    ", md_namelength)?;
            }
        }
        namesp += md_namelength as usize;
        names_data_remaining -= md_namelength;
    } else {
        nd_print!(
            ndo,
            "\n\t  MD Name Format {md_format_name} ({md_nameformat})"
        )?;
    }

    let ma_nameformat = get_u8(data, namesp)?;
    let ma_namelength = u32::from(get_u8(data, namesp + 1)?);
    namesp += 2;
    names_data_remaining -= 2;
    nd_print!(
        ndo,
        "\n\t  MA Name-Format {} ({ma_nameformat}), MA name length {ma_namelength}",
        tok2str(CFM_MA_NAMEFORMAT_VALUES, ma_nameformat).unwrap_or("Unknown")
    )?;
    if ma_namelength > names_data_remaining {
        nd_print!(ndo, " (too large, must be <= {names_data_remaining})")?;
        return Ok(false);
    }
    nd_print!(ndo, "\n\t  MA Name: ")?;
    if ma_nameformat == CFM_CCM_MA_FORMAT_CHAR {
        nd_printjnp(ndo, data, namesp, ma_namelength)?;
    } else {
        print_unknown_data(ndo, data, namesp, "\n\t    ", ma_namelength)?;
    }
    Ok(true)
}

/// Where the Sender ID TLV leaves the loop over the TLVs.
enum SenderIdEnd {
    /// The TLV ends normally, with a hex dump when true.
    Dump(bool),
    /// The original jumps to the next TLV without a hex dump.
    NextTlv,
    /// The original returns from the printer.
    Return,
}

/// Prints a Sender ID TLV. `tptr`, `tlen` and `tlv_len` move over the
/// fields as in the original, so the rest of the TLV is skipped from where
/// the fields end. print-cfm.c, cfm_print.
fn sender_id_print(
    ndo: &mut Netdissect,
    data: &[u8],
    tptr: &mut usize,
    tlen: &mut u32,
    tlv_len: &mut u32,
) -> Result<SenderIdEnd, Stop> {
    if *tlv_len < 1 {
        nd_print!(ndo, " (too short, must be >= 1)")?;
        return Ok(SenderIdEnd::NextTlv);
    }
    let mut hexdump = false;

    // IEEE 802.1Q-2014 Section 21.5.3.1.
    let chassis_id_length = u32::from(get_u8(data, *tptr)?);
    *tptr += 1;
    *tlen -= 1;
    *tlv_len -= 1;
    if chassis_id_length != 0 {
        if *tlv_len < 1 {
            nd_print!(ndo, "\n\t  (TLV too short)")?;
            return Ok(SenderIdEnd::NextTlv);
        }
        // The type stays under tptr, only the length of the TLV counts it.
        let chassis_id_type = get_u8(data, *tptr)?;
        *tlv_len -= 1;
        nd_print!(
            ndo,
            "\n\t  Chassis-ID Type {} ({chassis_id_type}), Chassis-ID length {chassis_id_length}",
            tok2str(CFM_TLV_SENDERID_CHASSISID_VALUES, chassis_id_type).unwrap_or("Unknown")
        )?;
        if *tlv_len < chassis_id_length {
            nd_print!(ndo, "\n\t  (TLV too short)")?;
            return Ok(SenderIdEnd::NextTlv);
        }
        let id = *tptr + 1;
        match chassis_id_type {
            CFM_CHASSIS_ID_MAC_ADDRESS => {
                if chassis_id_length == 6 {
                    let mac = get_etheraddr_string(ndo, data, id)?;
                    nd_print!(ndo, "\n\t  MAC {mac}")?;
                } else {
                    nd_print!(ndo, " (invalid MAC address length)")?;
                    hexdump = true;
                }
            }
            CFM_CHASSIS_ID_NETWORK_ADDRESS => {
                hexdump |= cfm_network_addr_print(ndo, data, id, chassis_id_length)?;
            }
            CFM_CHASSIS_ID_INTERFACE_NAME
            | CFM_CHASSIS_ID_INTERFACE_ALIAS
            | CFM_CHASSIS_ID_LOCAL
            | CFM_CHASSIS_ID_CHASSIS_COMPONENT
            | CFM_CHASSIS_ID_PORT_COMPONENT => nd_printjnp(ndo, data, id, chassis_id_length)?,
            _ => hexdump = true,
        }
        *tlv_len -= chassis_id_length;
        *tptr += 1 + chassis_id_length as usize;
        *tlen -= 1 + chassis_id_length;
    }

    // IEEE 802.1Q-2014 Section 21.5.3.4. The management address is there
    // only when the TLV has room for it.
    if *tlv_len == 0 {
        return Ok(SenderIdEnd::Dump(hexdump));
    }
    let domain_length = u32::from(get_u8(data, *tptr)?);
    *tptr += 1;
    *tlen -= 1;
    *tlv_len -= 1;
    nd_print!(
        ndo,
        "\n\t  Management Address Domain Length {domain_length}"
    )?;
    if domain_length == 0 {
        return Ok(SenderIdEnd::Dump(hexdump));
    }
    if *tlv_len < domain_length {
        nd_print!(ndo, "\n\t  (TLV too short)")?;
        return Ok(SenderIdEnd::NextTlv);
    }
    *tlv_len -= domain_length;
    let domain = get_bytes(data, *tptr, domain_length as usize)?;
    hex_print(
        ndo,
        "\n\t  Management Address Domain: ",
        domain,
        domain_length,
    )?;
    *tptr += domain_length as usize;
    *tlen -= domain_length;

    // IEEE 802.1Q-2014 Section 21.5.3.6.
    if *tlv_len < 1 {
        nd_print!(ndo, " (Management Address Length is missing)")?;
        return Ok(SenderIdEnd::Dump(true));
    }
    let addr_length = u32::from(get_u8(data, *tptr)?);
    *tptr += 1;
    *tlen -= 1;
    *tlv_len -= 1;
    nd_print!(ndo, "\n\t  Management Address Length {addr_length}")?;
    if addr_length != 0 {
        if *tlv_len < addr_length {
            nd_print!(ndo, "\n\t  (TLV too short)")?;
            return Ok(SenderIdEnd::Return);
        }
        *tlv_len -= addr_length;
        let addr = get_bytes(data, *tptr, addr_length as usize)?;
        hex_print(ndo, "\n\t  Management Address: ", addr, addr_length)?;
        *tptr += addr_length as usize;
        *tlen -= addr_length;
    }
    Ok(SenderIdEnd::Dump(hexdump))
}

/// The end of the original for a packet shorter than its fields.
fn tooshort(ndo: &mut Netdissect) -> PrintResult {
    nd_print!(ndo, "\n\t\t packet is too short")
}

/// print-cfm.c, cfm_print.
pub fn cfm_print(ndo: &mut Netdissect, pptr: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "cfm";
    if length < Size::COMMON_HEADER {
        return tooshort(ndo);
    }
    tcheck_len(pptr, 0, Size::COMMON_HEADER as usize)?;

    let mdlevel_version = get_u8(pptr, 0)?;
    let version = mdlevel_version & 0x1f;
    if version != CFM_VERSION {
        return nd_print!(ndo, "CFMv{version} not supported, length {length}");
    }
    let opcode = get_u8(pptr, 1)?;
    nd_print!(
        ndo,
        "CFMv{version} {}, MD Level {}, length {length}",
        tok2str_or_else(CFM_OPCODE_VALUES, opcode, |v| format!("unknown ({v})")),
        (mdlevel_version & 0xe0) >> 5
    )?;
    if ndo.vflag < 1 {
        return Ok(());
    }

    let flags = get_u8(pptr, 2)?;
    let first_tlv_offset = u32::from(get_u8(pptr, 3)?);
    nd_print!(ndo, "\n\tFirst TLV offset {first_tlv_offset}")?;

    let mut tptr = Size::COMMON_HEADER as usize;
    let mut tlen = length - Size::COMMON_HEADER;
    if first_tlv_offset > tlen {
        return nd_print!(ndo, " (too large, must be <= {tlen})");
    }

    match opcode {
        CFM_OPCODE_CCM | CFM_OPCODE_LTM | CFM_OPCODE_LTR => {
            let (size, which) = match opcode {
                CFM_OPCODE_CCM => (Size::CCM, 1),
                CFM_OPCODE_LTM => (Size::LTM, 4),
                _ => (Size::LTR, 5),
            };
            if first_tlv_offset < size {
                return nd_print!(ndo, " (too small {which}, must be >= {size})");
            }
            if tlen < size {
                return tooshort(ndo);
            }
            tcheck_len(pptr, tptr, size as usize)?;
            match opcode {
                CFM_OPCODE_CCM => {
                    if !ccm_print(ndo, pptr, tptr, flags)? {
                        return Ok(());
                    }
                }
                CFM_OPCODE_LTM => {
                    nd_print!(
                        ndo,
                        ", Flags [{}]",
                        bittok2str_or(CFM_LTM_FLAG_VALUES, u32::from(flags), "none")
                    )?;
                    nd_print!(
                        ndo,
                        "\n\t  Transaction-ID 0x{:08x}, ttl {}",
                        get_be_u32(pptr, tptr)?,
                        get_u8(pptr, tptr + 4)?
                    )?;
                    let original = get_etheraddr_string(ndo, pptr, tptr + 5)?;
                    let target = get_etheraddr_string(ndo, pptr, tptr + 11)?;
                    nd_print!(ndo, "\n\t  Original-MAC {original}, Target-MAC {target}")?;
                }
                _ => {
                    nd_print!(
                        ndo,
                        ", Flags [{}]",
                        bittok2str_or(CFM_LTR_FLAG_VALUES, u32::from(flags), "none")
                    )?;
                    nd_print!(
                        ndo,
                        "\n\t  Transaction-ID 0x{:08x}, ttl {}",
                        get_be_u32(pptr, tptr)?,
                        get_u8(pptr, tptr + 4)?
                    )?;
                    let replay_action = get_u8(pptr, tptr + 5)?;
                    nd_print!(
                        ndo,
                        "\n\t  Replay-Action {} ({replay_action})",
                        tok2str(CFM_LTR_REPLAY_ACTION_VALUES, replay_action).unwrap_or("Unknown")
                    )?;
                }
            }
        }
        // No decoder for the loopback messages and the unknown ones, so
        // everything up to the TLVs goes to a hex dump.
        _ => {
            print_unknown_data(ndo, pptr, tptr, "\n\t  ", tlen - first_tlv_offset)?;
        }
    }

    tptr += first_tlv_offset as usize;
    tlen -= first_tlv_offset;

    while tlen > 0 {
        let tlv_type = get_u8(pptr, tptr)?;
        nd_print!(
            ndo,
            "\n\t{} TLV (0x{tlv_type:02x})",
            tok2str(CFM_TLV_VALUES, tlv_type).unwrap_or("Unknown")
        )?;
        // The End TLV has no length.
        if tlv_type == CFM_TLV_END {
            return Ok(());
        }
        if tlen < Size::TLV_HEADER {
            return tooshort(ndo);
        }
        tcheck_len(pptr, tptr, Size::TLV_HEADER as usize)?;
        let mut tlv_len = u32::from(get_be_u16(pptr, tptr + 1)?);
        nd_print!(ndo, ", length {tlv_len}")?;
        tptr += Size::TLV_HEADER as usize;
        tlen -= Size::TLV_HEADER;
        let tlv_ptr = tptr;
        if tlen < tlv_len {
            return tooshort(ndo);
        }
        tcheck_len(pptr, tptr, tlv_len as usize)?;

        let hexdump = match tlv_type {
            CFM_TLV_PORT_STATUS | CFM_TLV_INTERFACE_STATUS => {
                if tlv_len < 1 {
                    return nd_print!(ndo, " (too short, must be >= 1)");
                }
                let table = if tlv_type == CFM_TLV_PORT_STATUS {
                    CFM_TLV_PORT_STATUS_VALUES
                } else {
                    CFM_TLV_INTERFACE_STATUS_VALUES
                };
                let status = get_u8(pptr, tptr)?;
                nd_print!(
                    ndo,
                    ", Status: {} ({status})",
                    tok2str(table, status).unwrap_or("Unknown")
                )?;
                false
            }
            CFM_TLV_PRIVATE => {
                if tlv_len < 4 {
                    return nd_print!(ndo, " (too short, must be >= 4)");
                }
                let oui = get_be_u24(pptr, tptr)?;
                nd_print!(
                    ndo,
                    ", Vendor: {} ({oui}), Sub-Type {}",
                    tok2str(OUI_VALUES, oui).unwrap_or("Unknown"),
                    get_u8(pptr, tptr + 3)?
                )?;
                true
            }
            CFM_TLV_SENDER_ID => {
                match sender_id_print(ndo, pptr, &mut tptr, &mut tlen, &mut tlv_len)? {
                    SenderIdEnd::Dump(hexdump) => hexdump,
                    SenderIdEnd::NextTlv => {
                        tptr += tlv_len as usize;
                        tlen -= tlv_len;
                        continue;
                    }
                    SenderIdEnd::Return => return Ok(()),
                }
            }
            // The data and reply TLVs have no decoder in the original.
            _ => true,
        };
        if hexdump || ndo.vflag > 1 {
            print_unknown_data(ndo, pptr, tlv_ptr, "\n\t  ", tlv_len)?;
        }
        tptr += tlv_len as usize;
        tlen -= tlv_len;
    }
    Ok(())
}

#[cfg(test)]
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
            ok = cfm_print(&mut ndo, data, length).is_ok();
        }
        (String::from_utf8(out).expect("text"), ok)
    }

    #[test]
    fn prints_the_sender_id_of_the_test_capture() {
        // cfm_sender_id-oobr.out, with an unknown opcode and a short MAC.
        let mut data = vec![0x00, 0xff, 0x00, 0x00];
        data.extend_from_slice(&[0xff, 0, 0, 1, 0, 4, 1, 4, 0x9a, 0, 0, 0x0c, 0xfb]);
        let expected = "CFMv0 unknown (255), MD Level 0, length 65556\n\
            \tFirst TLV offset 0\n\
            \t  0x0000:  ff00 0001 0004 0104 9a00 000c fb\n\
            \tUnknown TLV (0xff), length 0\n\
            \tSender ID TLV (0x01), length 4\n\
            \t  Chassis-ID Type MAC address (4), Chassis-ID length 1 (invalid MAC address length)\n\
            \t  Management Address Domain Length 0\n\
            \tEnd TLV (0x00)";
        assert_eq!(print(&data, 65556, 1), (expected.to_owned(), true));
    }

    #[test]
    fn checks_the_header() {
        assert_eq!(
            print(&[0xe0, 3, 0, 0], 4, 0).0,
            "CFMv0 Loopback Message, MD Level 7, length 4"
        );
        assert_eq!(
            print(&[0x01, 3, 0, 0], 4, 1).0,
            "CFMv1 not supported, length 4"
        );
        assert_eq!(print(&[0, 3], 2, 1).0, "\n\t\t packet is too short");
        assert_eq!(
            print(&[0, 4, 0, 9, 0, 0], 6, 1).0,
            "CFMv0 Linktrace Reply, MD Level 0, length 6\n\tFirst TLV offset 9 (too large, must be <= 2)"
        );
        assert_eq!(
            print(&[0, 4, 0, 5, 0, 0, 0, 0, 0], 9, 1).0,
            "CFMv0 Linktrace Reply, MD Level 0, length 9\n\tFirst TLV offset 5 (too small 5, must be >= 6)"
        );
        // A captured header that stops before its last byte.
        let (out, ok) = print(&[0, 1, 0], 4, 1);
        assert_eq!((out.as_str(), ok), ("", false));
    }

    fn ccm(flags: u8, names: &[u8]) -> Vec<u8> {
        let mut data = vec![0x40, CFM_OPCODE_CCM, flags, 70];
        data.extend_from_slice(&[0, 0, 0, 5, 0, 7]);
        data.extend_from_slice(names);
        data.resize(4 + 70, 0);
        data
    }

    #[test]
    fn prints_a_continuity_check() {
        let data = ccm(0x81, &[2, 3, b'a', b'b', b'c', 2, 2, b'x', b'y']);
        // 0.003333 times 3.25 and 3.5 round up in the third decimal.
        let expected = "CFMv0 Continuity Check Message, MD Level 2, length 74\n\
            \tFirst TLV offset 70, Flags [CCM Interval 1, RDI]\n\
            \t  CCM Interval 0.003s, min CCM Lifetime 0.011s, max CCM Lifetime 0.012s\n\
            \t  Sequence Number 0x00000005, MA-End-Point-ID 0x0007\n\
            \t  MD Name Format DNS string (2), MD Name length 3\n\
            \t  MD Name: abc\n\
            \t  MA Name-Format Character string (2), MA name length 2\n\
            \t  MA Name: xy";
        assert_eq!(print(&data, 74, 1), (expected.to_owned(), true));

        let data = ccm(4, &[1, 3, 2, 0xab, 0xcd]);
        let expected = "CFMv0 Continuity Check Message, MD Level 2, length 74\n\
            \tFirst TLV offset 70, Flags [CCM Interval 4]\n\
            \t  CCM Interval 1.000s, min CCM Lifetime 3.250s, max CCM Lifetime 3.500s\n\
            \t  Sequence Number 0x00000005, MA-End-Point-ID 0x0007\n\
            \t  MD Name Format No MD Name present (1)\n\
            \t  MA Name-Format 16Bit Integer (3), MA name length 2\n\
            \t  MA Name: \n\t    0x0000:  abcd";
        assert_eq!(print(&data, 74, 1).0, expected);

        // The MD name leaves 43 bytes, and the MA name 46 less the MD name.
        let long_md = print(&ccm(0, &[4, 44]), 74, 1).0;
        assert!(
            long_md.ends_with("MD Name length 44 (too large, must be <= 44)"),
            "{long_md}"
        );
        let long_ma = print(&ccm(0, &[1, 2, 46]), 74, 1).0;
        assert!(
            long_ma.ends_with("MA name length 46 (too large, must be <= 45)"),
            "{long_ma}"
        );
        let mac = print(&ccm(0, &[3, 6, 0, 1, 2, 3, 4, 5, 2, 0]), 74, 1).0;
        assert!(
            mac.contains("MD Name: \n\t  MAC 00:01:02:03:04:05\n"),
            "{mac}"
        );
        // The capture stops inside the message.
        let mut short = ccm(0, &[]);
        short.truncate(60);
        let (out, ok) = print(&short, 74, 1);
        assert!(!ok && out.ends_with("First TLV offset 70"), "{out}");
    }

    #[test]
    fn prints_a_linktrace_message() {
        let mut data = vec![0, CFM_OPCODE_LTM, 0x80, 17, 1, 2, 3, 4, 9];
        data.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        data.push(0);
        let expected = "CFMv0 Linktrace Message, MD Level 0, length 22\n\
            \tFirst TLV offset 17, Flags [Use Forwarding-DB only]\n\
            \t  Transaction-ID 0x01020304, ttl 9\n\
            \t  Original-MAC 00:01:02:03:04:05, Target-MAC 06:07:08:09:0a:0b\n\
            \tEnd TLV (0x00)";
        assert_eq!(print(&data, 22, 1), (expected.to_owned(), true));
    }

    #[test]
    fn prints_the_tlvs_of_a_linktrace_reply() {
        let mut data = vec![0, CFM_OPCODE_LTR, 0x60, 6, 1, 2, 3, 4, 9, 1];
        data.extend_from_slice(&[CFM_TLV_PORT_STATUS, 0, 1, 2]);
        data.extend_from_slice(&[CFM_TLV_INTERFACE_STATUS, 0, 1, 4]);
        data.extend_from_slice(&[CFM_TLV_PRIVATE, 0, 5, 0, 0, 0x0c, 1, 0xff]);
        // A network address and a management address domain and address.
        data.extend_from_slice(&[CFM_TLV_SENDER_ID, 0, 12, 5, 5, 1, 10, 0, 0, 1]);
        data.extend_from_slice(&[2, 0x2b, 0x06, 1, 7]);
        data.extend_from_slice(&[CFM_TLV_DATA, 0, 2, 0xde, 0xad]);
        let length = data.len() as u32;
        let expected = format!(
            "CFMv0 Linktrace Reply, MD Level 0, length {length}\n\
            \tFirst TLV offset 6, Flags [FwdYes, Terminal MEP]\n\
            \t  Transaction-ID 0x01020304, ttl 9\n\
            \t  Replay-Action Exact Match (1)\n\
            \tPort status TLV (0x02), length 1, Status: Up (2)\n\
            \tInterface status TLV (0x03), length 1, Status: Unknown (4)\n\
            \tOrganization Specific TLV (0x1f), length 5, Vendor: Cisco (12), Sub-Type 1\n\
            \t  0x0000:  0000 0c01 ff\n\
            \tSender ID TLV (0x01), length 12\n\
            \t  Chassis-ID Type Network address (5), Chassis-ID length 5\n\
            \t  Network Address Type IPv4 (1), 10.0.0.1\n\
            \t  Management Address Domain Length 2\n\
            \t  Management Address Domain: 0x0000:  2b06\n\
            \t  Management Address Length 1\n\
            \t  Management Address: 0x0000:  07\n\
            \tData TLV (0x04), length 2\n\
            \t  0x0000:  dead"
        );
        assert_eq!(print(&data, length, 1), (expected, true));

        // With -vv the status TLV gets its hex dump too.
        let vv = print(&data, length, 2).0;
        assert!(vv.contains("Status: Up (2)\n\t  0x0000:  02\n"), "{vv}");
    }

    #[test]
    fn skips_a_sender_id_that_is_too_short() {
        // The chassis ID claims 5 bytes in a TLV of 3. The original skips
        // the rest of the TLV from its second byte, so the last byte of the
        // TLV reads as an End TLV.
        let mut data = vec![0, CFM_OPCODE_LBM, 0, 0];
        data.extend_from_slice(&[CFM_TLV_SENDER_ID, 0, 3, 5, 7, 0]);
        data.extend_from_slice(&[CFM_TLV_PORT_STATUS, 0, 1, 1]);
        let length = data.len() as u32;
        let out = print(&data, length, 1).0;
        assert!(
            out.ends_with(
                "\tSender ID TLV (0x01), length 3\n\
                \t  Chassis-ID Type Locally assigned (7), Chassis-ID length 5\n\
                \t  (TLV too short)\n\
                \tEnd TLV (0x00)"
            ),
            "{out}"
        );
        // A management address longer than the TLV ends the packet.
        let mut data = vec![0, CFM_OPCODE_LBM, 0, 0];
        data.extend_from_slice(&[CFM_TLV_SENDER_ID, 0, 4, 0, 1, 0xaa, 2]);
        data.extend_from_slice(&[CFM_TLV_PORT_STATUS, 0, 1, 1]);
        let length = data.len() as u32;
        let out = print(&data, length, 1).0;
        assert!(
            out.ends_with(
                "\t  Management Address Domain Length 1\n\
                \t  Management Address Domain: 0x0000:  aa\n\
                \t  Management Address Length 2\n\
                \t  (TLV too short)"
            ),
            "{out}"
        );
        // A TLV longer than the packet.
        let data = [0, CFM_OPCODE_LBM, 0, 0, CFM_TLV_DATA, 0, 9, 1];
        assert!(
            print(&data, 8, 1)
                .0
                .ends_with("length 9\n\t\t packet is too short")
        );
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-cfm.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_cfm.rs"));
        assert_eq!(constants.len(), 32);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (CFM_OPCODE_VALUES, "cfm_opcode_values"),
            (CFM_MD_NAMEFORMAT_VALUES, "cfm_md_nameformat_values"),
            (CFM_MA_NAMEFORMAT_VALUES, "cfm_ma_nameformat_values"),
            (CFM_LTM_FLAG_VALUES, "cfm_ltm_flag_values"),
            (CFM_LTR_FLAG_VALUES, "cfm_ltr_flag_values"),
            (CFM_LTR_REPLAY_ACTION_VALUES, "cfm_ltr_replay_action_values"),
            (CFM_TLV_VALUES, "cfm_tlv_values"),
            (CFM_TLV_PORT_STATUS_VALUES, "cfm_tlv_port_status_values"),
            (
                CFM_TLV_INTERFACE_STATUS_VALUES,
                "cfm_tlv_interface_status_values",
            ),
            (
                CFM_TLV_SENDERID_CHASSISID_VALUES,
                "cfm_tlv_senderid_chassisid_values",
            ),
        ] {
            assert_eq!(
                values(table),
                c_table_values(&source, name, &defines),
                "{name}"
            );
        }
        // The float table and the multipliers are not integer macros.
        let line = source
            .lines()
            .find(|l| l.contains("ccm_interval_base[8] = {"))
            .expect("table");
        let base: Vec<f32> = line
            .split_once('{')
            .and_then(|(_, rest)| rest.split_once('}'))
            .expect("braces")
            .0
            .split(',')
            .map(|v| v.trim().trim_end_matches('f').parse().expect("float"))
            .collect();
        assert_eq!(base, CCM_INTERVAL_BASE);
        assert!(source.contains("#define CCM_INTERVAL_MIN_MULTIPLIER 3.25\n"));
        assert!(source.contains("#define CCM_INTERVAL_MAX_MULTIPLIER 3.5\n"));
        assert_eq!(
            (CCM_INTERVAL_MIN_MULTIPLIER, CCM_INTERVAL_MAX_MULTIPLIER),
            (3.25, 3.5)
        );
        // The sizes of the structures.
        for (name, size) in [
            ("cfm_common_header_t", Size::COMMON_HEADER),
            ("cfm_ccm_t", Size::CCM),
            ("cfm_ltm_t", Size::LTM),
            ("cfm_ltr_t", Size::LTR),
            ("cfm_tlv_header_t", Size::TLV_HEADER),
        ] {
            assert_eq!(struct_size(&source, name), size, "{name}");
        }
        assert!(source.contains("nd_byte     names[48];"));
    }

    /// The size of a struct of the original with fixed-size fields.
    fn struct_size(source: &str, name: &str) -> u32 {
        let start = source.find(&format!("struct {name} {{")).expect("struct");
        let body = source.get(start..).expect("struct");
        let body = body.get(..body.find("};").expect("end")).expect("end");
        body.lines()
            .skip(1)
            .map(|line| {
                let field = line.trim();
                let count = field
                    .split_once('[')
                    .map_or(1, |(_, n)| n.trim_end_matches("];").parse().expect("count"));
                let size = match field.split_whitespace().next() {
                    Some("nd_uint8_t" | "nd_byte") => 1,
                    Some("nd_uint16_t") => 2,
                    Some("nd_uint32_t") => 4,
                    Some("nd_mac_addr") => 6,
                    _ => 0,
                };
                size * count
            })
            .sum()
    }
}
