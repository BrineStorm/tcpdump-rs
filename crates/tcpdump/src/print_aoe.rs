// Copyright (c) 2014 The TCPDUMP project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.
//
// specification:
// https://web.archive.org/web/20161025044402/http://brantleycoilecompany.com/AoEr11.pdf

//! ATA over Ethernet. print-aoe.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{MAC_ADDR_LEN, Netdissect, PrintResult, nd_print};
use crate::util_print::nd_print_invalid_tcheck;
use crate::util_print::{bittok2str_or, nd_printn_get, tok2str, tok2str_or_else};

const AOE_V1: u8 = 1;

const AOEV1_CMD_ISSUE_ATA_COMMAND: u8 = 0;
const AOEV1_CMD_QUERY_CONFIG_INFORMATION: u8 = 1;
const AOEV1_CMD_MAC_MASK_LIST: u8 = 2;
const AOEV1_CMD_RESERVE_RELEASE: u8 = 3;

const CMDCODE_STR: &[(u8, &str)] = &[
    (AOEV1_CMD_ISSUE_ATA_COMMAND, "Issue ATA Command"),
    (
        AOEV1_CMD_QUERY_CONFIG_INFORMATION,
        "Query Config Information",
    ),
    (AOEV1_CMD_MAC_MASK_LIST, "MAC Mask List"),
    (AOEV1_CMD_RESERVE_RELEASE, "Reserve/Release"),
];

/// Up to the Arg field.
const AOEV1_COMMON_HDR_LEN: u32 = 10;
/// Up to the Data field.
const AOEV1_ISSUE_ARG_LEN: u32 = 12;
/// Up to the Config String.
const AOEV1_QUERY_ARG_LEN: u32 = 8;
/// Up to the first directive.
const AOEV1_MAC_ARG_LEN: u32 = 4;
/// Up to the first Ethernet address.
const AOEV1_RESERVE_ARG_LEN: u32 = 2;
const AOEV1_MAX_CONFSTR_LEN: u32 = 1024;

const AOEV1_FLAG_R: u8 = 0x08;
const AOEV1_FLAG_E: u8 = 0x04;

const AOEV1_FLAG_STR: &[(u8, &str)] = &[
    (AOEV1_FLAG_R, "Response"),
    (AOEV1_FLAG_E, "Error"),
    (0x02, "MBZ-1"),
    (0x01, "MBZ-0"),
];

const AOEV1_ERRCODE_STR: &[(u8, &str)] = &[
    (1, "Unrecognized command code"),
    (2, "Bad argument parameter"),
    (3, "Device unavailable"),
    (4, "Config string present"),
    (5, "Unsupported version"),
    (6, "Target is reserved"),
];

const AOEV1_AFLAG_E: u8 = 0x40;
const AOEV1_AFLAG_D: u8 = 0x10;
const AOEV1_AFLAG_A: u8 = 0x02;
const AOEV1_AFLAG_W: u8 = 0x01;

const AOEV1_AFLAG_BITMAP_STR: &[(u8, &str)] = &[
    (0x80, "MBZ-7"),
    (AOEV1_AFLAG_E, "Ext48"),
    (0x20, "MBZ-5"),
    (AOEV1_AFLAG_D, "Device"),
    (0x08, "MBZ-3"),
    (0x04, "MBZ-2"),
    (AOEV1_AFLAG_A, "Async"),
    (AOEV1_AFLAG_W, "Write"),
];

const AOEV1_CCMD_STR: &[(u8, &str)] = &[
    (0, "read config string"),
    (1, "test config string"),
    (2, "test config string prefix"),
    (3, "set config string"),
    (4, "force set config string"),
];

const AOEV1_MCMD_STR: &[(u8, &str)] = &[(0, "Read Mac Mask List"), (1, "Edit Mac Mask List")];

const AOEV1_MERROR_STR: &[(u8, &str)] = &[
    (1, "Unspecified Error"),
    (2, "Bad DCmd directive"),
    (3, "Mask list full"),
];

const AOEV1_DCMD_STR: &[(u8, &str)] = &[
    (0, "No Directive"),
    (1, "Add mac address to mask list"),
    (2, "Delete mac address from mask list"),
];

const AOEV1_RCMD_STR: &[(u8, &str)] = &[
    (0, "Read reserve list"),
    (1, "Set reserve list"),
    (2, "Force set reserve list"),
];

/// print-aoe.c, aoev1_issue_print.
fn aoev1_issue_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len < AOEV1_ISSUE_ARG_LEN {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    let aflags = bittok2str_or(AOEV1_AFLAG_BITMAP_STR, get_u8(cp, 0)?.into(), "none");
    nd_print!(ndo, "\n\tAFlags: [{aflags}]")?;
    nd_print!(ndo, ", Err/Feature: {}", get_u8(cp, 1)?)?;
    // The Sector Count is not correlated with the length.
    nd_print!(ndo, ", Sector Count: {}", get_u8(cp, 2)?)?;
    nd_print!(ndo, ", Cmd/Status: {}", get_u8(cp, 3)?)?;
    nd_print!(ndo, "\n\tlba0: {}", get_u8(cp, 4)?)?;
    for (i, off) in (1..6).zip(5..) {
        nd_print!(ndo, ", lba{i}: {}", get_u8(cp, off)?)?;
    }
    // Two reserved bytes.
    tcheck_len_longjmp(cp, 10, 2)?;
    let len = len - AOEV1_ISSUE_ARG_LEN;
    if len != 0 {
        nd_print!(ndo, "\n\tData: {len} bytes")?;
    }
    Ok(())
}

/// print-aoe.c, aoev1_query_print.
fn aoev1_query_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len < AOEV1_QUERY_ARG_LEN {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    nd_print!(ndo, "\n\tBuffer Count: {}", get_be_u16(cp, 0)?)?;
    nd_print!(ndo, ", Firmware Version: {}", get_be_u16(cp, 2)?)?;
    nd_print!(ndo, ", Sector Count: {}", get_u8(cp, 4)?)?;
    let aoe_ccmd = get_u8(cp, 5)?;
    // The original has no conversion in the text for an unknown CCmd.
    let ccmd = tok2str(AOEV1_CCMD_STR, aoe_ccmd & 0x0f).unwrap_or("Unknown (0x02x)");
    nd_print!(ndo, ", AoE: {}, CCmd: {ccmd}", (aoe_ccmd & 0xf0) >> 4)?;
    let cslen = get_be_u16(cp, 6)?;
    let cp = after(cp, AOEV1_QUERY_ARG_LEN as usize);
    let len = len - AOEV1_QUERY_ARG_LEN;
    let cslen = u32::from(cslen);
    if cslen > AOEV1_MAX_CONFSTR_LEN || cslen > len {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    if cslen != 0 {
        nd_print!(ndo, "\n\tConfig String (length {cslen}): ")?;
        nd_printn_get(ndo, cp, 0, cslen)?;
    }
    Ok(())
}

/// print-aoe.c, aoev1_mac_print.
fn aoev1_mac_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len < AOEV1_MAC_ARG_LEN {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    // The first byte is reserved.
    let mcmd = tok2str_or_else(AOEV1_MCMD_STR, get_u8(cp, 1)?, |v| {
        format!("Unknown (0x{v:02x})")
    });
    nd_print!(ndo, "\n\tMCmd: {mcmd}")?;
    let merror = tok2str_or_else(AOEV1_MERROR_STR, get_u8(cp, 2)?, |v| {
        format!("Unknown (0x{v:02x})")
    });
    nd_print!(ndo, ", MError: {merror}")?;
    let dircount = get_u8(cp, 3)?;
    let mut cp = after(cp, AOEV1_MAC_ARG_LEN as usize);
    let len = len - AOEV1_MAC_ARG_LEN;
    nd_print!(ndo, ", Dir Count: {dircount}")?;
    if u32::from(dircount) * 8 > len {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    for _ in 0..dircount {
        // The first byte is reserved.
        let dcmd = tok2str_or_else(AOEV1_DCMD_STR, get_u8(cp, 1)?, |v| {
            format!("Unknown (0x{v:02x})")
        });
        nd_print!(ndo, "\n\t DCmd: {dcmd}")?;
        let address = get_etheraddr_string(ndo, cp, 2)?;
        nd_print!(ndo, ", Ethernet Address: {address}")?;
        cp = after(cp, 2 + MAC_ADDR_LEN);
    }
    Ok(())
}

/// print-aoe.c, aoev1_reserve_print.
fn aoev1_reserve_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    let mac_len = MAC_ADDR_LEN as u32;
    if len < AOEV1_RESERVE_ARG_LEN || !(len - AOEV1_RESERVE_ARG_LEN).is_multiple_of(mac_len) {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    let rcmd = tok2str_or_else(AOEV1_RCMD_STR, get_u8(cp, 0)?, |v| {
        format!("Unknown (0x{v:02x})")
    });
    nd_print!(ndo, "\n\tRCmd: {rcmd}")?;
    // NMacs is correlated with the length.
    let nmacs = get_u8(cp, 1)?;
    let mut cp = after(cp, AOEV1_RESERVE_ARG_LEN as usize);
    let len = len - AOEV1_RESERVE_ARG_LEN;
    nd_print!(ndo, ", NMacs: {nmacs}")?;
    if u32::from(nmacs) * mac_len != len {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    for i in 0..nmacs {
        let address = get_etheraddr_string(ndo, cp, 0)?;
        nd_print!(ndo, "\n\tEthernet Address {i}: {address}")?;
        cp = after(cp, MAC_ADDR_LEN);
    }
    Ok(())
}

/// `cp` is at the Ver/Flags byte. print-aoe.c, aoev1_print.
fn aoev1_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    if len < AOEV1_COMMON_HDR_LEN {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    let flags = get_u8(cp, 0)? & 0x0f;
    let names = bittok2str_or(AOEV1_FLAG_STR, flags.into(), "none");
    nd_print!(ndo, ", Flags: [{names}]")?;
    if ndo.vflag == 0 {
        return Ok(());
    }
    if flags & AOEV1_FLAG_E != 0 {
        let error = get_u8(cp, 1)?;
        match tok2str(AOEV1_ERRCODE_STR, error) {
            Some(name) => nd_print!(ndo, "\n\tError: {name}")?,
            None => nd_print!(ndo, "\n\tError: Invalid ({error})")?,
        }
    }
    nd_print!(ndo, "\n\tMajor: 0x{:04x}", get_be_u16(cp, 2)?)?;
    nd_print!(ndo, ", Minor: 0x{:02x}", get_u8(cp, 4)?)?;
    let command = get_u8(cp, 5)?;
    let name = tok2str_or_else(CMDCODE_STR, command, |v| format!("Unknown (0x{v:02x})"));
    nd_print!(ndo, ", Command: {name}")?;
    nd_print!(ndo, ", Tag: 0x{:08x}", get_be_u32(cp, 6)?)?;
    let arg = after(cp, AOEV1_COMMON_HDR_LEN as usize);
    let len = len - AOEV1_COMMON_HDR_LEN;
    match command {
        AOEV1_CMD_ISSUE_ATA_COMMAND => aoev1_issue_print(ndo, arg, len),
        AOEV1_CMD_QUERY_CONFIG_INFORMATION => aoev1_query_print(ndo, arg, len),
        AOEV1_CMD_MAC_MASK_LIST => aoev1_mac_print(ndo, arg, len),
        AOEV1_CMD_RESERVE_RELEASE => aoev1_reserve_print(ndo, arg, len),
        _ => Ok(()),
    }
}

/// Prints the AoE packet of `len` bytes at `cp`. print-aoe.c, aoe_print.
pub fn aoe_print(ndo: &mut Netdissect, cp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "aoe";
    nd_print!(ndo, "AoE length {len}")?;
    if len < 1 {
        return nd_print_invalid_tcheck(ndo, cp, 0, len as usize);
    }
    // The low bits of the byte belong to the version.
    let ver = (get_u8(cp, 0)? & 0xf0) >> 4;
    nd_print!(ndo, ", Ver {ver}")?;
    if ver == AOE_V1 {
        aoev1_print(ndo, cp, len)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print_with(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = 1;
            result = aoe_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn print(data: &[u8]) -> String {
        let (text, result) = print_with(data, data.len() as u32);
        assert!(result.is_ok(), "{text}");
        text
    }

    /// The common header of a command with the error flag and code 9.
    fn header(command: u8) -> Vec<u8> {
        vec![0x1c, 9, 0x12, 0x34, 0x56, command, 0xde, 0xad, 0xbe, 0xef]
    }

    const HEADER_TEXT: &str = "AoE length {}, Ver 1, Flags: [Response, Error]\n\tError: \
                               Invalid (9)\n\tMajor: 0x1234, Minor: 0x56, Command: ";

    fn header_text(len: usize) -> String {
        HEADER_TEXT.replace("{}", &len.to_string())
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-aoe.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_aoe.rs"));
        assert_eq!(constants.len(), 17);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables: [(&[(u8, &str)], &str); 9] = [
            (CMDCODE_STR, "cmdcode_str"),
            (AOEV1_FLAG_STR, "aoev1_flag_str"),
            (AOEV1_ERRCODE_STR, "aoev1_errcode_str"),
            (AOEV1_AFLAG_BITMAP_STR, "aoev1_aflag_bitmap_str"),
            (AOEV1_CCMD_STR, "aoev1_ccmd_str"),
            (AOEV1_MCMD_STR, "aoev1_mcmd_str"),
            (AOEV1_MERROR_STR, "aoev1_merror_str"),
            (AOEV1_DCMD_STR, "aoev1_dcmd_str"),
            (AOEV1_RCMD_STR, "aoev1_rcmd_str"),
        ];
        for (table, name) in tables {
            assert_eq!(
                values(table),
                c_table_values(&source, name, &defines),
                "{name}"
            );
        }
    }

    #[test]
    fn issue_and_query() {
        let mut data = header(0);
        data.extend([0x41, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0xff]);
        assert_eq!(
            print(&data),
            header_text(23)
                + "Issue ATA Command, Tag: 0xdeadbeef\n\tAFlags: [Ext48, Write], \
                   Err/Feature: 2, Sector Count: 3, Cmd/Status: 4\n\tlba0: 5, lba1: 6, \
                   lba2: 7, lba3: 8, lba4: 9, lba5: 10\n\tData: 1 bytes"
        );
        let mut data = header(1);
        data.extend([0, 1, 0, 2, 3, 0x19, 0, 2, b'a', b'b']);
        assert_eq!(
            print(&data),
            header_text(20)
                + "Query Config Information, Tag: 0xdeadbeef\n\tBuffer Count: 1, \
                   Firmware Version: 2, Sector Count: 3, AoE: 1, CCmd: Unknown \
                   (0x02x)\n\tConfig String (length 2): ab"
        );
        // A config string longer than the packet.
        data[17] = 3;
        assert!(print(&data).ends_with("CCmd: Unknown (0x02x) (invalid)"));
    }

    #[test]
    fn mac_mask_and_reserve() {
        let mut data = header(2);
        data.extend([0, 1, 7, 1, 0, 2, 0, 1, 2, 3, 4, 5]);
        assert_eq!(
            print(&data),
            header_text(22)
                + "MAC Mask List, Tag: 0xdeadbeef\n\tMCmd: Edit Mac Mask List, MError: \
                   Unknown (0x07), Dir Count: 1\n\t DCmd: Delete mac address from mask \
                   list, Ethernet Address: 00:01:02:03:04:05"
        );
        let mut data = header(3);
        data.extend([5, 1, 0, 1, 2, 3, 4, 5]);
        assert_eq!(
            print(&data),
            header_text(18)
                + "Reserve/Release, Tag: 0xdeadbeef\n\tRCmd: Unknown (0x05), NMacs: \
                   1\n\tEthernet Address 0: 00:01:02:03:04:05"
        );
        data[11] = 2;
        assert!(print(&data).ends_with("NMacs: 2 (invalid)"));
        let mut data = header(4);
        data.push(0);
        assert_eq!(
            print(&data),
            header_text(11) + "Unknown (0x04), Tag: 0xdeadbeef"
        );
    }

    #[test]
    fn short_packets() {
        assert_eq!(print(&[]), "AoE length 0 (invalid)");
        assert_eq!(print(&[0x20]), "AoE length 1, Ver 2");
        assert_eq!(print(&[0x10, 0]), "AoE length 2, Ver 1 (invalid)");
        let data = header(0);
        assert!(print(&data).ends_with("Tag: 0xdeadbeef (invalid)"));
        let (text, result) = print_with(&data, 12);
        assert!(text.ends_with("Tag: 0xdeadbeef (invalid)"));
        assert!(matches!(result, Err(Stop::Truncated)));
        // Without -v only the flags are printed.
        let mut out = Vec::new();
        aoe_print(&mut Netdissect::new(&mut out), &data, 10).expect("printed");
        assert_eq!(out, b"AoE length 10, Ver 1, Flags: [Response, Error]");
    }
}
