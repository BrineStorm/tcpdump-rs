// Copyright (c) 2009
//	Siemens AG, All rights reserved.
//	Dmitry Eremin-Solenikov (dbaryshkov@gmail.com)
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

//! IEEE 802.15.4 frames. print-802_15_4.c.
//!
//! The frame header, the beacon of the old versions and the command ID are
//! printed. The auxiliary security header, the information elements, the
//! command data and the multipurpose frames print a line of the port.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_le64addr_string;
use crate::extract::{after, get_le_u16, get_le_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::pcap::PacketHeader;
use crate::print::{nd_default_print, not_implemented};
use crate::util_print::{nd_print_invalid, nd_print_trunc};

/// Frame types from Table 7-1 of 802.15.4-2015.
const FTYPES: [&str; 8] = [
    "Beacon",
    "Data",
    "ACK",
    "Command",
    "Reserved",
    "Multipurpose",
    "Fragment",
    "Extended",
];

/// The MAC command names, indexed by the command ID.
const MAC_C_NAMES: [&str; 0x30] = [
    "Reserved 0x00",
    "Association Request command",
    "Association Response command",
    "Disassociation Notification command",
    "Data Request command",
    "PAN ID Conflict Notification command",
    "Orphan Notification command",
    "Beacon Request command",
    "Coordinator realignment command",
    "GTS request command",
    "TRLE Management Request command",
    "TRLE Management Response command",
    "Reserved 0x0c",
    "Reserved 0x0d",
    "Reserved 0x0e",
    "Reserved 0x0f",
    "Reserved 0x10",
    "Reserved 0x11",
    "Reserved 0x12",
    "DSME Association Request command",
    "DSME Association Response command",
    "DSME GTS Request command",
    "DSME GTS Response command",
    "DSME GTS Notify command",
    "DSME Information Request command",
    "DSME Information Response command",
    "DSME Beacon Allocation Notification command",
    "DSME Beacon Collision Notification command",
    "DSME Link Report command",
    "Reserved 0x1d",
    "Reserved 0x1e",
    "Reserved 0x1f",
    "RIT Data Request command",
    "DBS Request command",
    "DBS Response command",
    "RIT Data Response command",
    "Vendor Specific command",
    "Reserved 0x25",
    "Reserved 0x26",
    "Reserved 0x27",
    "Reserved 0x28",
    "Reserved 0x29",
    "Reserved 0x2a",
    "Reserved 0x2b",
    "Reserved 0x2c",
    "Reserved 0x2d",
    "Reserved 0x2e",
    "Reserved 0x2f",
];

const FC_ADDRESSING_MODE_NONE: u16 = 0x00;
const FC_ADDRESSING_MODE_RESERVED: u16 = 0x01;
const FC_ADDRESSING_MODE_SHORT: u16 = 0x02;
const FC_ADDRESSING_MODE_LONG: u16 = 0x03;

/// Frame Control subfields.
fn fc_frame_type(fc: u16) -> u16 {
    fc & 0x7
}

fn fc_frame_version(fc: u16) -> u16 {
    (fc >> 12) & 0x3
}

fn check_bit(num: u16, bit: u32) -> bool {
    (num >> bit) & 0x1 != 0
}

/// The CCITT polynomial 0x1021 with the initial value 0 and the bits
/// reversed both in and out. See section 7.2.10 of 802.15.4-2015.
/// print-802_15_4.c, ieee802_15_4_crc16.
fn crc16(p: &[u8], data_len: u32) -> Result<u16, Truncated> {
    let mut crc: u16 = 0;
    for i in 0..data_len as usize {
        let y = get_u8(p, i)?.reverse_bits();
        let mut x = ((crc >> 8) as u8) ^ y;
        x ^= x >> 4;
        let x = u16::from(x);
        crc = (crc << 8) ^ (x << 12) ^ (x << 5) ^ x;
    }
    Ok(crc.reverse_bits())
}

/// The ANSI X3.66-1979 polynomial 0x04C11DB7 with the initial value 0 and
/// the bits reversed both in and out. print-802_15_4.c, ieee802_15_4_crc32.
fn crc32(p: &[u8], data_len: u32) -> Result<u32, Truncated> {
    let mut crc: u32 = 0;
    for i in 0..data_len as usize {
        let mut byte = u32::from(get_u8(p, i)?).reverse_bits();
        for _ in 0..8 {
            crc = if (crc ^ byte) & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
            byte <<= 1;
        }
    }
    Ok(crc.reverse_bits())
}

/// The address length of an address mode, -1 for the reserved one. See
/// table 7-3 of 802.15.4-2015. print-802_15_4.c, ieee802_15_4_addr_len.
fn addr_len(addr_type: u16) -> i32 {
    match addr_type {
        FC_ADDRESSING_MODE_NONE => 0,
        FC_ADDRESSING_MODE_RESERVED => -1,
        FC_ADDRESSING_MODE_SHORT => 2,
        FC_ADDRESSING_MODE_LONG => 8,
        _ => 0,
    }
}

/// print-802_15_4.c, ieee802_15_4_print_addr.
fn print_addr(ndo: &mut Netdissect, p: &[u8], off: usize, dst_addr_len: i32) -> PrintResult {
    match dst_addr_len {
        0 => nd_print!(ndo, "none"),
        2 => {
            let addr = get_le_u16(p, off)?;
            nd_print!(ndo, "{addr:04x}")
        }
        8 => {
            let addr = get_le64addr_string(p, off)?;
            nd_print!(ndo, "{addr}")
        }
        _ => Ok(()),
    }
}

/// The superframe specification of the old Beacon frames. See section
/// 7.3.1.3 of 802.15.4-2015.
/// print-802_15_4.c, ieee802_15_4_print_superframe_specification.
fn print_superframe_specification(ndo: &mut Netdissect, ss: u16) -> PrintResult {
    if ndo.vflag < 1 {
        return Ok(());
    }
    nd_print!(
        ndo,
        "\n\tBeacon order = {}, Superframe order = {}, ",
        ss & 0xf,
        (ss >> 4) & 0xf
    )?;
    nd_print!(ndo, "Final CAP Slot = {}", (ss >> 8) & 0xf)?;
    if check_bit(ss, 12) {
        nd_print!(ndo, ", BLE enabled")?;
    }
    if check_bit(ss, 14) {
        nd_print!(ndo, ", PAN Coordinator")?;
    }
    if check_bit(ss, 15) {
        nd_print!(ndo, ", Association Permit")?;
    }
    Ok(())
}

/// The GTS info of the old Beacon frames. See section 7.3.1.4 of
/// 802.15.4-2015. Returns the bytes used, or `None` on an error.
/// print-802_15_4.c, ieee802_15_4_print_gts_info.
fn print_gts_info(
    ndo: &mut Netdissect,
    p: &[u8],
    off: usize,
    data_len: u32,
) -> Result<Option<u32>, Stop> {
    let gts_spec = get_u8(p, off)?;
    let gts_cnt = gts_spec & 0x7;
    if gts_cnt == 0 {
        if ndo.vflag > 0 {
            nd_print!(ndo, "\n\tGTS Descriptor Count = {gts_cnt}, ")?;
        }
        return Ok(Some(1));
    }
    let len = 1 + 1 + u32::from(gts_cnt) * 3;
    if data_len < len {
        nd_print!(ndo, " [ERROR: Truncated GTS Info List]")?;
        return Ok(None);
    }
    if ndo.vflag < 2 {
        return Ok(Some(len));
    }
    nd_print!(ndo, "GTS Descriptor Count = {gts_cnt}, ")?;
    let mask = get_u8(p, off + 1)? & 0x7f;
    nd_print!(ndo, "GTS Directions Mask = {mask:02x}, [ ")?;
    for i in 0..usize::from(gts_cnt) {
        let at = off + 2 + i * 3;
        nd_print!(ndo, "[ ")?;
        print_addr(ndo, p, at, 2)?;
        let slot = get_u8(p, at + 1)?;
        nd_print!(
            ndo,
            ", Start slot = {}, Length = {} ] ",
            slot & 0x0f,
            (slot >> 4) & 0x0f
        )?;
    }
    nd_print!(ndo, "]")?;
    Ok(Some(len))
}

/// The pending address list of the old Beacon frames. See section 7.3.1.5
/// of 802.15.4-2015. Returns the bytes used, or `None` on an error.
/// print-802_15_4.c, ieee802_15_4_print_pending_addresses.
fn print_pending_addresses(
    ndo: &mut Netdissect,
    p: &[u8],
    off: usize,
    data_len: u32,
) -> Result<Option<u32>, Stop> {
    let pas = get_u8(p, off)?;
    let s_cnt = pas & 0x7;
    let e_cnt = (pas >> 4) & 0x7;
    let len = 1 + u32::from(s_cnt) * 2 + u32::from(e_cnt) * 8;
    if ndo.vflag > 0 {
        nd_print!(
            ndo,
            "\n\tPending address list, # short addresses = {s_cnt}, # extended addresses = {e_cnt}"
        )?;
    }
    if data_len < len {
        nd_print!(ndo, " [ERROR: Pending address list truncated]")?;
        return Ok(None);
    }
    if ndo.vflag < 2 {
        return Ok(Some(len));
    }
    if s_cnt != 0 {
        nd_print!(ndo, ", Short address list = [ ")?;
        for i in 0..usize::from(s_cnt) {
            print_addr(ndo, p, off + 1 + i * 2, 2)?;
            nd_print!(ndo, " ")?;
        }
        nd_print!(ndo, "]")?;
    }
    if e_cnt != 0 {
        nd_print!(ndo, ", Extended address list = [ ")?;
        for i in 0..usize::from(e_cnt) {
            print_addr(ndo, p, off + 1 + usize::from(s_cnt) * 2 + i * 8, 8)?;
            nd_print!(ndo, " ")?;
        }
        nd_print!(ndo, "]")?;
    }
    Ok(Some(len))
}

/// Which PAN IDs the frame has, by the version, the PAN ID Compression bit
/// and the address lengths. print-802_15_4.c, ieee802_15_4_std_frames.
fn pan_ids(
    ndo: &mut Netdissect,
    frame_version: u16,
    pan_id_comp: bool,
    dst_addr_len: i32,
    src_addr_len: i32,
) -> Result<(bool, bool), Stop> {
    let (mut dst_pan, mut src_pan) = (true, !pan_id_comp);
    if frame_version < 2 {
        if pan_id_comp && (dst_addr_len <= 0 || src_addr_len <= 0) {
            // PAN ID Compression must be 0 with only one address.
            nd_print!(
                ndo,
                "[ERROR: PAN ID Compression != 0, and only one address with frame version < 2]"
            )?;
        }
        if dst_addr_len <= 0 {
            dst_pan = false;
        }
        if src_addr_len <= 0 {
            src_pan = false;
        }
        return Ok((dst_pan, src_pan));
    }
    if dst_addr_len <= 0 {
        dst_pan = false;
    }
    if src_addr_len <= 0 {
        src_pan = false;
    }
    if pan_id_comp {
        if src_addr_len == 0 && dst_addr_len == 0 {
            // A destination PAN and no addresses.
            dst_pan = true;
        } else if (src_addr_len == 0 && dst_addr_len > 0)
            || (src_addr_len > 0 && dst_addr_len == 0)
            || (src_addr_len == 8 && dst_addr_len == 8)
        {
            dst_pan = false;
            src_pan = false;
        }
    } else {
        if src_addr_len == 8 && dst_addr_len == 8 {
            // Two extended addresses have the destination PAN only.
            dst_pan = true;
            src_pan = false;
        }
        // The original defines BROKEN_6TISCH_PAN_ID_COMPRESSION and checks
        // it with #ifdef, so this case of broken 6tisch stacks is on.
        if src_addr_len == 8 && dst_addr_len == 2 {
            src_pan = false;
        }
    }
    Ok((dst_pan, src_pan))
}

/// Beacon, Data, Acknowledgement and MAC Command frames. Returns 0 on an
/// error and 1 otherwise. print-802_15_4.c, ieee802_15_4_std_frames.
fn std_frames(ndo: &mut Netdissect, p: &[u8], mut caplen: u32, fc: u16) -> Result<u32, Stop> {
    // The FCS length depends on the PHY, which the frame does not tell.
    // A 4 byte FCS is tried first, then a 2 byte one. With neither the FCS
    // may be missing from the capture, and nothing is removed.
    let mut crc_check = 0;
    let fcs;
    if caplen < 4 {
        fcs = 0;
    } else {
        let candidate = get_le_u32(p, caplen as usize - 4)?;
        crc_check = crc32(p, caplen - 4)?;
        if crc_check == candidate {
            fcs = candidate;
            caplen -= 4;
        } else {
            fcs = u32::from(get_le_u16(p, caplen as usize - 2)?);
            crc_check = u32::from(crc16(p, caplen - 2)?);
            if crc_check == fcs {
                caplen -= 2;
            }
        }
    }

    let frame_version = fc_frame_version(fc);
    let frame_type = fc_frame_type(fc);
    nd_print!(ndo, "v{frame_version} ")?;

    if ndo.vflag > 2 {
        for (bit, name) in [
            (3, "Security Enabled"),
            (4, "Frame Pending"),
            (5, "AR"),
            (6, "PAN ID Compression"),
            (8, "Sequence Number Suppression"),
            (9, "IE present"),
        ] {
            if check_bit(fc, bit) {
                nd_print!(ndo, "{name}, ")?;
            }
        }
    }

    let mut off: usize;
    if check_bit(fc, 8) {
        if frame_version < 2 {
            // Only version 2 and later may suppress the sequence number.
            nd_print!(
                ndo,
                "[ERROR: Sequence number suppressed on frames where version < 2]"
            )?;
        }
        if ndo.vflag != 0 {
            nd_print!(ndo, "seq suppressed ")?;
        }
        if caplen < 2 {
            nd_print_trunc(ndo)?;
            return Ok(0);
        }
        off = 2;
        caplen -= 2;
    } else {
        let seq = get_u8(p, 2)?;
        if ndo.vflag != 0 {
            nd_print!(ndo, "seq {seq:02x} ")?;
        }
        if caplen < 3 {
            nd_print_trunc(ndo)?;
            return Ok(0);
        }
        off = 3;
        caplen -= 3;
    }

    let dst_addr_len = addr_len((fc >> 10) & 0x3);
    let src_addr_len = addr_len((fc >> 14) & 0x3);
    if src_addr_len < 0 {
        nd_print!(ndo, "[ERROR: Invalid src address mode]")?;
        return Ok(0);
    }
    if dst_addr_len < 0 {
        nd_print!(ndo, "[ERROR: Invalid dst address mode]")?;
        return Ok(0);
    }
    let (dst_pan, src_pan) = pan_ids(
        ndo,
        frame_version,
        check_bit(fc, 6),
        dst_addr_len,
        src_addr_len,
    )?;

    // Both sides print "dst" in their errors, as in the original.
    for (has_pan, len, gap) in [(dst_pan, dst_addr_len, " < "), (src_pan, src_addr_len, " ")] {
        if has_pan {
            if caplen < 2 {
                nd_print!(ndo, "[ERROR: Truncated before dst_pan]")?;
                return Ok(0);
            }
            let pan = get_le_u16(p, off)?;
            nd_print!(ndo, "{pan:04x}:")?;
            off += 2;
            caplen -= 2;
        } else {
            nd_print!(ndo, "-:")?;
        }
        // The lengths are 0, 2 or 8 here.
        let len_u = len.unsigned_abs();
        if caplen < len_u {
            nd_print!(ndo, "[ERROR: Truncated before dst_addr]")?;
            return Ok(0);
        }
        print_addr(ndo, p, off, len)?;
        nd_print!(ndo, "{gap}")?;
        off += len_u as usize;
        caplen -= len_u;
    }

    let mut security_level = 0;
    if check_bit(fc, 3) {
        let Some((len, level)) = print_aux_sec_header(ndo, p, off, caplen)? else {
            return Ok(0);
        };
        tcheck_len(p, off, len as usize)?;
        off += len as usize;
        caplen -= len;
        security_level = level;
    }

    // The levels from 4 on add encryption to the MIC of the same length.
    let miclen: u32 = match security_level & 0x3 {
        0 => 0,
        1 => 4,
        2 => 8,
        _ => 16,
    };
    let mut mic_start = 0;
    if miclen != 0 {
        if caplen < miclen {
            nd_print!(ndo, "[ERROR: Truncated before MIC]")?;
            return Ok(0);
        }
        caplen -= miclen;
        mic_start = off + caplen as usize;
    }

    if check_bit(fc, 9) {
        not_implemented(ndo, "802.15.4 header IEs")?;
        return Ok(0);
    }

    if ndo.vflag > 2 && miclen != 0 {
        nd_print!(ndo, "\n\tMIC ")?;
        for i in 0..miclen as usize {
            let byte = get_u8(p, mic_start + i)?;
            nd_print!(ndo, "{byte:02x}")?;
        }
        nd_print!(ndo, " ")?;
    }

    if ndo.vflag > 2 {
        if crc_check == fcs {
            nd_print!(ndo, "FCS {fcs:x} ")?;
        } else {
            nd_print!(
                ndo,
                "wrong FCS {fcs:x} vs {crc_check:x} (assume no FCS stored) "
            )?;
        }
    }

    match frame_type {
        0x00 => {
            if frame_version < 2 && !old_beacon(ndo, p, &mut off, &mut caplen)? {
                return Ok(1);
            }
        }
        0x03 => {
            if caplen < 1 {
                nd_print!(ndo, "[ERROR: Truncated before Command ID]")?;
            } else {
                let command_id = get_u8(p, off)?;
                match MAC_C_NAMES.get(usize::from(command_id)) {
                    Some(name) => nd_print!(ndo, "Command ID = {name} ")?,
                    None => nd_print!(ndo, "Command ID = Reserved 0x{command_id:02x} ")?,
                }
                off += 1;
                caplen -= 1;
                if caplen != 0
                    && let Some(len) = print_command_data(ndo, command_id, p, off, caplen)?
                {
                    off += len as usize;
                    caplen -= len;
                }
            }
        }
        _ => {}
    }
    if ndo.suppress_default_print == 0 {
        nd_default_print(ndo, after(p, off), caplen)?;
    }
    Ok(1)
}

/// Returns the length of the auxiliary security header and the security
/// level, or None after an error. The key source of the extended address
/// mode moves on by 4 bytes, as in the original.
/// print-802_15_4.c, ieee802_15_4_print_aux_sec_header.
fn print_aux_sec_header(
    ndo: &mut Netdissect,
    p: &[u8],
    mut off: usize,
    mut caplen: u32,
) -> Result<Option<(u32, u8)>, Stop> {
    if caplen < 1 {
        nd_print!(ndo, "[ERROR: Truncated before Aux Security Header]")?;
        return Ok(None);
    }
    let sc = get_u8(p, off)?;
    let mut len = 1;
    let security_level = sc & 0x7;
    let key_id_mode = (sc >> 3) & 0x3;
    caplen -= 1;
    off += 1;

    if ndo.vflag > 0 {
        nd_print!(
            ndo,
            "\n\tSecurity Level {security_level}, Key Id Mode {key_id_mode}, "
        )?;
    }
    if sc & 0x20 == 0 {
        if caplen < 4 {
            nd_print!(ndo, "[ERROR: Truncated before Frame Counter]")?;
            return Ok(None);
        }
        if ndo.vflag > 1 {
            let counter = get_le_u32(p, off)?;
            nd_print!(ndo, "Frame Counter 0x{counter:08x} ")?;
        }
        off += 4;
        caplen -= 4;
        len += 4;
    }
    match key_id_mode {
        0x00 => {
            if ndo.vflag > 1 {
                nd_print!(ndo, "Implicit")?;
            }
            return Ok(Some((len, security_level)));
        }
        0x02 => {
            if caplen < 4 {
                nd_print!(ndo, "[ERROR: Truncated before Key Source]")?;
                return Ok(None);
            }
            if ndo.vflag > 1 {
                // The original has %0x4x for the second half.
                let pan = get_le_u16(p, off)?;
                let short = get_le_u16(p, off + 2)?;
                nd_print!(ndo, "KeySource 0x{pan:04x}:{short:x}4x, ")?;
            }
            off += 4;
            caplen -= 4;
            len += 4;
        }
        0x03 => {
            if caplen < 8 {
                nd_print!(ndo, "[ERROR: Truncated before Key Source]")?;
                return Ok(None);
            }
            if ndo.vflag > 1 {
                let source = get_le64addr_string(p, off)?;
                nd_print!(ndo, "KeySource {source}, ")?;
            }
            off += 4;
            caplen -= 4;
            len += 4;
        }
        _ => {}
    }
    if caplen < 1 {
        nd_print!(ndo, "[ERROR: Truncated before Key Index]")?;
        return Ok(None);
    }
    if ndo.vflag > 1 {
        let index = get_u8(p, off)?;
        nd_print!(ndo, "KeyIndex 0x{index:02x}, ")?;
    }
    Ok(Some((len + 1, security_level)))
}

/// Returns the bytes of the command data that were used, or None after an
/// error. print-802_15_4.c, ieee802_15_4_print_command_data.
fn print_command_data(
    ndo: &mut Netdissect,
    command_id: u8,
    p: &[u8],
    off: usize,
    caplen: u32,
) -> Result<Option<u32>, Stop> {
    match command_id {
        0x01 => {
            if caplen != 1 {
                nd_print!(ndo, "Invalid Association request command length")?;
                return Ok(None);
            }
            let cap_info = get_u8(p, off)?;
            nd_print!(
                ndo,
                "{}",
                if cap_info & 0x02 != 0 {
                    "FFD, "
                } else {
                    "RFD, "
                }
            )?;
            for (mask, name) in [
                (0x04, "AC powered, "),
                (0x08, "Receiver on when idle, "),
                (0x10, "Fast association, "),
                (0x40, "Security supported, "),
                (0x80, "Allocate address, "),
            ] {
                if cap_info & mask != 0 {
                    nd_print!(ndo, "{name}")?;
                }
            }
            Ok(Some(caplen))
        }
        0x02 => {
            if caplen != 3 {
                nd_print!(ndo, "Invalid Association response command length")?;
                return Ok(None);
            }
            nd_print!(ndo, "Short address = ")?;
            print_addr(ndo, p, off, 2)?;
            match get_u8(p, off + 2)? {
                0x00 => nd_print!(ndo, ", Association successful")?,
                0x01 => nd_print!(ndo, ", PAN at capacity")?,
                0x02 => nd_print!(ndo, ", PAN access denied")?,
                0x03 => nd_print!(ndo, ", Hooping sequence offset duplication")?,
                0x80 => nd_print!(ndo, ", Fast association successful")?,
                status => nd_print!(ndo, ", Status = 0x{status:02x}")?,
            }
            Ok(Some(caplen))
        }
        0x03 => {
            if caplen != 1 {
                nd_print!(ndo, "Invalid Disassociation Notification command length")?;
                return Ok(None);
            }
            match get_u8(p, off)? {
                0x00 => nd_print!(ndo, "Reserved")?,
                0x01 => nd_print!(
                    ndo,
                    "Reason = The coordinator wishes the device to leave PAN"
                )?,
                0x02 => nd_print!(ndo, "Reason = The device wishes to leave the PAN")?,
                _ => {
                    // The original prints the byte 2 places further on.
                    let reason = get_u8(p, off + 2)?;
                    nd_print!(ndo, "Reason = 0x{reason:02x}")?;
                }
            }
            Ok(Some(caplen))
        }
        // These commands have no data.
        0x04..=0x07 => Ok(Some(0)),
        0x08 => {
            if !(7..=8).contains(&caplen) {
                nd_print!(ndo, "Invalid Coordinator Realignment command length")?;
                return Ok(None);
            }
            let pan = get_le_u16(p, off)?;
            nd_print!(ndo, "Pan ID = 0x{pan:04x}, Coordinator short address = ")?;
            print_addr(ndo, p, off + 2, 2)?;
            let mut channel = u16::from(get_u8(p, off + 4)?);
            let page = if caplen == 8 {
                u16::from(get_u8(p, off + 7)?)
            } else {
                0x80
            };
            if check_bit(page, 7) {
                // Without a page the byte has the high bits of the channel.
                channel |= (page & 0x7f) << 8;
                nd_print!(ndo, ", Channel Number = {channel}")?;
            } else {
                nd_print!(ndo, ", Channel Number = {channel}, page = {page}")?;
            }
            nd_print!(ndo, ", Short address = ")?;
            print_addr(ndo, p, off + 5, 2)?;
            Ok(Some(caplen))
        }
        0x09 => {
            if caplen != 1 {
                nd_print!(ndo, "Invalid GTS Request command length")?;
                return Ok(None);
            }
            let gts = get_u8(p, off)?;
            let direction = if gts & 0x10 != 0 {
                "Receive-only GTS"
            } else {
                "Transmit-only GTS"
            };
            let kind = if gts & 0x20 != 0 {
                "GTS allocation"
            } else {
                "GTS deallocations"
            };
            nd_print!(ndo, "GTS Length = {}, {direction}, {kind}", gts & 0xf)?;
            Ok(Some(caplen))
        }
        // The original dumps the data of the other commands.
        _ => {
            nd_print!(ndo, "Command Data = ")?;
            for i in 0..caplen as usize {
                let byte = get_u8(p, off + i)?;
                nd_print!(ndo, "{byte:02x} ")?;
            }
            Ok(Some(0))
        }
    }
}

/// The superframe specification, GTS info and pending addresses of a
/// Beacon frame before version 2. Returns false when the original breaks
/// out before its default print.
/// print-802_15_4.c, ieee802_15_4_std_frames.
fn old_beacon(
    ndo: &mut Netdissect,
    p: &[u8],
    off: &mut usize,
    caplen: &mut u32,
) -> Result<bool, Stop> {
    if *caplen < 2 {
        nd_print!(ndo, "[ERROR: Truncated before beacon information]")?;
        return Ok(false);
    }
    let ss = get_le_u16(p, *off)?;
    print_superframe_specification(ndo, ss)?;
    *off += 2;
    *caplen -= 2;

    if *caplen < 1 {
        nd_print!(ndo, "[ERROR: Truncated before GTS info]")?;
        return Ok(false);
    }
    let Some(len) = print_gts_info(ndo, p, *off, *caplen)? else {
        return Ok(false);
    };
    *off += len as usize;
    *caplen -= len;

    if *caplen < 1 {
        nd_print!(ndo, "[ERROR: Truncated before pending addresses]")?;
        return Ok(false);
    }
    let Some(len) = print_pending_addresses(ndo, p, *off, *caplen)? else {
        return Ok(false);
    };
    *off += len as usize;
    *caplen -= len;
    Ok(true)
}

/// Prints a frame of `caplen` bytes. Returns the length of the header that
/// was used. print-802_15_4.c, ieee802_15_4_print.
pub fn ieee802_15_4_print(ndo: &mut Netdissect, p: &[u8], caplen: u32) -> Result<u32, Stop> {
    ndo.protocol = "802.15.4";
    if caplen < 2 {
        nd_print_trunc(ndo)?;
        return Ok(caplen);
    }
    let fc = get_le_u16(p, 0)?;
    let frame_type = fc_frame_type(fc);
    let name = FTYPES
        .get(usize::from(frame_type))
        .copied()
        .unwrap_or_default();
    nd_print!(ndo, "IEEE 802.15.4 {name} packet ")?;
    match frame_type {
        0x00..=0x03 => std_frames(ndo, p, caplen, fc),
        0x05 => {
            not_implemented(ndo, "802.15.4 multipurpose frames")?;
            Ok(0)
        }
        // The original prints nothing more for fragment frames, which need
        // the context of an earlier frame, and for the other types.
        _ => Ok(0),
    }
}

/// The printer for `DLT_IEEE802_15_4` and `DLT_IEEE802_15_4_NOFCS`.
/// print-802_15_4.c, ieee802_15_4_if_print.
pub fn ieee802_15_4_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "802.15.4";
    let used = ieee802_15_4_print(ndo, p, h.caplen)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(used);
    Ok(())
}

/// The printer for `DLT_IEEE802_15_4_TAP`, a header of TLVs before the
/// frame. print-802_15_4.c, ieee802_15_4_tap_if_print.
pub fn ieee802_15_4_tap_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    ndo.protocol = "802.15.4_tap";
    if h.caplen < 4 {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(h.caplen);
        return Ok(());
    }
    let version = get_u8(p, 0)?;
    let length = u32::from(get_le_u16(p, 2)?);
    if version != 0 || length < 4 {
        return nd_print_invalid(ndo);
    }
    if h.caplen < length {
        nd_print_trunc(ndo)?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(h.caplen);
        return Ok(());
    }
    let used = ieee802_15_4_print(ndo, after(p, length as usize), h.caplen - length)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(used.wrapping_add(length));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::Timeval;
    use crate::upstream_test::{c_defines, c_strings, module_constants, read};

    fn header(data: &[u8]) -> PacketHeader {
        PacketHeader {
            ts: Timeval { sec: 0, usec: 0 },
            caplen: data.len() as u32,
            len: data.len() as u32,
        }
    }

    fn print_with(
        data: &[u8],
        printer: fn(&mut Netdissect, &PacketHeader, &[u8]) -> PrintResult,
    ) -> (String, PrintResult, u32) {
        let mut out = Vec::new();
        let (result, ll_hdr_len) = {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = 3;
            let result = printer(&mut ndo, &header(data), data);
            (result, ndo.ll_hdr_len)
        };
        (String::from_utf8(out).expect("text"), result, ll_hdr_len)
    }

    fn print(data: &[u8]) -> String {
        let (text, result, _) = print_with(data, ieee802_15_4_if_print);
        result.expect("printed");
        text
    }

    /// The dump that the original prints after the header.
    fn dump(payload: &[u8]) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            nd_default_print(&mut ndo, payload, payload.len() as u32).expect("dumped");
        }
        String::from_utf8(out).expect("text")
    }

    fn with_fcs16(mut frame: Vec<u8>) -> (Vec<u8>, u16) {
        let fcs = crc16(&frame, frame.len() as u32).expect("crc");
        frame.extend(fcs.to_le_bytes());
        (frame, fcs)
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-802_15_4.c");
        let defines = c_defines(&source);
        let constants = module_constants(include_str!("print_802_15_4.rs"));
        assert_eq!(constants.len(), 4);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(FTYPES.to_vec(), c_strings(&source, "ftypes"));
        assert_eq!(MAC_C_NAMES.to_vec(), c_strings(&source, "mac_c_names"));
    }

    #[test]
    fn checksums_are_reflected_with_a_zero_start() {
        // CRC-16/KERMIT has the same parameters, and its check value for
        // "123456789" is 0x2189.
        assert_eq!(crc16(b"123456789", 9), Ok(0x2189));
        // A reflected CRC without a final XOR leaves 0 over the data
        // followed by its own CRC.
        let mut data = b"123456789".to_vec();
        let crc = crc32(&data, 9).expect("crc");
        assert_ne!(crc, 0);
        data.extend(crc.to_le_bytes());
        assert_eq!(crc32(&data, 13), Ok(0));
        assert_eq!(crc32(b"", 0), Ok(0));
        assert!(crc16(b"1", 2).is_err());
    }

    #[test]
    fn data_frames_with_short_addresses() {
        // Data, PAN ID Compression, short destination and source.
        let mut frame = vec![0x41, 0x88, 0x05, 0x34, 0x12, 0x01, 0x00, 0x02, 0x00];
        frame.extend(b"hi");
        let (with_fcs, fcs) = with_fcs16(frame.clone());
        assert_eq!(
            print(&with_fcs),
            format!(
                "IEEE 802.15.4 Data packet v0 PAN ID Compression, seq 05 1234:0001 < -:0002 FCS {fcs:x} {}",
                dump(b"hi")
            )
        );
        // Without a matching FCS the last two bytes stay in the payload.
        let stored = u16::from_le_bytes(*b"hi");
        let computed = crc16(&frame, 9).expect("crc");
        assert_eq!(
            print(&frame),
            format!(
                "IEEE 802.15.4 Data packet v0 PAN ID Compression, seq 05 1234:0001 < -:0002 wrong FCS {stored:x} vs {computed:x} (assume no FCS stored) {}",
                dump(b"hi")
            )
        );
    }

    #[test]
    fn panids_of_version_2() {
        // Two extended addresses without compression have one PAN ID.
        let mut frame = vec![0x01, 0xec, 0x07, 0xaa, 0xbb];
        frame.extend([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        let (frame, fcs) = with_fcs16(frame);
        assert_eq!(
            print(&frame),
            format!(
                "IEEE 802.15.4 Data packet v2 seq 07 bbaa:08:07:06:05:04:03:02:01 < -:10:0f:0e:0d:0c:0b:0a:09 FCS {fcs:x} "
            )
        );
        // An extended source and a short destination, the case of broken
        // 6tisch stacks, have the destination PAN ID only.
        let (frame, fcs) = with_fcs16(vec![
            0x01, 0xe8, 0x07, 0xaa, 0xbb, 0x01, 0x00, 1, 2, 3, 4, 5, 6, 7, 8,
        ]);
        assert!(print(&frame).contains(&format!(
            "bbaa:0001 < -:08:07:06:05:04:03:02:01 FCS {fcs:x} "
        )));
        // Compression with one address leaves out both PAN IDs.
        let (frame, fcs) = with_fcs16(vec![0x41, 0x28, 0x07, 0x01, 0x00]);
        assert!(print(&frame).ends_with(&format!(
            "PAN ID Compression, seq 07 -:0001 < -:none FCS {fcs:x} "
        )));
        // Compression without addresses keeps the destination PAN ID.
        let (frame, fcs) = with_fcs16(vec![0x41, 0x20, 0x07, 0xaa, 0xbb]);
        assert!(print(&frame).ends_with(&format!("bbaa:none < -:none FCS {fcs:x} ")));
    }

    #[test]
    fn errors_in_the_header() {
        // The source mode is checked before the destination mode.
        assert_eq!(
            print(&[0x01, 0x44, 0x07]),
            "IEEE 802.15.4 Data packet v0 seq 07 [ERROR: Invalid src address mode]"
        );
        assert_eq!(
            print(&[0x01, 0x84, 0x07]),
            "IEEE 802.15.4 Data packet v0 seq 07 [ERROR: Invalid dst address mode]"
        );
        // Compression with one address before version 2.
        assert!(print(&[0x41, 0x08, 0x07, 0xaa, 0xbb, 0x01, 0x00]).contains(
            "seq 07 [ERROR: PAN ID Compression != 0, and only one address with frame version < 2]bbaa:0001 < -:none "
        ));
        // Suppression before version 2. The FCS of a short frame is 0.
        assert_eq!(
            print(&[0x00, 0x01]),
            "IEEE 802.15.4 Beacon packet v0 Sequence Number Suppression, [ERROR: Sequence number suppressed on frames where version < 2]seq suppressed -:none < -:none FCS 0 [ERROR: Truncated before beacon information]"
        );
        // The source side also names dst in its errors.
        assert!(
            print(&[0x01, 0x88, 0x07, 0xaa, 0xbb, 0x01, 0x00])
                .ends_with("seq 07 bbaa:0001 < [ERROR: Truncated before dst_pan]")
        );
        assert!(
            print(&[0x41, 0x88, 0x07, 0xaa, 0xbb, 0x01, 0x00, 0x02])
                .ends_with("seq 07 bbaa:0001 < -:[ERROR: Truncated before dst_addr]")
        );
    }

    #[test]
    fn short_frames_are_cut() {
        let (text, result, ll_hdr_len) = print_with(&[0x01], ieee802_15_4_if_print);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.15.4]", 1));
        assert!(result.is_ok());
        // The sequence number is read before its length check.
        let (text, result, _) = print_with(&[0x01, 0x00], ieee802_15_4_if_print);
        assert_eq!(text, "IEEE 802.15.4 Data packet v0 ");
        assert!(matches!(result, Err(Stop::Truncated)));
        // The other frame types print their name only.
        for (fc, name) in [(4, "Reserved"), (6, "Fragment"), (7, "Extended")] {
            let (text, result, ll_hdr_len) = print_with(&[fc, 0x00], ieee802_15_4_if_print);
            assert_eq!(text, format!("IEEE 802.15.4 {name} packet "));
            assert!(result.is_ok());
            assert_eq!(ll_hdr_len, 0);
        }
    }

    #[test]
    fn beacons_before_version_2() {
        // A short source, a superframe specification with the PAN
        // Coordinator and Association Permit bits, no GTS and one short and
        // one extended pending address.
        let mut frame = vec![
            0x00, 0x80, 0x09, 0x34, 0x12, 0x01, 0x00, 0xff, 0xc0, 0x00, 0x11,
        ];
        frame.extend([0x03, 0x00, 1, 2, 3, 4, 5, 6, 7, 8]);
        let (frame, fcs) = with_fcs16(frame);
        assert_eq!(
            print(&frame),
            format!(
                "IEEE 802.15.4 Beacon packet v0 seq 09 -:none < 1234:0001 FCS {fcs:x} \
                 \n\tBeacon order = 15, Superframe order = 15, Final CAP Slot = 0, PAN Coordinator, Association Permit\
                 \n\tGTS Descriptor Count = 0, \
                 \n\tPending address list, # short addresses = 1, # extended addresses = 1\
                 , Short address list = [ 0003 ], Extended address list = [ 08:07:06:05:04:03:02:01 ]"
            )
        );
        // Two GTS descriptors are printed without a line break. The
        // original takes the slot byte from the second byte of the short
        // address, one byte before the slot field.
        let (frame, _) = with_fcs16(vec![
            0x00, 0x80, 0x09, 0x34, 0x12, 0x01, 0x00, 0x21, 0x10, 0x82, 0x05, 0x05, 0x31, 0xee,
            0x06, 0x52, 0xee, 0x00,
        ]);
        assert!(print(&frame).ends_with(
            "\n\tBeacon order = 1, Superframe order = 2, Final CAP Slot = 0, BLE enabled\
             GTS Descriptor Count = 2, GTS Directions Mask = 05, \
             [ [ 3105, Start slot = 1, Length = 3 ] [ 5206, Start slot = 2, Length = 5 ] ]\
             \n\tPending address list, # short addresses = 0, # extended addresses = 0"
        ));
        // A short GTS list stops before the dump.
        let (frame, _) = with_fcs16(vec![
            0x00, 0x80, 0x09, 0x34, 0x12, 0x01, 0x00, 0x21, 0x00, 0x82, 0x05,
        ]);
        assert!(print(&frame).ends_with(" [ERROR: Truncated GTS Info List]"));
        let (frame, _) = with_fcs16(vec![0x00, 0x80, 0x09, 0x34, 0x12, 0x01, 0x00, 0x21]);
        assert!(print(&frame).ends_with("[ERROR: Truncated before beacon information]"));
    }

    #[test]
    fn command_ids() {
        let (frame, fcs) = with_fcs16(vec![0x03, 0x08, 0x09, 0x34, 0x12, 0x01, 0x00, 0x04]);
        assert_eq!(
            print(&frame),
            format!(
                "IEEE 802.15.4 Command packet v0 seq 09 1234:0001 < -:none FCS {fcs:x} Command ID = Data Request command "
            )
        );
        let (frame, _) = with_fcs16(vec![0x03, 0x08, 0x09, 0x34, 0x12, 0x01, 0x00, 0x30]);
        assert!(print(&frame).ends_with("Command ID = Reserved 0x30 "));
        let (frame, _) = with_fcs16(vec![0x03, 0x08, 0x09, 0x34, 0x12, 0x01, 0x00]);
        assert!(print(&frame).ends_with("[ERROR: Truncated before Command ID]"));
    }

    #[test]
    fn tap_headers() {
        let tap = |data: &[u8]| print_with(data, ieee802_15_4_tap_if_print);
        let (text, _, ll_hdr_len) = tap(&[0, 0, 4]);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.15.4_tap]", 3));
        assert_eq!(tap(&[1, 0, 4, 0]).0, " (invalid)");
        assert_eq!(tap(&[0, 0, 3, 0]).0, " (invalid)");
        let (text, _, ll_hdr_len) = tap(&[0, 0, 8, 0, 0]);
        assert_eq!((text.as_str(), ll_hdr_len), (" [|802.15.4_tap]", 5));
        // The frame follows the header and its length counts.
        let (text, result, ll_hdr_len) = tap(&[0, 0, 4, 0, 0x05, 0x00]);
        assert_eq!(
            text,
            "IEEE 802.15.4 Multipurpose packet ** Not implemented: 802.15.4 multipurpose frames"
        );
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 4);
    }
}
