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

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_le64addr_string;
use crate::extract::{after, get_le_u16, get_le_u32, get_le_uint, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::pcap::PacketHeader;
use crate::print::nd_default_print;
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

/// Element IDs of the header IEs, table 7-7 of 802.15.4-2015.
const H_IE_NAMES: [&str; 128] = [
    "Vendor Specific Header IE",
    "Reserved 0x01",
    "Reserved 0x02",
    "Reserved 0x03",
    "Reserved 0x04",
    "Reserved 0x05",
    "Reserved 0x06",
    "Reserved 0x07",
    "Reserved 0x08",
    "Reserved 0x09",
    "Reserved 0x0a",
    "Reserved 0x0b",
    "Reserved 0x0c",
    "Reserved 0x0d",
    "Reserved 0x0e",
    "Reserved 0x0f",
    "Reserved 0x10",
    "Reserved 0x11",
    "Reserved 0x12",
    "Reserved 0x13",
    "Reserved 0x14",
    "Reserved 0x15",
    "Reserved 0x16",
    "Reserved 0x17",
    "Reserved 0x18",
    "Reserved 0x19",
    "LE CSL IE",
    "LE RIT IE",
    "DSME PAN descriptor IE",
    "Rendezvous Time IE",
    "Time Correction IE",
    "Reserved 0x1f",
    "Reserved 0x20",
    "Extended DSME PAN descriptor IE",
    "Fragment Sequence Context Description IE",
    "Simplified Superframe Specification IE",
    "Simplified GTS Specification IE",
    "LECIM Capabilities IE",
    "TRLE Descriptor IE",
    "RCC Capabilities IE",
    "RCCN Descriptor IE",
    "Global Time IE",
    "Omnibus Header IE",
    "DA IE",
    "Reserved 0x2c",
    "Reserved 0x2d",
    "Reserved 0x2e",
    "Reserved 0x2f",
    "Reserved 0x30",
    "Reserved 0x31",
    "Reserved 0x32",
    "Reserved 0x33",
    "Reserved 0x34",
    "Reserved 0x35",
    "Reserved 0x36",
    "Reserved 0x37",
    "Reserved 0x38",
    "Reserved 0x39",
    "Reserved 0x3a",
    "Reserved 0x3b",
    "Reserved 0x3c",
    "Reserved 0x3d",
    "Reserved 0x3e",
    "Reserved 0x3f",
    "Reserved 0x40",
    "Reserved 0x41",
    "Reserved 0x42",
    "Reserved 0x43",
    "Reserved 0x44",
    "Reserved 0x45",
    "Reserved 0x46",
    "Reserved 0x47",
    "Reserved 0x48",
    "Reserved 0x49",
    "Reserved 0x4a",
    "Reserved 0x4b",
    "Reserved 0x4c",
    "Reserved 0x4d",
    "Reserved 0x4e",
    "Reserved 0x4f",
    "Reserved 0x50",
    "Reserved 0x51",
    "Reserved 0x52",
    "Reserved 0x53",
    "Reserved 0x54",
    "Reserved 0x55",
    "Reserved 0x56",
    "Reserved 0x57",
    "Reserved 0x58",
    "Reserved 0x59",
    "Reserved 0x5a",
    "Reserved 0x5b",
    "Reserved 0x5c",
    "Reserved 0x5d",
    "Reserved 0x5e",
    "Reserved 0x5f",
    "Reserved 0x60",
    "Reserved 0x61",
    "Reserved 0x62",
    "Reserved 0x63",
    "Reserved 0x64",
    "Reserved 0x65",
    "Reserved 0x66",
    "Reserved 0x67",
    "Reserved 0x68",
    "Reserved 0x69",
    "Reserved 0x6a",
    "Reserved 0x6b",
    "Reserved 0x6c",
    "Reserved 0x6d",
    "Reserved 0x6e",
    "Reserved 0x6f",
    "Reserved 0x70",
    "Reserved 0x71",
    "Reserved 0x72",
    "Reserved 0x73",
    "Reserved 0x74",
    "Reserved 0x75",
    "Reserved 0x76",
    "Reserved 0x77",
    "Reserved 0x78",
    "Reserved 0x79",
    "Reserved 0x7a",
    "Reserved 0x7b",
    "Reserved 0x7c",
    "Reserved 0x7d",
    "Header Termination 1 IE",
    "Header Termination 2 IE",
];

/// Group IDs of the payload IEs, table 7-15 of 802.15.4-2015.
const P_IE_NAMES: [&str; 16] = [
    "ESDU IE",
    "MLME IE",
    "Vendor Specific Nested IE",
    "Multiplexed IE (802.15.9)",
    "Omnibus Payload Group IE",
    "IETF IE",
    "Reserved 0x06",
    "Reserved 0x07",
    "Reserved 0x08",
    "Reserved 0x09",
    "Reserved 0x0a",
    "Reserved 0x0b",
    "Reserved 0x0c",
    "Reserved 0x0d",
    "Reserved 0x0e",
    "List termination",
];

/// Sub-IDs of the short MLME IEs, table 7-16 of 802.15.4-2015.
const P_MLME_SHORT_NAMES: [&str; 128] = [
    "Reserved for long format 0x0",
    "Reserved for long format 0x1",
    "Reserved for long format 0x2",
    "Reserved for long format 0x3",
    "Reserved for long format 0x4",
    "Reserved for long format 0x5",
    "Reserved for long format 0x6",
    "Reserved for long format 0x7",
    "Reserved for long format 0x8",
    "Reserved for long format 0x9",
    "Reserved for long format 0xa",
    "Reserved for long format 0xb",
    "Reserved for long format 0xc",
    "Reserved for long format 0xd",
    "Reserved for long format 0xe",
    "Reserved for long format 0xf",
    "Reserved 0x10",
    "Reserved 0x11",
    "Reserved 0x12",
    "Reserved 0x13",
    "Reserved 0x14",
    "Reserved 0x15",
    "Reserved 0x16",
    "Reserved 0x17",
    "Reserved 0x18",
    "Reserved 0x19",
    "TSCH Synchronization IE",
    "TSCH Slotframe and Link IE",
    "TSCH Timeslot IE",
    "Hopping timing IE",
    "Enhanced Beacon Filter IE",
    "MAC Metrics IE",
    "All MAC Metrics IE",
    "Coexistence Specification IE",
    "SUN Device Capabilities IE",
    "SUN FSK Generic PHY IE",
    "Mode Switch Parameter IE",
    "PHY Parameter Change IE",
    "O-QPSK PHY Mode IE",
    "PCA Allocation IE",
    "LECIM DSSS Operating Mode IE",
    "LECIM FSK Operating Mode IE",
    "Reserved 0x2a",
    "TVWS PHY Operating Mode Description IE",
    "TVWS Device Capabilities IE",
    "TVWS Device Category IE",
    "TVWS Device Identification IE",
    "TVWS Device Location IE",
    "TVWS Channel Information Query IE",
    "TVWS Channel Information Source IE",
    "CTM IE",
    "Timestamp IE",
    "Timestamp Difference IE",
    "TMCTP Specification IE",
    "RCC PHY Operating Mode IE",
    "Reserved 0x37",
    "Reserved 0x38",
    "Reserved 0x39",
    "Reserved 0x3a",
    "Reserved 0x3b",
    "Reserved 0x3c",
    "Reserved 0x3d",
    "Reserved 0x3e",
    "Reserved 0x3f",
    "Reserved 0x40",
    "Reserved 0x41",
    "Reserved 0x42",
    "Reserved 0x43",
    "Reserved 0x44",
    "Reserved 0x45",
    "Reserved 0x46",
    "Reserved 0x47",
    "Reserved 0x48",
    "Reserved 0x49",
    "Reserved 0x4a",
    "Reserved 0x4b",
    "Reserved 0x4c",
    "Reserved 0x4d",
    "Reserved 0x4e",
    "Reserved 0x4f",
    "Reserved 0x50",
    "Reserved 0x51",
    "Reserved 0x52",
    "Reserved 0x53",
    "Reserved 0x54",
    "Reserved 0x55",
    "Reserved 0x56",
    "Reserved 0x57",
    "Reserved 0x58",
    "Reserved 0x59",
    "Reserved 0x5a",
    "Reserved 0x5b",
    "Reserved 0x5c",
    "Reserved 0x5d",
    "Reserved 0x5e",
    "Reserved 0x5f",
    "Reserved 0x60",
    "Reserved 0x61",
    "Reserved 0x62",
    "Reserved 0x63",
    "Reserved 0x64",
    "Reserved 0x65",
    "Reserved 0x66",
    "Reserved 0x67",
    "Reserved 0x68",
    "Reserved 0x69",
    "Reserved 0x6a",
    "Reserved 0x6b",
    "Reserved 0x6c",
    "Reserved 0x6d",
    "Reserved 0x6e",
    "Reserved 0x6f",
    "Reserved 0x70",
    "Reserved 0x71",
    "Reserved 0x72",
    "Reserved 0x73",
    "Reserved 0x74",
    "Reserved 0x75",
    "Reserved 0x76",
    "Reserved 0x77",
    "Reserved 0x78",
    "Reserved 0x79",
    "Reserved 0x7a",
    "Reserved 0x7b",
    "Reserved 0x7c",
    "Reserved 0x7d",
    "Reserved 0x7e",
    "Reserved 0x7f",
];

/// Sub-IDs of the long MLME IEs, table 7-17 of 802.15.4-2015.
const P_MLME_LONG_NAMES: [&str; 16] = [
    "Reserved 0x00",
    "Reserved 0x01",
    "Reserved 0x02",
    "Reserved 0x03",
    "Reserved 0x04",
    "Reserved 0x05",
    "Reserved 0x06",
    "Reserved 0x07",
    "Vendor Specific MLME Nested IE",
    "Channel Hopping IE",
    "Reserved 0x0a",
    "Reserved 0x0b",
    "Reserved 0x0c",
    "Reserved 0x0d",
    "Reserved 0x0e",
    "Reserved 0x0f",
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

/// Removes the FCS from the end of the frame when it matches. The FCS
/// length depends on the PHY, which the frame does not tell. A 4 byte FCS
/// is tried first, then a 2 byte one. With neither the FCS may be missing
/// from the capture, and nothing is removed. Returns the new length, the
/// FCS and the CRC of the frame.
/// print-802_15_4.c, ieee802_15_4_std_frames.
fn strip_fcs(p: &[u8], caplen: u32, try_crc32: bool) -> Result<(u32, u32, u32), Stop> {
    if try_crc32 {
        let fcs = get_le_u32(p, caplen as usize - 4)?;
        let crc_check = crc32(p, caplen - 4)?;
        if crc_check == fcs {
            return Ok((caplen - 4, fcs, crc_check));
        }
    }
    let fcs = u32::from(get_le_u16(p, caplen as usize - 2)?);
    let crc_check = u32::from(crc16(p, caplen - 2)?);
    let caplen = if crc_check == fcs { caplen - 2 } else { caplen };
    Ok((caplen, fcs, crc_check))
}

/// The auxiliary security header, the information elements and the MIC
/// that follow the addresses. Returns the new offset and length, or None
/// after an error. print-802_15_4.c, ieee802_15_4_std_frames.
fn print_security_and_ies(
    ndo: &mut Netdissect,
    p: &[u8],
    mut off: usize,
    mut caplen: u32,
    security_enabled: bool,
    ie_present: bool,
) -> Result<Option<(usize, u32)>, Stop> {
    let mut security_level = 0;
    if security_enabled {
        let Some((len, level)) = print_aux_sec_header(ndo, p, off, caplen)? else {
            return Ok(None);
        };
        tcheck_len_longjmp(p, off, len as usize)?;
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
            return Ok(None);
        }
        caplen -= miclen;
        mic_start = off + caplen as usize;
    }

    let mut payload_ie_present = false;
    if ie_present {
        let Some((len, present)) = print_header_ie_list(ndo, p, off, caplen)? else {
            return Ok(None);
        };
        off += len as usize;
        caplen -= len;
        payload_ie_present = present;
    }
    if payload_ie_present {
        if security_level >= 4 {
            nd_print!(ndo, "Payload IEs present, but encrypted, cannot print ")?;
        } else {
            let Some(len) = print_payload_ie_list(ndo, p, off, caplen)? else {
                return Ok(None);
            };
            off += len as usize;
            caplen -= len;
        }
    }

    if ndo.vflag > 2 && miclen != 0 {
        nd_print!(ndo, "\n\tMIC ")?;
        for i in 0..miclen as usize {
            let byte = get_u8(p, mic_start + i)?;
            nd_print!(ndo, "{byte:02x}")?;
        }
        nd_print!(ndo, " ")?;
    }
    Ok(Some((off, caplen)))
}

/// print-802_15_4.c, ieee802_15_4_std_frames.
fn print_fcs(ndo: &mut Netdissect, fcs: u32, crc_check: u32) -> PrintResult {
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
    Ok(())
}

/// Multipurpose frames, with a short or a long frame control. Returns 0 on
/// an error and 1 otherwise. print-802_15_4.c, ieee802_15_4_mp_frame.
fn mp_frame(ndo: &mut Netdissect, p: &[u8], caplen: u32, fc: u16) -> Result<u32, Stop> {
    // A 4 byte FCS needs a frame of more than 4 bytes here.
    let (mut caplen, fcs, crc_check) = if caplen < 3 {
        (caplen, 0, 0)
    } else {
        strip_fcs(p, caplen, caplen > 4)?
    };

    let mut pan_id_present = false;
    let mut ie_present = false;
    let mut security_enabled = false;
    let mut off: usize;
    if check_bit(fc, 3) {
        // The long frame control.
        let frame_version = fc_frame_version(fc);
        nd_print!(ndo, "v{frame_version} ")?;
        pan_id_present = check_bit(fc, 8);
        ie_present = check_bit(fc, 15);
        security_enabled = check_bit(fc, 9);
        let suppressed = check_bit(fc, 10);
        if ndo.vflag > 2 {
            for (set, name) in [
                (security_enabled, "Security Enabled"),
                (check_bit(fc, 11), "Frame Pending"),
                (check_bit(fc, 14), "AR"),
                (pan_id_present, "PAN ID Present"),
                (suppressed, "Sequence Number Suppression"),
                (ie_present, "IE present"),
            ] {
                if set {
                    nd_print!(ndo, "{name}, ")?;
                }
            }
        }
        if suppressed {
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
    } else {
        // The short frame control of one byte, then the sequence number.
        // The original does not check the length, so a frame of 3 bytes
        // with a 2 byte FCS wraps it.
        let seq = get_u8(p, 1)?;
        off = 2;
        caplen = caplen.wrapping_sub(2);
        if ndo.vflag != 0 {
            nd_print!(ndo, "seq {seq:02x} ")?;
        }
    }

    let dst_addr_len = addr_len((fc >> 4) & 0x3);
    let src_addr_len = addr_len((fc >> 6) & 0x3);
    if src_addr_len < 0 {
        nd_print!(ndo, "[ERROR: Invalid src address mode]")?;
        return Ok(0);
    }
    if dst_addr_len < 0 {
        nd_print!(ndo, "[ERROR: Invalid dst address mode]")?;
        return Ok(0);
    }

    if pan_id_present {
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
    // The source has no PAN, and both sides print "dst" in their errors.
    for (len, gap) in [(dst_addr_len, " <  -:"), (src_addr_len, " ")] {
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

    let Some((off, caplen)) =
        print_security_and_ies(ndo, p, off, caplen, security_enabled, ie_present)?
    else {
        return Ok(0);
    };
    print_fcs(ndo, fcs, crc_check)?;
    if ndo.suppress_default_print == 0 {
        nd_default_print(ndo, after(p, off), caplen)?;
    }
    Ok(1)
}

/// Beacon, Data, Acknowledgement and MAC Command frames. Returns 0 on an
/// error and 1 otherwise. print-802_15_4.c, ieee802_15_4_std_frames.
fn std_frames(ndo: &mut Netdissect, p: &[u8], caplen: u32, fc: u16) -> Result<u32, Stop> {
    let (mut caplen, fcs, crc_check) = if caplen < 4 {
        (caplen, 0, 0)
    } else {
        strip_fcs(p, caplen, true)?
    };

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

    let Some((new_off, new_caplen)) =
        print_security_and_ies(ndo, p, off, caplen, check_bit(fc, 3), check_bit(fc, 9))?
    else {
        return Ok(0);
    };
    off = new_off;
    caplen = new_caplen;
    print_fcs(ndo, fcs, crc_check)?;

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

/// Prints `len` bytes from `off` as hex numbers, each with a space after
/// it, like the loops of the original.
fn print_bytes(ndo: &mut Netdissect, p: &[u8], off: usize, len: usize) -> PrintResult {
    for i in 0..len {
        let byte = get_u8(p, off + i)?;
        nd_print!(ndo, "{byte:02x} ")?;
    }
    Ok(())
}

/// The vendor-specific IEs of the header, of MLME and of the payload.
/// print-802_15_4.c, ieee802_15_4_print_header_ie.
fn print_vendor_ie(ndo: &mut Netdissect, p: &[u8], off: usize, len: usize) -> PrintResult {
    if len < 3 {
        return nd_print!(ndo, "[ERROR: Vendor OUI missing]");
    }
    let oui = (get_u8(p, off)?, get_u8(p, off + 1)?, get_u8(p, off + 2)?);
    nd_print!(ndo, "OUI = 0x{:02x}{:02x}{:02x}, ", oui.0, oui.1, oui.2)?;
    nd_print!(ndo, "Data = ")?;
    print_bytes(ndo, p, off + 3, len - 3)
}

/// The content of a header IE for `-vvvv`. Some fields are read past the
/// end of the IE, as in the original.
/// print-802_15_4.c, ieee802_15_4_print_header_ie.
fn print_header_ie(
    ndo: &mut Netdissect,
    p: &[u8],
    off: usize,
    ie_len: u16,
    element_id: u16,
) -> PrintResult {
    match element_id {
        0x00 => print_vendor_ie(ndo, p, off, usize::from(ie_len)),
        0x1a => {
            if ie_len < 4 {
                return nd_print!(ndo, "[ERROR: Truncated CSL IE]");
            }
            let phase = get_le_u16(p, off)?;
            let period = get_le_u16(p, off + 2)?;
            nd_print!(ndo, "CSL Phase = {phase}, CSL Period = {period}")?;
            if ie_len >= 6 {
                let time = get_le_u16(p, off + 4)?;
                nd_print!(ndo, ", Rendezvous time = {time}")?;
            }
            if ie_len != 4 && ie_len != 6 {
                nd_print!(ndo, " [ERROR: CSL IE length wrong]")?;
            }
            Ok(())
        }
        0x1b => {
            if ie_len < 4 {
                return nd_print!(ndo, "[ERROR: Truncated RIT IE]");
            }
            let first = get_u8(p, off)?;
            let repeat = get_u8(p, off + 1)?;
            let interval = get_le_u16(p, off + 2)?;
            nd_print!(
                ndo,
                "Time to First Listen = {first}, # of Repeat Listen = {repeat}, Repeat Listen Interval = {interval}"
            )
        }
        0x1c | 0x21 => print_dsme_pan_descriptor(ndo, p, off, ie_len.into(), element_id == 0x21),
        0x1d => {
            if ie_len != 4 {
                return nd_print!(ndo, "[ERROR: Length != 2]");
            }
            let r_time = get_le_u16(p, off)?;
            let w_u_interval = get_le_u16(p, off + 2)?;
            nd_print!(
                ndo,
                "Rendezvous time = {r_time}, Wake-up Interval = {w_u_interval}"
            )
        }
        0x1e => {
            if ie_len != 2 {
                return nd_print!(ndo, "[ERROR: Length != 2]");
            }
            let val = get_le_u16(p, off)?;
            if val & 0x8000 != 0 {
                nd_print!(ndo, "Negative ")?;
            }
            // The low 12 bits as a signed number.
            let timecorr = (((val & 0xfff) << 4) as i16) >> 4;
            nd_print!(ndo, "Ack time correction = {timecorr}, ")
        }
        _ => {
            nd_print!(ndo, "IE Data = ")?;
            print_bytes(ndo, p, off, usize::from(ie_len))
        }
    }
}

/// The DSME PAN descriptor IE and its extended form.
/// print-802_15_4.c, ieee802_15_4_print_header_ie.
fn print_dsme_pan_descriptor(
    ndo: &mut Netdissect,
    p: &[u8],
    off: usize,
    ie_len: u32,
    extended: bool,
) -> PrintResult {
    if ie_len < 2 {
        return nd_print!(ndo, "[ERROR: Truncated DSME PAN IE]");
    }
    let ss = get_le_u16(p, off)?;
    print_superframe_specification(ndo, ss)?;
    if ie_len < 3 {
        return nd_print!(ndo, "[ERROR: Truncated before pending addresses field]");
    }
    let mut ptr = 2;
    let Some(len) = print_pending_addresses(ndo, p, off + 2, ie_len - ptr)? else {
        return Ok(());
    };
    ptr += len;
    let at = |ptr: u32| off + ptr as usize;

    let mut hopping_present = false;
    if extended {
        if ie_len < ptr + 2 {
            return nd_print!(
                ndo,
                "[ERROR: Truncated before DSME Superframe Specification]"
            );
        }
        let ss = get_le_u16(p, at(ptr))?;
        ptr += 2;
        nd_print!(ndo, "Multi-superframe Order = {}", ss & 0xff)?;
        let mode = if ss & 0x100 != 0 {
            "Channel hopping mode"
        } else {
            "Channel adaptation mode"
        };
        nd_print!(ndo, ", {mode}")?;
        if ss & 0x400 != 0 {
            nd_print!(ndo, ", CAP reduction enabled")?;
        }
        if ss & 0x800 != 0 {
            nd_print!(ndo, ", Deferred beacon enabled")?;
        }
        if ss & 0x1000 != 0 {
            nd_print!(ndo, ", Hopping Sequence Present")?;
            hopping_present = true;
        }
    } else {
        if ie_len < ptr + 1 {
            return nd_print!(
                ndo,
                "[ERROR: Truncated before DSME Superframe Specification]"
            );
        }
        let ss = get_u8(p, at(ptr))?;
        ptr += 1;
        nd_print!(ndo, "Multi-superframe Order = {}", ss & 0x0f)?;
        let mode = if ss & 0x10 != 0 {
            "Channel hopping mode"
        } else {
            "Channel adaptation mode"
        };
        nd_print!(ndo, ", {mode}")?;
        if ss & 0x40 != 0 {
            nd_print!(ndo, ", CAP reduction enabled")?;
        }
        if ss & 0x80 != 0 {
            nd_print!(ndo, ", Deferred beacon enabled")?;
        }
    }

    if ie_len < ptr + 8 {
        return nd_print!(
            ndo,
            " [ERROR: Truncated before Time synchronization specification]"
        );
    }
    let timestamp = get_le_uint(p, at(ptr), 6)?;
    let offset = get_le_u16(p, at(ptr + 6))?;
    nd_print!(ndo, "Beacon timestamp = {timestamp}, offset = {offset}")?;
    ptr += 8;

    if ie_len < ptr + 4 {
        return nd_print!(ndo, " [ERROR: Truncated before Beacon Bitmap]");
    }
    let ulen = u32::from(get_le_u16(p, at(ptr + 2))?);
    let sd_index = get_le_u16(p, at(ptr))?;
    nd_print!(ndo, "SD Index = {sd_index}, Bitmap len = {ulen}, ")?;
    ptr += 4;
    if ie_len < ptr + ulen {
        return nd_print!(ndo, " [ERROR: Truncated in SD bitmap]");
    }
    nd_print!(ndo, " SD Bitmap = ")?;
    print_bytes(ndo, p, at(ptr), ulen as usize)?;
    ptr += ulen;

    if ie_len < ptr + 5 {
        return nd_print!(
            ndo,
            " [ERROR: Truncated before Channel hopping specification]"
        );
    }
    // The bitmap length is read one byte past the checked length.
    let ulen = u32::from(get_le_u16(p, at(ptr + 4))?);
    let seq_id = get_u8(p, at(ptr))?;
    let bsn = get_u8(p, at(ptr + 1))?;
    let channel_offset = get_le_u16(p, at(ptr + 2))?;
    nd_print!(
        ndo,
        "Hopping Seq ID = {seq_id}, PAN Coordinator BSN = {bsn}, Channel offset = {channel_offset}, Bitmap length = {ulen}, "
    )?;
    ptr += 5;
    if ie_len < ptr + ulen {
        return nd_print!(ndo, " [ERROR: Truncated in Channel offset bitmap]");
    }
    nd_print!(ndo, " Channel offset bitmap = ")?;
    print_bytes(ndo, p, at(ptr), ulen as usize)?;
    ptr += ulen;

    if hopping_present {
        if ie_len < ptr + 1 {
            return nd_print!(ndo, " [ERROR: Truncated in Hopping Sequence length]");
        }
        let ulen = u32::from(get_u8(p, at(ptr))?);
        ptr += 1;
        nd_print!(ndo, "Hopping Seq length = {ulen} [ ")?;
        // The original takes 2 bytes for each channel.
        if ie_len < ptr + ulen * 2 {
            return nd_print!(ndo, " [ERROR: Truncated in Channel offset bitmap]");
        }
        for i in 0..ulen {
            let channel = get_le_u16(p, at(ptr + i * 2))?;
            nd_print!(ndo, "{channel:02x} ")?;
        }
        nd_print!(ndo, "]")?;
    }
    Ok(())
}

/// Returns the bytes used by the header IEs and whether payload IEs
/// follow, or None after an error. See 7.4.2 of 802.15.4-2015.
/// print-802_15_4.c, ieee802_15_4_print_header_ie_list.
fn print_header_ie_list(
    ndo: &mut Netdissect,
    p: &[u8],
    mut off: usize,
    mut caplen: u32,
) -> Result<Option<(u32, bool)>, Stop> {
    let mut len = 0;
    loop {
        if caplen < 2 {
            nd_print!(ndo, "[ERROR: Truncated header IE]")?;
            return Ok(None);
        }
        let ie = get_le_u16(p, off)?;
        if check_bit(ie, 15) {
            nd_print!(ndo, "[ERROR: Header IE with type 1] ")?;
        }
        let ie_len = ie & 0x7f;
        // The type bit makes the IDs above 127.
        let element_id = (ie >> 7) & 0xff;
        match H_IE_NAMES.get(usize::from(element_id)) {
            None => nd_print!(
                ndo,
                "Reserved Element ID {element_id:02x}, length = {ie_len} "
            )?,
            Some(name) if ie_len == 0 => nd_print!(ndo, "\n\t{name} [")?,
            Some(name) => nd_print!(ndo, "\n\t{name} [ length = {ie_len}, ")?,
        }
        if caplen < 2 + u32::from(ie_len) {
            nd_print!(ndo, "[ERROR: Truncated IE data]")?;
            return Ok(None);
        }
        off += 2;

        if ie_len != 0 {
            if ndo.vflag > 3 {
                print_header_ie(ndo, p, off, ie_len, element_id)?;
            } else {
                nd_print!(ndo, "IE Data = ")?;
                print_bytes(ndo, p, off, usize::from(ie_len))?;
            }
        }
        nd_print!(ndo, "] ")?;
        len += 2 + u32::from(ie_len);
        off += usize::from(ie_len);
        caplen -= 2 + u32::from(ie_len);
        match element_id {
            0x7e => return Ok(Some((len, true))),
            0x7f => break,
            _ if caplen == 0 => break,
            _ => {}
        }
    }
    Ok(Some((len, false)))
}

/// The content of an MLME sub-IE for `-vvvv`. The short and long sub-IDs
/// do not overlap. print-802_15_4.c, ieee802_15_4_print_mlme_ie.
fn print_mlme_ie(
    ndo: &mut Netdissect,
    p: &[u8],
    off: usize,
    sub_ie_len: u16,
    sub_id: u16,
) -> PrintResult {
    match sub_id {
        0x08 => print_vendor_ie(ndo, p, off, usize::from(sub_ie_len)),
        0x09 => print_channel_hopping(ndo, p, off, sub_ie_len.into()),
        0x1a => {
            if sub_ie_len < 6 {
                nd_print!(ndo, "[ERROR: Length != 6]")?;
            }
            // The original reads the fields even from a short IE.
            let asn = get_le_uint(p, off, 5)?;
            let join_metric = get_u8(p, off + 5)?;
            nd_print!(ndo, "ASN = {asn:010x}, Join Metric = {join_metric} ")
        }
        0x1b => print_slotframes(ndo, p, off, sub_ie_len.into()),
        0x1c => print_timeslot(ndo, p, off, sub_ie_len),
        _ => {
            nd_print!(ndo, "IE Data = ")?;
            print_bytes(ndo, p, off, usize::from(sub_ie_len))
        }
    }
}

/// The Channel Hopping IE. print-802_15_4.c, ieee802_15_4_print_mlme_ie.
fn print_channel_hopping(
    ndo: &mut Netdissect,
    p: &[u8],
    mut off: usize,
    mut sub_ie_len: u32,
) -> PrintResult {
    if sub_ie_len < 1 {
        return nd_print!(ndo, "[ERROR: Hopping sequence ID missing]");
    }
    let id = get_u8(p, off)?;
    nd_print!(ndo, "Hopping Sequence ID = {id}")?;
    if sub_ie_len == 1 {
        return Ok(());
    }
    off += 1;
    sub_ie_len -= 1;
    if sub_ie_len < 7 {
        return nd_print!(ndo, "[ERROR: IE truncated]");
    }
    let channel_page = get_u8(p, off)?;
    let number_of_channels = get_le_u16(p, off + 1)?;
    nd_print!(
        ndo,
        "Channel Page = {channel_page}, Number of Channels = {number_of_channels}, "
    )?;
    let phy = get_le_u32(p, off + 3)?;
    nd_print!(ndo, "Phy Configuration = 0x{phy:08x}, ")?;
    off += 7;
    sub_ie_len -= 7;
    if channel_page == 9 || channel_page == 10 {
        let len = u32::from(number_of_channels).div_ceil(8);
        if sub_ie_len < len {
            return nd_print!(ndo, "[ERROR: IE truncated]");
        }
        nd_print!(ndo, "Extended bitmap = 0x")?;
        for i in 0..len as usize {
            let byte = get_u8(p, off + i)?;
            nd_print!(ndo, "{byte:02x}")?;
        }
        nd_print!(ndo, ", ")?;
        off += len as usize;
        sub_ie_len -= len;
    }
    if sub_ie_len < 2 {
        return nd_print!(ndo, "[ERROR: IE truncated]");
    }
    let len = u32::from(get_le_u16(p, off)?);
    off += 2;
    sub_ie_len -= 2;
    nd_print!(ndo, "Hopping Seq length = {len} [ ")?;
    if sub_ie_len < len * 2 {
        return nd_print!(ndo, " [ERROR: IE truncated]");
    }
    for i in 0..len as usize {
        let channel = get_le_u16(p, off + i * 2)?;
        nd_print!(ndo, "{channel:02x} ")?;
    }
    nd_print!(ndo, "]")?;
    off += len as usize * 2;
    sub_ie_len -= len * 2;
    if sub_ie_len < 2 {
        return nd_print!(ndo, "[ERROR: IE truncated]");
    }
    let hop = get_le_u16(p, off)?;
    nd_print!(ndo, "Current hop = {hop}")
}

/// The TSCH Slotframe and Link IE. A short slotframe or link ends its
/// own loop only, as in the original.
/// print-802_15_4.c, ieee802_15_4_print_mlme_ie.
fn print_slotframes(ndo: &mut Netdissect, p: &[u8], off: usize, sub_ie_len: u32) -> PrintResult {
    if sub_ie_len < 1 {
        return nd_print!(ndo, "[ERROR: Truncated IE]");
    }
    let sf_num = get_u8(p, off)?;
    nd_print!(ndo, "Slotframes = {sf_num} ")?;
    let mut o: u32 = 1;
    let at = |o: u32| off + o as usize;
    for _ in 0..sf_num {
        if sub_ie_len < o + 4 {
            nd_print!(ndo, "[ERROR: Truncated IE before slotframes]")?;
            break;
        }
        let links = get_u8(p, at(o + 3))?;
        let handle = get_u8(p, at(o))?;
        let size = get_le_u16(p, at(o + 1))?;
        nd_print!(
            ndo,
            "\n\t\t\t[ Handle {handle}, size = {size}, links = {links} "
        )?;
        o += 4;
        for _ in 0..links {
            if sub_ie_len < o + 5 {
                nd_print!(ndo, "[ERROR: Truncated IE links]")?;
                break;
            }
            let opts = get_u8(p, at(o + 4))?;
            let timeslot = get_le_u16(p, at(o))?;
            let offset = get_le_u16(p, at(o + 2))?;
            nd_print!(
                ndo,
                "\n\t\t\t\t[ Timeslot =  {timeslot}, Offset = {offset}, Options = "
            )?;
            for (mask, name) in [
                (0x1, "TX "),
                (0x2, "RX "),
                (0x4, "Shared "),
                (0x8, "Timekeeping "),
                (0x10, "Priority "),
            ] {
                if opts & mask != 0 {
                    nd_print!(ndo, "{name}")?;
                }
            }
            o += 5;
            nd_print!(ndo, "] ")?;
        }
        nd_print!(ndo, "] ")?;
    }
    Ok(())
}

/// The TSCH Timeslot IE. print-802_15_4.c, ieee802_15_4_print_mlme_ie.
fn print_timeslot(ndo: &mut Netdissect, p: &[u8], off: usize, sub_ie_len: u16) -> PrintResult {
    const FIELDS: [&str; 12] = [
        "CCA Offset",
        "CCA",
        "TX Offset",
        "RX Offset",
        "RX Ack Delay",
        "TX Ack Delay",
        "RX Wait",
        "Ack Wait",
        "RX TX",
        "Max Ack",
        "Max TX",
        "Time slot Length",
    ];
    match sub_ie_len {
        1 => {
            let id = get_u8(p, off)?;
            nd_print!(ndo, "Time slot ID = {id} ")
        }
        25 | 27 => {
            // The long form has 3 byte Max TX and Time slot Length.
            let id = get_u8(p, off)?;
            let mut values = [0u64; 12];
            for (i, value) in values.iter_mut().enumerate() {
                let at = off + 1 + i * 2;
                *value = if sub_ie_len == 27 && i >= 10 {
                    get_le_uint(p, at + (i - 10), 3)?
                } else {
                    u64::from(get_le_u16(p, at)?)
                };
            }
            nd_print!(ndo, "Time slot ID = {id}")?;
            for (name, value) in FIELDS.iter().zip(values) {
                nd_print!(ndo, ", {name} = {value}")?;
            }
            nd_print!(ndo, " ")
        }
        _ => {
            nd_print!(ndo, "[ERROR: Length not 1, 25, or 27]")?;
            nd_print!(ndo, "\n\t\t\tIE Data = ")?;
            print_bytes(ndo, p, off, usize::from(sub_ie_len))
        }
    }
}

/// The MLME IE list in a payload IE. See 7.4.3.2 of 802.15.4-2015.
/// print-802_15_4.c, ieee802_15_4_print_mlme_ie_list.
fn print_mlme_ie_list(
    ndo: &mut Netdissect,
    p: &[u8],
    mut off: usize,
    mut ie_len: u16,
) -> PrintResult {
    loop {
        if ie_len < 2 {
            return nd_print!(ndo, "[ERROR: Truncated MLME IE]");
        }
        let ie = get_le_u16(p, off)?;
        let long = check_bit(ie, 15);
        let (sub_ie_len, sub_id, names) = if long {
            (ie & 0x3ff, (ie >> 11) & 0x0f, &P_MLME_LONG_NAMES[..])
        } else {
            (ie & 0xff, (ie >> 8) & 0x7f, &P_MLME_SHORT_NAMES[..])
        };
        off += 2;
        let name = names.get(usize::from(sub_id)).copied().unwrap_or_default();
        nd_print!(ndo, "\n\t\t{name} [ length = {sub_ie_len}, ")?;
        if u32::from(ie_len) < 2 + u32::from(sub_ie_len) {
            return nd_print!(ndo, "[ERROR: Truncated IE data]");
        }
        if sub_ie_len != 0 {
            if ndo.vflag > 3 {
                print_mlme_ie(ndo, p, off, sub_ie_len, sub_id)?;
            } else if ndo.vflag > 2 {
                nd_print!(ndo, "IE Data = ")?;
                print_bytes(ndo, p, off, usize::from(sub_ie_len))?;
            }
        }
        nd_print!(ndo, "] ")?;
        off += usize::from(sub_ie_len);
        ie_len -= 2 + sub_ie_len;
        if ie_len == 0 {
            return Ok(());
        }
    }
}

/// The Multiplexed IE of 802.15.9.
/// print-802_15_4.c, ieee802_15_4_print_mpx_ie.
fn print_mpx_ie(ndo: &mut Netdissect, p: &[u8], off: usize, ie_len: u16) -> PrintResult {
    if ie_len < 1 {
        return nd_print!(ndo, "[ERROR: Transaction control byte missing]");
    }
    let control = get_u8(p, off)?;
    let transfer_type = control & 0x7;
    let tid = control >> 3;
    let data_start: u16;
    match transfer_type {
        0x00 | 0x01 => {
            let small = if transfer_type == 0x01 {
                " with small Multiplex ID"
            } else {
                ""
            };
            nd_print!(ndo, "Type = Full upper layer fragment{small}, ")?;
            if transfer_type == 0x00 {
                if ie_len < 3 {
                    return nd_print!(ndo, "[ERROR: Multiplex ID missing]");
                }
                data_start = 3;
                let id = get_le_u16(p, off + 1)?;
                nd_print!(ndo, "tid = 0x{tid:02x}, Multiplex ID = 0x{id:04x}, ")?;
            } else {
                data_start = 1;
                nd_print!(ndo, "Multiplex ID = 0x{tid:04x}, ")?;
            }
        }
        0x02 | 0x04 => {
            if ie_len < 2 {
                return nd_print!(ndo, "[ERROR: fragment number missing]");
            }
            let fragment_number = get_u8(p, off + 1)?;
            let kind = match (transfer_type, fragment_number) {
                (0x02, 0) => "First fragment",
                (0x02, _) => "Middle fragment",
                _ => "Last fragment",
            };
            nd_print!(
                ndo,
                "Type = {kind}, tid = 0x{tid:02x}, fragment = 0x{fragment_number:02x}, "
            )?;
            if fragment_number == 0 {
                if ie_len < 6 {
                    return nd_print!(
                        ndo,
                        "[ERROR: Total upper layer size or multiplex ID missing]"
                    );
                }
                let total_size = get_le_u16(p, off + 2)?;
                let multiplex_id = get_le_u16(p, off + 4)?;
                nd_print!(
                    ndo,
                    "Total upper layer size = 0x{total_size:04x}, Multiplex ID = 0x{multiplex_id:04x}, "
                )?;
                data_start = 6;
            } else {
                data_start = 2;
            }
        }
        0x06 => {
            return match ie_len {
                1 => nd_print!(ndo, "Type = Abort, tid = 0x{tid:02x}, no max size given"),
                3 => {
                    let max = get_le_u16(p, off + 1)?;
                    nd_print!(
                        ndo,
                        "Type = Abort, tid = 0x{tid:02x}, max size = 0x{max:04x}"
                    )
                }
                _ => {
                    nd_print!(
                        ndo,
                        "Type = Abort, tid = 0x{tid:02x}, invalid length = {ie_len} (not 1 or 3)"
                    )?;
                    nd_print!(ndo, "Abort data = ")?;
                    print_bytes(ndo, p, off + 1, usize::from(ie_len - 1))
                }
            };
        }
        _ => {
            nd_print!(
                ndo,
                "Type = {transfer_type} (Reserved), tid = 0x{tid:02x}, "
            )?;
            data_start = 1;
        }
    }
    nd_print!(ndo, "Upper layer data = ")?;
    print_bytes(
        ndo,
        p,
        off + usize::from(data_start),
        usize::from(ie_len.saturating_sub(data_start)),
    )
}

/// Returns the bytes used by the payload IEs, or None after an error. See
/// 7.4.3 of 802.15.4-2015.
/// print-802_15_4.c, ieee802_15_4_print_payload_ie_list.
fn print_payload_ie_list(
    ndo: &mut Netdissect,
    p: &[u8],
    mut off: usize,
    mut caplen: u32,
) -> Result<Option<u32>, Stop> {
    let mut len = 0;
    loop {
        if caplen < 2 {
            nd_print!(ndo, "[ERROR: Truncated header IE]")?;
            return Ok(None);
        }
        let ie = get_le_u16(p, off)?;
        if !check_bit(ie, 15) {
            nd_print!(ndo, "[ERROR: Payload IE with type 0] ")?;
        }
        let ie_len = ie & 0x3ff;
        let group_id = (ie >> 11) & 0x0f;
        off += 2;
        let name = P_IE_NAMES
            .get(usize::from(group_id))
            .copied()
            .unwrap_or_default();
        if ie_len == 0 {
            nd_print!(ndo, "\n\t{name} [")?;
        } else {
            nd_print!(ndo, "\n\t{name} [ length = {ie_len}, ")?;
        }
        if caplen < 2 + u32::from(ie_len) {
            nd_print!(ndo, "[ERROR: Truncated IE data]")?;
            return Ok(None);
        }
        let ie_bytes = usize::from(ie_len);
        if ie_len != 0 {
            match group_id {
                _ if ndo.vflag <= 3 => {
                    nd_print!(ndo, "IE Data = ")?;
                    print_bytes(ndo, p, off, ie_bytes)?;
                }
                0x1 => print_mlme_ie_list(ndo, p, off, ie_len)?,
                0x2 => print_vendor_ie(ndo, p, off, ie_bytes)?,
                0x3 => print_mpx_ie(ndo, p, off, ie_len)?,
                0x5 => {
                    let subtype = get_u8(p, off)?;
                    nd_print!(ndo, "Subtype ID = 0x{subtype:02x}, Subtype content = ")?;
                    print_bytes(ndo, p, off + 1, ie_bytes - 1)?;
                }
                _ => {
                    nd_print!(ndo, "IE Data = ")?;
                    print_bytes(ndo, p, off, ie_bytes)?;
                }
            }
        }
        nd_print!(ndo, "]\n\t")?;
        len += 2 + u32::from(ie_len);
        off += ie_bytes;
        caplen -= 2 + u32::from(ie_len);
        if group_id == 0xf || caplen == 0 {
            return Ok(Some(len));
        }
    }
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
        0x05 => mp_frame(ndo, p, caplen, fc),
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
        assert_eq!(H_IE_NAMES.to_vec(), c_strings(&source, "h_ie_names"));
        assert_eq!(P_IE_NAMES.to_vec(), c_strings(&source, "p_ie_names"));
        assert_eq!(
            P_MLME_SHORT_NAMES.to_vec(),
            c_strings(&source, "p_mlme_short_names")
        );
        assert_eq!(
            P_MLME_LONG_NAMES.to_vec(),
            c_strings(&source, "p_mlme_long_names")
        );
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
            "IEEE 802.15.4 Multipurpose packet seq 00 -:none <  -:none FCS 0 "
        );
        assert!(result.is_ok());
        assert_eq!(ll_hdr_len, 5);
    }
}
