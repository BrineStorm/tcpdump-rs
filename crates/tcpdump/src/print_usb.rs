// Copyright 2009 Bert Vermeulen <bert@biot.com>
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by Paolo Abeni.''
// The name of author may not be used to endorse or promote products derived
// from this software without specific prior written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// Support for USB packets

//! The headers of the USB capture of Linux. print-usb.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_le_u16, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::util_print::nd_print_protocol_caps;

const URB_ISOCHRONOUS: u8 = 0x0;
const URB_INTERRUPT: u8 = 0x1;
const URB_CONTROL: u8 = 0x2;
const URB_BULK: u8 = 0x3;

const URB_SUBMIT: u8 = b'S';
const URB_COMPLETE: u8 = b'C';
const URB_ERROR: u8 = b'E';

// The offsets in struct _usb_header.
const EVENT_TYPE: usize = 8;
const TRANSFER_TYPE: usize = 9;
const ENDPOINT_NUMBER: usize = 10;
const DEVICE_ADDRESS: usize = 11;
const BUS_ID: usize = 12;

/// The size of pcap_usb_header.
const USB_HEADER_LEN: u32 = 48;
/// The size of pcap_usb_header_mmapped.
const USB_HEADER_MMAPPED_LEN: u32 = 64;

/// Which way the data goes. print-usb.c, get_direction.
enum Direction {
    In,
    Out,
}

/// print-usb.c, get_direction.
fn get_direction(transfer_type: u8, event_type: u8) -> Option<Direction> {
    match (transfer_type, event_type) {
        (URB_BULK | URB_CONTROL | URB_ISOCHRONOUS, URB_SUBMIT)
        | (URB_INTERRUPT, URB_COMPLETE | URB_ERROR) => Some(Direction::Out),
        (URB_BULK | URB_CONTROL | URB_ISOCHRONOUS, URB_COMPLETE | URB_ERROR)
        | (URB_INTERRUPT, URB_SUBMIT) => Some(Direction::In),
        _ => None,
    }
}

/// print-usb.c, usb_header_print.
fn usb_header_print(ndo: &mut Netdissect, uh: &[u8]) -> PrintResult {
    ndo.protocol = "usb";
    nd_print_protocol_caps(ndo)?;
    if ndo.qflag != 0 {
        return Ok(());
    }
    nd_print!(ndo, " ")?;
    let transfer_type = get_u8(uh, TRANSFER_TYPE)?;
    nd_print!(
        ndo,
        "{}",
        match transfer_type {
            URB_ISOCHRONOUS => "ISOCHRONOUS",
            URB_INTERRUPT => "INTERRUPT",
            URB_CONTROL => "CONTROL",
            URB_BULK => "BULK",
            _ => " ?",
        }
    )?;
    let event_type = get_u8(uh, EVENT_TYPE)?;
    nd_print!(
        ndo,
        "{}",
        match event_type {
            URB_SUBMIT => " SUBMIT",
            URB_COMPLETE => " COMPLETE",
            URB_ERROR => " ERROR",
            _ => " ?",
        }
    )?;
    match get_direction(transfer_type, event_type) {
        Some(Direction::In) => nd_print!(ndo, " from")?,
        Some(Direction::Out) => nd_print!(ndo, " to")?,
        None => {}
    }
    // The bus is in the byte order of the host, which libpcap fixes for
    // files from the other order. The expected outputs come from a
    // little-endian host.
    nd_print!(
        ndo,
        " {}:{}:{}",
        get_le_u16(uh, BUS_ID)?,
        get_u8(uh, DEVICE_ADDRESS)?,
        get_u8(uh, ENDPOINT_NUMBER)? & 0x7f
    )
}

/// The printer of the link type USB_LINUX. print-usb.c,
/// usb_linux_48_byte_if_print.
pub fn usb_linux_48_byte_if_print(
    ndo: &mut Netdissect,
    _h: &PacketHeader,
    p: &[u8],
) -> PrintResult {
    ndo.protocol = "usb_linux_48_byte";
    tcheck_len_longjmp(p, 0, USB_HEADER_LEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(USB_HEADER_LEN);
    usb_header_print(ndo, p)
}

/// The printer of the link type USB_LINUX_MMAPPED. print-usb.c,
/// usb_linux_64_byte_if_print.
pub fn usb_linux_64_byte_if_print(
    ndo: &mut Netdissect,
    _h: &PacketHeader,
    p: &[u8],
) -> PrintResult {
    ndo.protocol = "usb_linux_64_byte";
    tcheck_len_longjmp(p, 0, USB_HEADER_MMAPPED_LEN as usize)?;
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(USB_HEADER_MMAPPED_LEN);
    usb_header_print(ndo, p)
}
