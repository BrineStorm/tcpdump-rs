// Copyright (c) 1993, 1994, 1995, 1996, 1997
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

//! The work on every packet read from a file, after pcap-util.c of libpcap.
//! Some pseudo-headers are written in the byte order of the machine that
//! captured them, and the reader turns them into the byte order of this
//! machine. The fields are then read in this byte order, like in C.

#![deny(clippy::indexing_slicing)]

use super::PacketHeader;
use super::dlt::{
    DLT_LINUX_SLL, DLT_LINUX_SLL2, DLT_NFLOG, DLT_PFLOG, DLT_USB_LINUX, DLT_USB_LINUX_MMAPPED,
};

/// pcap/sll.h.
const LINUX_SLL_P_CAN: u16 = 0x000c;
const LINUX_SLL_P_CANFD: u16 = 0x000d;
const LINUX_SLL_P_CANXL: u16 = 0x000e;
/// `sizeof(struct sll_header)` and `sizeof(struct sll2_header)`.
const SLL_HDR_LEN: u32 = 16;
const SLL2_HDR_LEN: u32 = 20;

/// pcap/usb.h.
const URB_TRANSFER_IN: u8 = 0x80;
const URB_ISOCHRONOUS: u8 = 0x0;
const URB_COMPLETE: u8 = b'C';
const USB_MAXDESC: u32 = 128;
/// `sizeof(pcap_usb_header_mmapped)` and `sizeof(usb_isodesc)`.
const USB_MMAPPED_HDR_LEN: u32 = 64;
const USB_ISODESC_LEN: u32 = 16;
/// Offsets in `pcap_usb_header_mmapped`.
const USB_EVENT_TYPE: usize = 8;
const USB_TRANSFER_TYPE: usize = 9;
const USB_ENDPOINT_NUMBER: usize = 10;
const USB_DATA_FLAG: usize = 15;
const USB_URB_LEN: usize = 32;
const USB_NDESC: usize = 60;

/// `sizeof(nflog_hdr_t)` and `sizeof(nflog_tlv_t)`.
const NFLOG_HDR_LEN: u32 = 4;
const NFLOG_TLV_LEN: u32 = 4;

/// SWAPSHORT, SWAPLONG and SWAPLL of the field of `size` bytes at `at`.
fn swap(buf: &mut [u8], at: usize, size: usize) -> Option<()> {
    buf.get_mut(at..at.checked_add(size)?)?.reverse();
    Some(())
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        buf.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        buf.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The uid, pid, rule_uid and rule_pid fields of `struct pfloghdr` in
/// pflog.h, as the offsets past them. The header has its own length.
fn swap_pflog_header(caplen: u32, length: u32, buf: &mut [u8]) -> Option<()> {
    for end in [48, 52, 56, 60] {
        if caplen < end || length < end {
            return None;
        }
        if u32::from(*buf.first()?) < end {
            return None;
        }
        swap(buf, end as usize - 4, 4)?;
    }
    Some(())
}

/// The CAN ID of `pcap_can_socketcan_hdr`, and the priority and VCID, the
/// payload length and the acceptance field of `pcap_can_socketcan_xl_hdr`.
fn swap_socketcan_header(protocol: u16, caplen: u32, length: u32, buf: &mut [u8]) -> Option<()> {
    // The offset and the size of each field.
    let fields: &[(usize, usize)] = match protocol {
        LINUX_SLL_P_CAN | LINUX_SLL_P_CANFD => &[(0, 4)],
        LINUX_SLL_P_CANXL => &[(0, 4), (6, 2), (8, 4)],
        _ => return None,
    };
    for &(at, size) in fields {
        let end = (at + size) as u32;
        if caplen < end || length < end {
            return None;
        }
        swap(buf, at, size)?;
    }
    Some(())
}

/// swap_linux_sll_socketcan_header and swap_linux_sll2_socketcan_header.
/// `protocol_at` is the offset of the protocol field in big-endian order.
fn swap_sll_socketcan_header(
    caplen: u32,
    length: u32,
    buf: &mut [u8],
    header_len: u32,
    protocol_at: usize,
) -> Option<()> {
    if caplen < header_len || length < header_len {
        return None;
    }
    let protocol = u16::from_be_bytes(buf.get(protocol_at..protocol_at + 2)?.try_into().ok()?);
    let payload = buf.get_mut(header_len as usize..)?;
    swap_socketcan_header(protocol, caplen - header_len, length - header_len, payload)
}

/// The fields of `pcap_usb_header_mmapped` in pcap/usb.h. Each field is
/// swapped only when the captured data reaches past it.
fn swap_linux_usb_header(caplen: u32, buf: &mut [u8], header_len_64_bytes: bool) -> Option<()> {
    let caplen = u64::from(caplen);
    // The offset past the field, which skips the fields of one byte too.
    let mut offset: u64 = 0;
    let mut field = |buf: &mut [u8], skip: u64, size: usize| -> Option<()> {
        offset += skip;
        if caplen < offset {
            return None;
        }
        swap(buf, usize::try_from(offset).ok()? - size, size)
    };
    field(buf, 8, 8)?; // id
    field(buf, 4 + 2, 2)?; // bus_id
    field(buf, 2 + 8, 8)?; // ts_sec
    field(buf, 4, 4)?; // ts_usec
    field(buf, 4, 4)?; // status
    field(buf, 4, 4)?; // urb_len
    field(buf, 4, 4)?; // data_len
    let isochronous = *buf.get(USB_TRANSFER_TYPE)? == URB_ISOCHRONOUS;
    if isochronous {
        field(buf, 4, 4)?; // s.iso.error_count
        field(buf, 4, 4)?; // s.iso.numdesc
    } else {
        // The USB setup header. pcap-util.c skips it without a check, and
        // the check of the next field fails as well.
        field(buf, 8, 0)?;
    }
    if header_len_64_bytes {
        field(buf, 4, 4)?; // interval
        field(buf, 4, 4)?; // start_frame
        field(buf, 4, 4)?; // xfer_flags
        field(buf, 4, 4)?; // ndesc
        if isochronous {
            let ndesc = u32_at(buf, USB_NDESC)?;
            for _ in 0..ndesc {
                field(buf, 4, 4)?; // status
                field(buf, 4, 4)?; // offset
                field(buf, 4, 4)?; // len
                // The padding, skipped without a check in pcap-util.c.
                field(buf, 4, 0)?;
            }
        }
    }
    Some(())
}

/// The type and the length of each TLV after `nflog_hdr_t` in pcap/nflog.h.
fn swap_nflog_header(caplen: u32, length: u32, buf: &mut [u8]) -> Option<()> {
    if caplen < NFLOG_HDR_LEN || length < NFLOG_HDR_LEN {
        return None;
    }
    // nflog_version.
    if *buf.get(1)? != 0 {
        return None;
    }
    let mut length = length - NFLOG_HDR_LEN;
    let mut caplen = caplen - NFLOG_HDR_LEN;
    let mut p = NFLOG_HDR_LEN as usize;
    while caplen >= NFLOG_TLV_LEN {
        swap(buf, p + 2, 2)?; // tlv_type
        swap(buf, p, 2)?; // tlv_length
        let mut size = u32::from(u16_at(buf, p)?);
        if size % 4 != 0 {
            size += 4 - size % 4;
        }
        // The TLV must have room for its own header.
        if size < NFLOG_TLV_LEN {
            return None;
        }
        if caplen < size || length < size {
            return None;
        }
        length -= size;
        caplen -= size;
        p += size as usize;
    }
    Some(())
}

/// swap_pseudo_headers.
fn swap_pseudo_headers(linktype: u32, hdr: &PacketHeader, data: &mut [u8]) {
    let (caplen, len) = (hdr.caplen, hdr.len);
    let _ = match linktype {
        DLT_PFLOG => swap_pflog_header(caplen, len, data),
        DLT_LINUX_SLL => swap_sll_socketcan_header(caplen, len, data, SLL_HDR_LEN, 14),
        DLT_LINUX_SLL2 => swap_sll_socketcan_header(caplen, len, data, SLL2_HDR_LEN, 0),
        DLT_USB_LINUX => swap_linux_usb_header(caplen, data, false),
        DLT_USB_LINUX_MMAPPED => swap_linux_usb_header(caplen, data, true),
        DLT_NFLOG => swap_nflog_header(caplen, len, data),
        _ => None,
    };
}

/// u_int_sum of pcap-usb-linux-common.h, a sum clamped at UINT_MAX.
fn u_int_sum(a: u32, b: u32) -> u32 {
    a.saturating_add(b)
}

/// iso_pseudo_header_len of pcap-usb-linux-common.h. The caller keeps
/// `ndesc` at USB_MAXDESC or below.
fn iso_pseudo_header_len(ndesc: u32) -> u32 {
    USB_MMAPPED_HDR_LEN + ndesc * USB_ISODESC_LEN
}

/// incoming_isochronous_transfer_completed_len of
/// pcap-usb-linux-common.h. The end of the data that the isochronous
/// descriptors in the captured data point to, after the headers.
fn incoming_isochronous_transfer_completed_len(caplen: u32, data: &[u8], ndesc: u32) -> u32 {
    let mut bytes_left = caplen - USB_MMAPPED_HDR_LEN;
    let mut pre_truncation_data_len = 0;
    let mut desc_at = USB_MMAPPED_HDR_LEN as usize;
    let mut desc = 0;
    while desc < ndesc && bytes_left >= USB_ISODESC_LEN {
        let offset = u32_at(data, desc_at + 4).unwrap_or(0);
        let len = u32_at(data, desc_at + 8).unwrap_or(0);
        if len != 0 {
            pre_truncation_data_len = pre_truncation_data_len.max(u_int_sum(offset, len));
        }
        desc += 1;
        bytes_left -= USB_ISODESC_LEN;
        desc_at += USB_ISODESC_LEN as usize;
    }
    u_int_sum(iso_pseudo_header_len(ndesc), pre_truncation_data_len)
}

/// pcapint_post_process. Swaps the pseudo-headers of a file in the other
/// byte order, and fixes the length of an incoming isochronous transfer
/// that older versions of libpcap computed from the raw URB length.
pub(super) fn post_process(linktype: u32, swapped: bool, hdr: &mut PacketHeader, data: &mut [u8]) {
    if swapped {
        swap_pseudo_headers(linktype, hdr, data);
    }
    if linktype == DLT_USB_LINUX_MMAPPED {
        let _ = fix_linux_usb_mmapped_length(hdr, data);
    }
}

/// The part of pcapint_post_process for DLT_USB_LINUX_MMAPPED. It needs the
/// whole pseudo-header and a sane number of descriptors.
fn fix_linux_usb_mmapped_length(hdr: &mut PacketHeader, data: &[u8]) -> Option<()> {
    if hdr.caplen < USB_MMAPPED_HDR_LEN {
        return None;
    }
    let ndesc = u32_at(data, USB_NDESC)?;
    if ndesc > USB_MAXDESC {
        return None;
    }
    let byte = |at: usize| data.get(at).copied();
    // is_isochronous_transfer_completion.
    let completion = byte(USB_TRANSFER_TYPE)? == URB_ISOCHRONOUS
        && byte(USB_EVENT_TYPE)? == URB_COMPLETE
        && byte(USB_ENDPOINT_NUMBER)? & URB_TRANSFER_IN != 0;
    // packet_length_might_be_wrong adds in unsigned 32-bit numbers.
    let old_style_packet_length =
        iso_pseudo_header_len(ndesc).wrapping_add(u32_at(data, USB_URB_LEN)?);
    // A data_flag of 0 means that the packet has data.
    if byte(USB_DATA_FLAG)? == 0 && completion && hdr.len == old_style_packet_length {
        if hdr.caplen < iso_pseudo_header_len(ndesc) {
            return None;
        }
        let len = incoming_isochronous_transfer_completed_len(hdr.caplen, data, ndesc);
        if len >= hdr.caplen {
            hdr.len = len;
        }
        // The length is never below the captured length.
        if hdr.caplen > hdr.len {
            hdr.len = hdr.caplen;
        }
    }
    Some(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A field written by a machine of the other byte order.
    fn other32(value: u32) -> [u8; 4] {
        value.swap_bytes().to_ne_bytes()
    }

    fn other16(value: u16) -> [u8; 2] {
        value.swap_bytes().to_ne_bytes()
    }

    fn header(caplen: usize, len: usize) -> PacketHeader {
        PacketHeader {
            caplen: caplen as u32,
            len: len as u32,
            ..PacketHeader::default()
        }
    }

    fn processed(
        linktype: u32,
        swapped: bool,
        hdr: PacketHeader,
        data: &[u8],
    ) -> (PacketHeader, Vec<u8>) {
        let mut hdr = hdr;
        let mut data = data.to_vec();
        post_process(linktype, swapped, &mut hdr, &mut data);
        (hdr, data)
    }

    /// swap_pflog_header stops at the first field past the captured data or
    /// past the length of the header.
    #[test]
    fn pflog_fields_within_the_header_are_swapped() {
        let mut data = vec![0u8; 64];
        for (at, value) in [(44, 1u32), (48, 2), (52, 3), (56, 4)] {
            data[at..at + 4].copy_from_slice(&other32(value));
        }
        let fields = |data: &[u8]| -> Vec<u32> {
            (44..60)
                .step_by(4)
                .map(|at| u32_at(data, at).unwrap())
                .collect()
        };
        let swapped = [1, 2, 3, 4];
        let kept = [1u32, 2, 3, 4].map(u32::swap_bytes);
        data[0] = 64;
        let (_, out) = processed(DLT_PFLOG, true, header(64, 64), &data);
        assert_eq!(fields(&out), swapped);
        let (_, out) = processed(DLT_PFLOG, false, header(64, 64), &data);
        assert_eq!(fields(&out), kept);
        // The header ends in the pid field.
        data[0] = 51;
        let (_, out) = processed(DLT_PFLOG, true, header(64, 64), &data);
        assert_eq!(fields(&out), [swapped[0], kept[1], kept[2], kept[3]]);
        // The packet on the wire ends in the rule_uid field.
        data[0] = 64;
        let (_, out) = processed(DLT_PFLOG, true, header(64, 55), &data);
        assert_eq!(fields(&out), [swapped[0], swapped[1], kept[2], kept[3]]);
        let (_, out) = processed(DLT_PFLOG, true, header(47, 64), &data[..47]);
        assert_eq!(out, data[..47]);
    }

    /// swap_linux_sll_socketcan_header, swap_linux_sll2_socketcan_header and
    /// swap_socketcan_header.
    #[test]
    fn socketcan_headers_behind_sll_are_swapped() {
        let can = |protocol: u16| {
            let mut data = vec![0u8; 16];
            data[14..16].copy_from_slice(&protocol.to_be_bytes());
            data.extend_from_slice(&other32(0x1234_5678));
            data.extend_from_slice(&[8, 0, 0, 0]);
            data
        };
        for protocol in [LINUX_SLL_P_CAN, LINUX_SLL_P_CANFD] {
            let data = can(protocol);
            let (_, out) = processed(DLT_LINUX_SLL, true, header(24, 24), &data);
            assert_eq!(u32_at(&out, 16), Some(0x1234_5678));
            assert_eq!(out[20..], data[20..]);
            // The CAN ID is past the captured data.
            let (_, out) = processed(DLT_LINUX_SLL, true, header(19, 24), &data[..19]);
            assert_eq!(out, data[..19]);
        }
        let data = can(0x0800);
        assert_eq!(
            processed(DLT_LINUX_SLL, true, header(24, 24), &data).1,
            data
        );

        // SLL2 has the protocol first, and CAN XL has three fields.
        let mut data = vec![0u8; 20];
        data[0..2].copy_from_slice(&LINUX_SLL_P_CANXL.to_be_bytes());
        data.extend_from_slice(&other32(0x0102_0304));
        data.extend_from_slice(&[0xaa, 0xbb]);
        data.extend_from_slice(&other16(0x0506));
        data.extend_from_slice(&other32(0x0708_090a));
        let (_, out) = processed(DLT_LINUX_SLL2, true, header(32, 32), &data);
        assert_eq!(u32_at(&out, 20), Some(0x0102_0304));
        assert_eq!(out[24..26], [0xaa, 0xbb]);
        assert_eq!(u16_at(&out, 26), Some(0x0506));
        assert_eq!(u32_at(&out, 28), Some(0x0708_090a));
        // The packet on the wire ends in the acceptance field.
        let (_, out) = processed(DLT_LINUX_SLL2, true, header(32, 31), &data);
        assert_eq!(u16_at(&out, 26), Some(0x0506));
        assert_eq!(out[28..], data[28..]);
    }

    /// A pcap_usb_header_mmapped of an incoming completion, with every field
    /// in the other byte order, followed by the descriptors.
    fn usb(transfer_type: u8, ndesc: u32, descs: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0x0102_0304_0506_0708u64.swap_bytes().to_ne_bytes());
        data.extend_from_slice(&[URB_COMPLETE, transfer_type, 0x81, 5]);
        data.extend_from_slice(&other16(3));
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&1_000_000_000i64.swap_bytes().to_ne_bytes());
        // ts_usec, status, urb_len, data_len, the union of 8 bytes,
        // interval, start_frame, xfer_flags and ndesc.
        for value in [123_456, 7, 1000, 40, 11, 12, 13, 14, 15, ndesc] {
            data.extend_from_slice(&other32(value));
        }
        for &(status, offset, len) in descs {
            for value in [status, offset, len, 0xdead] {
                data.extend_from_slice(&other32(value));
            }
        }
        data
    }

    /// swap_linux_usb_header.
    #[test]
    fn usb_headers_are_swapped_up_to_the_captured_data() {
        let data = usb(URB_ISOCHRONOUS, 2, &[(1, 0, 10), (2, 10, 20)]);
        assert_eq!(data.len(), 96);
        let (_, out) = processed(DLT_USB_LINUX_MMAPPED, true, header(96, 1000), &data);
        assert_eq!(out[0..8], 0x0102_0304_0506_0708u64.to_ne_bytes());
        assert_eq!(out[8..12], data[8..12]);
        assert_eq!(u16_at(&out, 12), Some(3));
        assert_eq!(out[16..24], 1_000_000_000i64.to_ne_bytes());
        let words: Vec<_> = (24..96)
            .step_by(4)
            .map(|at| u32_at(&out, at).unwrap())
            .collect();
        let padding = 0xdeadu32.swap_bytes();
        let expected = [
            123_456, 7, 1000, 40, 11, 12, 13, 14, 15, 2, 1, 0, 10, padding, 2, 10, 20, padding,
        ];
        assert_eq!(words, expected);

        // The second descriptor is cut after its offset.
        let (_, out) = processed(DLT_USB_LINUX_MMAPPED, true, header(88, 1000), &data[..88]);
        assert_eq!(u32_at(&out, 84), Some(10));
        let (_, out) = processed(DLT_USB_LINUX_MMAPPED, true, header(86, 1000), &data[..86]);
        assert_eq!(out[84..86], data[84..86]);

        // DLT_USB_LINUX has the 48 bytes up to the union, which is the setup
        // header here and stays as it is.
        let data = usb(2, 0, &[]);
        let (_, out) = processed(DLT_USB_LINUX, true, header(48, 48), &data[..48]);
        assert_eq!(u32_at(&out, 36), Some(40));
        assert_eq!(out[40..48], data[40..48]);
        let data = usb(URB_ISOCHRONOUS, 0, &[]);
        let (_, out) = processed(DLT_USB_LINUX, true, header(48, 48), &data[..48]);
        assert_eq!(u32_at(&out, 40), Some(11));
        assert_eq!(u32_at(&out, 44), Some(12));
        // A file in the byte order of the machine stays as it is.
        let (_, out) = processed(DLT_USB_LINUX, false, header(48, 48), &data[..48]);
        assert_eq!(out, data[..48]);
    }

    /// swap_nflog_header rounds each TLV up to 4 bytes and stops at a TLV
    /// that has no room for its own header.
    #[test]
    fn nflog_tlvs_are_swapped() {
        let mut data = vec![2, 0, 0, 0];
        data.extend_from_slice(&other16(5));
        data.extend_from_slice(&other16(1));
        data.extend_from_slice(&[0xaa, 0, 0, 0]);
        data.extend_from_slice(&other16(4));
        data.extend_from_slice(&other16(2));
        data.extend_from_slice(&other16(0));
        data.extend_from_slice(&other16(3));
        let len = data.len();
        let (_, out) = processed(DLT_NFLOG, true, header(len, len), &data);
        for (at, length, kind) in [(4, 5, 1), (12, 4, 2), (16, 0, 3)] {
            assert_eq!(
                (u16_at(&out, at), u16_at(&out, at + 2)),
                (Some(length), Some(kind))
            );
        }
        assert_eq!(out[8], 0xaa);
        // Another version is left alone.
        data[1] = 1;
        assert_eq!(processed(DLT_NFLOG, true, header(len, len), &data).1, data);
    }

    /// The length fix of pcapint_post_process.
    #[test]
    fn incoming_isochronous_transfers_get_the_length_of_their_data() {
        // Two descriptors with data that ends at 30, and room for more.
        let descs = [(0, 0, 10), (0, 10, 20), (0, 0, 0), (0, 0, 0)];
        let raw = usb(URB_ISOCHRONOUS, 2, &descs);
        let data = processed(DLT_USB_LINUX_MMAPPED, true, header(raw.len(), 0), &raw).1;
        let urb_len = 1000;
        let old_len = 64 + 2 * 16 + urb_len;
        let fixed = |caplen: usize, len: u32, data: &[u8]| {
            processed(
                DLT_USB_LINUX_MMAPPED,
                false,
                header(caplen, len as usize),
                &data[..caplen],
            )
            .0
            .len
        };
        assert_eq!(fixed(100, old_len, &data), 64 + 32 + 30);
        // The length is not the one of the old libpcap.
        assert_eq!(fixed(100, old_len + 1, &data), old_len + 1);
        // The fixed length would be shorter than the captured data.
        assert_eq!(fixed(127, old_len, &data), old_len);
        // The descriptors are not all captured.
        assert_eq!(fixed(95, old_len, &data), old_len);
        // No descriptors and no URB data, with more captured data than the
        // old length.
        let mut empty = data.clone();
        empty[USB_URB_LEN..USB_URB_LEN + 4].copy_from_slice(&0u32.to_ne_bytes());
        empty[USB_NDESC..USB_NDESC + 4].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(fixed(80, 64, &empty), 80);
        // An outgoing transfer.
        let mut outgoing = data.clone();
        outgoing[USB_ENDPOINT_NUMBER] = 0x01;
        assert_eq!(fixed(100, old_len, &outgoing), old_len);
        // Too many descriptors.
        let mut many = data.clone();
        many[USB_NDESC..USB_NDESC + 4].copy_from_slice(&129u32.to_ne_bytes());
        assert_eq!(fixed(100, old_len, &many), old_len);
    }
}
