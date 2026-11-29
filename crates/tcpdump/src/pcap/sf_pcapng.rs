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
//
// sf-pcapng.c - pcapng-file-format-specific code from savefile.c

//! The pcapng file format, after sf-pcapng.c of libpcap.

use std::io::Read;

use super::dlt::{linktype_to_dlt, max_snaplen_for_dlt};
use super::sf_pcap::adjust_snapshot;
use super::{
    FileHeader, Format, PacketHeader, Timeval, TstampPrecision, read_error, read_full, read_pieces,
};

/// Section Header Block. The value reads the same in both byte orders.
const BT_SHB: u32 = 0x0a0d_0d0a;
/// A longer Section Header Block is taken for a damaged file.
const BT_SHB_INSANE_MAX: u32 = 1024 * 1024;
const BT_IDB: u32 = 1;
const BT_PB: u32 = 2;
const BT_SPB: u32 = 3;
const BT_EPB: u32 = 6;

const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;
const PCAP_NG_VERSION_MAJOR: u16 = 1;
const PCAP_NG_VERSION_MINOR: u16 = 0;

const OPT_ENDOFOPT: u16 = 0;
const IF_TSRESOL: u16 = 9;
const IF_TSOFFSET: u16 = 14;

/// `sizeof(struct block_header)`.
const BLOCK_HEADER_SIZE: u32 = 8;
/// `sizeof(struct block_trailer)`.
const BLOCK_TRAILER_SIZE: u32 = 4;
/// `sizeof(struct section_header_block)`.
const SHB_SIZE: u32 = 16;
/// `sizeof(struct enhanced_packet_block)`.
const EPB_SIZE: u32 = 20;

const INITIAL_MAX_BLOCKSIZE: u32 = 16 * 1024 * 1024;

/// The largest block for a snapshot length, with room for options.
const fn max_blocksize_for_snaplen(max_snaplen: u32) -> u32 {
    BLOCK_HEADER_SIZE + EPB_SIZE + max_snaplen + 131072 + BLOCK_TRAILER_SIZE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TstampScale {
    PassThrough,
    UpDec,
    DownDec,
    UpBin,
    DownBin,
}

/// `struct pcap_ng_if`, what is kept of an interface.
#[derive(Debug)]
struct Interface {
    /// Units of the time stamps per second.
    tsresol: u64,
    scale_type: TstampScale,
    /// For a power-of-10 resolution.
    scale_factor: u64,
    /// Seconds to add to the time stamps.
    tsoffset: i64,
}

/// `struct pcap_ng_sf`, the private data for reading pcapng files.
#[derive(Debug)]
pub(super) struct PcapngFormat {
    /// The resolution that the caller asked for.
    user_tsresol: u64,
    max_blocksize: u32,
    /// The interfaces of the current section.
    ifaces: Vec<Interface>,
}

/// `struct block_cursor`, the unread part of a block body.
struct BlockCursor<'a> {
    data: &'a [u8],
    block_type: u32,
    swapped: bool,
}

impl<'a> BlockCursor<'a> {
    /// sf-pcapng.c, get_from_block_data.
    fn get(&mut self, chunk_size: usize) -> Result<&'a [u8], String> {
        match self.data.split_at_checked(chunk_size) {
            Some((chunk, rest)) => {
                self.data = rest;
                Ok(chunk)
            }
            None => Err(too_short(self.block_type)),
        }
    }

    fn get_array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.get(N)?);
        Ok(array)
    }

    fn get16(&mut self) -> Result<u16, String> {
        let field = self.get_array()?;
        Ok(if self.swapped {
            u16::from_be_bytes(field)
        } else {
            u16::from_le_bytes(field)
        })
    }

    fn get32(&mut self) -> Result<u32, String> {
        Ok(field32(self.get_array()?, self.swapped))
    }

    fn get64(&mut self) -> Result<u64, String> {
        let field = self.get_array()?;
        Ok(if self.swapped {
            u64::from_be_bytes(field)
        } else {
            u64::from_le_bytes(field)
        })
    }
}

fn too_short(block_type: u32) -> String {
    format!("block of type {block_type} in pcapng dump file is too short")
}

fn field32(bytes: [u8; 4], swapped: bool) -> u32 {
    if swapped {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    }
}

/// Reads `bytes_to_read` bytes to the end of `buffer`. The buffer grows as
/// the data comes in, so a length field of a damaged file cannot ask for
/// memory that the file does not fill.
///
/// sf-pcapng.c, read_bytes with fail_on_eof set.
fn read_bytes(
    input: &mut dyn Read,
    buffer: &mut Vec<u8>,
    bytes_to_read: u32,
) -> Result<(), String> {
    let amt_read = read_pieces(input, u64::from(bytes_to_read), |piece| {
        buffer.extend_from_slice(piece);
    })
    .map_err(read_error)?;
    if amt_read != u64::from(bytes_to_read) {
        return Err(format!(
            "truncated pcapng dump file; tried to read {bytes_to_read} bytes, only got {amt_read}"
        ));
    }
    Ok(())
}

/// Reads a block and leaves its body, without the trailer, in `buffer`.
/// Returns the type of the block, or `None` at the end of the file.
///
/// sf-pcapng.c, read_block.
fn read_block(
    input: &mut dyn Read,
    swapped: bool,
    max_blocksize: u32,
    buffer: &mut Vec<u8>,
) -> Result<Option<u32>, String> {
    let mut bhdr = [0u8; BLOCK_HEADER_SIZE as usize];
    let amt_read = read_full(input, &mut bhdr).map_err(read_error)?;
    if amt_read == 0 {
        return Ok(None);
    }
    if amt_read != bhdr.len() {
        return Err(format!(
            "truncated pcapng dump file; tried to read {} bytes, only got {amt_read}",
            bhdr.len()
        ));
    }
    let [t0, t1, t2, t3, l0, l1, l2, l3] = bhdr;
    let block_type = field32([t0, t1, t2, t3], swapped);
    let total_length = field32([l0, l1, l2, l3], swapped);

    let minimum = BLOCK_HEADER_SIZE + BLOCK_TRAILER_SIZE;
    if total_length < minimum {
        return Err(format!(
            "block in pcapng dump file has a length of {total_length} < {minimum}"
        ));
    }
    if !total_length.is_multiple_of(4) {
        return Err(format!(
            "block in pcapng dump file has a length of {total_length} that is not a multiple of 4"
        ));
    }
    // The original checks this only when its buffer has to grow. The buffer
    // starts below the limit, the limit never shrinks, and the buffer never
    // grows past it, so the outcome is the same.
    if total_length > max_blocksize {
        return Err(format!(
            "pcapng block size {total_length} > maximum {max_blocksize}"
        ));
    }

    buffer.clear();
    read_bytes(input, buffer, total_length - BLOCK_HEADER_SIZE)?;
    let Some((body, &trailer)) = buffer.split_last_chunk::<4>() else {
        return Err(too_short(block_type));
    };
    let trailer_length = field32(trailer, swapped);
    if trailer_length != total_length {
        return Err(format!(
            "block total length in header {total_length} and trailer {trailer_length} don't match"
        ));
    }
    let body_length = body.len();
    buffer.truncate(body_length);
    Ok(Some(block_type))
}

/// Reads the options of an Interface Description Block that matter for the
/// time stamps. Returns the resolution, the offset and whether the
/// resolution is a power of 2.
///
/// sf-pcapng.c, process_idb_options.
fn process_idb_options(cursor: &mut BlockCursor) -> Result<(u64, i64, bool), String> {
    let mut tsresol = 1_000_000;
    let mut tsoffset = 0;
    let mut is_binary = false;
    let mut saw_tsresol = false;
    let mut saw_tsoffset = false;
    while !cursor.data.is_empty() {
        let option_code = cursor.get16()?;
        let option_length = cursor.get16()?;
        let padded_option_len = usize::from(option_length).div_ceil(4) * 4;
        let optvalue = cursor.get(padded_option_len)?;
        match option_code {
            OPT_ENDOFOPT => {
                if option_length != 0 {
                    return Err(format!(
                        "Interface Description Block has opt_endofopt option with length {option_length} != 0"
                    ));
                }
                break;
            }
            IF_TSRESOL => {
                let (1, Some(&tsresol_opt)) = (option_length, optvalue.first()) else {
                    return Err(format!(
                        "Interface Description Block has if_tsresol option with length {option_length} != 1"
                    ));
                };
                if saw_tsresol {
                    return Err(
                        "Interface Description Block has more than one if_tsresol option"
                            .to_owned(),
                    );
                }
                saw_tsresol = true;
                if tsresol_opt & 0x80 != 0 {
                    // The resolution is 2^-tsresol_shift.
                    let tsresol_shift = tsresol_opt & 0x7f;
                    if tsresol_shift > 63 {
                        return Err(format!(
                            "Interface Description Block if_tsresol option resolution 2^-{tsresol_shift} is too high"
                        ));
                    }
                    is_binary = true;
                    tsresol = 1u64 << tsresol_shift;
                } else {
                    // The resolution is 10^-tsresol_opt.
                    if tsresol_opt > 19 {
                        return Err(format!(
                            "Interface Description Block if_tsresol option resolution 10^-{tsresol_opt} is too high"
                        ));
                    }
                    is_binary = false;
                    tsresol = 10u64.pow(u32::from(tsresol_opt));
                }
            }
            IF_TSOFFSET => {
                if option_length != 8 {
                    return Err(format!(
                        "Interface Description Block has if_tsoffset option with length {option_length} != 8"
                    ));
                }
                if saw_tsoffset {
                    return Err(
                        "Interface Description Block has more than one if_tsoffset option"
                            .to_owned(),
                    );
                }
                saw_tsoffset = true;
                let mut value = BlockCursor {
                    data: optvalue,
                    ..*cursor
                };
                // The field is signed in the original.
                tsoffset = value.get64()? as i64;
            }
            _ => {}
        }
    }
    Ok((tsresol, tsoffset, is_binary))
}

/// Records an interface from the options that follow the fixed part of its
/// description block.
///
/// sf-pcapng.c, add_interface.
fn add_interface(format: &mut PcapngFormat, cursor: &mut BlockCursor) -> Result<(), String> {
    let (tsresol, tsoffset, is_binary) = process_idb_options(cursor)?;
    let user_tsresol = format.user_tsresol;
    let (scale_type, scale_factor) = if tsresol == user_tsresol {
        (TstampScale::PassThrough, 0)
    } else if tsresol > user_tsresol {
        if is_binary {
            (TstampScale::DownBin, 0)
        } else {
            (TstampScale::DownDec, tsresol / user_tsresol)
        }
    } else if is_binary {
        (TstampScale::UpBin, 0)
    } else {
        (TstampScale::UpDec, user_tsresol / tsresol)
    };
    format.ifaces.push(Interface {
        tsresol,
        scale_type,
        scale_factor,
        tsoffset,
    });
    Ok(())
}

/// Checks whether the file is a pcapng file and reads it up to the first
/// Interface Description Block. `Ok(None)` says that the file is of another
/// format.
///
/// sf-pcapng.c, pcap_ng_check_header.
pub(super) fn check_header(
    magic: [u8; 4],
    input: &mut dyn Read,
    precision: TstampPrecision,
    buffer: &mut Vec<u8>,
) -> Result<Option<FileHeader>, String> {
    if u32::from_le_bytes(magic) != BT_SHB {
        return Ok(None);
    }
    // A file that ends here is taken for a file of another format.
    let mut total_length = [0u8; 4];
    if read_full(input, &mut total_length).map_err(read_error)? < total_length.len() {
        return Ok(None);
    }
    let mut byte_order_magic = [0u8; 4];
    if read_full(input, &mut byte_order_magic).map_err(read_error)? < byte_order_magic.len() {
        return Ok(None);
    }
    let swapped = match u32::from_le_bytes(byte_order_magic) {
        BYTE_ORDER_MAGIC => false,
        magic if magic.swap_bytes() == BYTE_ORDER_MAGIC => true,
        _ => return Ok(None),
    };
    let total_length = field32(total_length, swapped);

    let minimum = BLOCK_HEADER_SIZE + SHB_SIZE + BLOCK_TRAILER_SIZE;
    if !(minimum..=BT_SHB_INSANE_MAX).contains(&total_length) {
        return Err(format!(
            "Section Header Block in pcapng dump file has invalid length {minimum} < _{total_length}_ < {BT_SHB_INSANE_MAX} (BT_SHB_INSANE_MAX)"
        ));
    }

    let mut format = PcapngFormat {
        user_tsresol: match precision {
            TstampPrecision::Micro => 1_000_000,
            TstampPrecision::Nano => 1_000_000_000,
        },
        max_blocksize: INITIAL_MAX_BLOCKSIZE,
        ifaces: Vec::new(),
    };

    // The rest of the block follows the three fields read so far. Its
    // trailer is left unchecked, like in the original.
    buffer.clear();
    read_bytes(input, buffer, total_length - 12)?;
    let mut shb = BlockCursor {
        data: buffer,
        block_type: BT_SHB,
        swapped,
    };
    let major_version = shb.get16()?;
    let minor_version = shb.get16()?;
    // Some programs write version 1.2, which reads the same as 1.0.
    if !(major_version == PCAP_NG_VERSION_MAJOR
        && (minor_version == PCAP_NG_VERSION_MINOR || minor_version == 2))
    {
        return Err(format!(
            "unsupported pcapng savefile version {major_version}.{minor_version}"
        ));
    }

    // Look for the first Interface Description Block. It gives the link
    // type and the snapshot length of the whole file.
    let (linktype, snaplen) = loop {
        let Some(block_type) = read_block(input, swapped, format.max_blocksize, buffer)? else {
            return Err("the capture file has no Interface Description Blocks".to_owned());
        };
        match block_type {
            BT_IDB => {
                let mut cursor = BlockCursor {
                    data: buffer,
                    block_type,
                    swapped,
                };
                let linktype = cursor.get16()?;
                let _reserved = cursor.get16()?;
                let snaplen = cursor.get32()?;
                add_interface(&mut format, &mut cursor)?;
                break (linktype, snaplen);
            }
            BT_EPB | BT_SPB | BT_PB => {
                return Err(
                    "the capture file has a packet block before any Interface Description Blocks"
                        .to_owned(),
                );
            }
            _ => {}
        }
    };

    let linktype = linktype_to_dlt(u32::from(linktype));
    let snapshot = adjust_snapshot(linktype, snaplen);
    // The block size limit follows the largest packet of the link type.
    let max_blocksize = max_blocksize_for_snaplen(max_snaplen_for_dlt(linktype));
    format.max_blocksize = format.max_blocksize.max(max_blocksize);

    Ok(Some(FileHeader {
        swapped,
        linktype,
        linktype_ext: 0,
        snapshot,
        format: Format::Pcapng(format),
    }))
}

/// What the fixed part of a packet block says.
struct PacketBlock {
    block_type: u32,
    interface_id: u32,
    caplen: u32,
    len: u32,
    t: u64,
    /// Where the data of the packet starts in the block body.
    data_start: usize,
}

/// Reads blocks up to the next packet. The data of the packet is left in
/// `buffer`, whose length becomes the captured length.
///
/// sf-pcapng.c, pcap_ng_next_packet.
pub(super) fn next_packet(
    format: &mut PcapngFormat,
    input: &mut dyn Read,
    swapped: bool,
    linktype: u32,
    snapshot: u32,
    buffer: &mut Vec<u8>,
) -> Result<Option<PacketHeader>, String> {
    let packet = loop {
        let Some(block_type) = read_block(input, swapped, format.max_blocksize, buffer)? else {
            return Ok(None);
        };
        let mut cursor = BlockCursor {
            data: buffer,
            block_type,
            swapped,
        };
        let packet = |cursor: &BlockCursor, interface_id, caplen, len, t| PacketBlock {
            block_type,
            interface_id,
            caplen,
            len,
            t,
            data_start: buffer.len() - cursor.data.len(),
        };
        match block_type {
            BT_EPB => {
                let interface_id = cursor.get32()?;
                let timestamp_high = cursor.get32()?;
                let timestamp_low = cursor.get32()?;
                let caplen = cursor.get32()?;
                let len = cursor.get32()?;
                let t = (u64::from(timestamp_high) << 32) | u64::from(timestamp_low);
                break packet(&cursor, interface_id, caplen, len, t);
            }
            BT_SPB => {
                // The block has the length of the packet only. It belongs to
                // the first interface and has no time stamp.
                let len = cursor.get32()?;
                break packet(&cursor, 0, len.min(snapshot), len, 0);
            }
            BT_PB => {
                let interface_id = u32::from(cursor.get16()?);
                let _drops_count = cursor.get16()?;
                let timestamp_high = cursor.get32()?;
                let timestamp_low = cursor.get32()?;
                let caplen = cursor.get32()?;
                let len = cursor.get32()?;
                let t = (u64::from(timestamp_high) << 32) | u64::from(timestamp_low);
                break packet(&cursor, interface_id, caplen, len, t);
            }
            BT_IDB => {
                let idb_linktype = u32::from(cursor.get16()?);
                let _reserved = cursor.get16()?;
                let idb_snaplen = cursor.get32()?;
                // The original compares the raw value of the file with the
                // mapped type of the first interface, and so does the port.
                if linktype != idb_linktype {
                    return Err(format!(
                        "an interface has a type {idb_linktype} different from the type of the first interface"
                    ));
                }
                if snapshot != adjust_snapshot(linktype, idb_snaplen) {
                    return Err(format!(
                        "an interface has a snapshot length {idb_snaplen} different from the snapshot length of the first interface"
                    ));
                }
                add_interface(format, &mut cursor)?;
            }
            BT_SHB => {
                // A new section. Its interfaces are numbered from 0 again.
                let mut shb = BlockCursor {
                    data: cursor.get(SHB_SIZE as usize)?,
                    ..cursor
                };
                let byte_order_magic = shb.get32()?;
                let major_version = shb.get16()?;
                if byte_order_magic != BYTE_ORDER_MAGIC {
                    return Err(if byte_order_magic == BYTE_ORDER_MAGIC.swap_bytes() {
                        "the file has sections with different byte orders".to_owned()
                    } else {
                        "the file has a section with a bad byte order magic field".to_owned()
                    });
                }
                if major_version != PCAP_NG_VERSION_MAJOR {
                    return Err(format!(
                        "unknown pcapng savefile major version number {major_version}"
                    ));
                }
                format.ifaces.clear();
            }
            _ => {}
        }
    };

    let interface_id = packet.interface_id;
    let Some(iface) = usize::try_from(interface_id)
        .ok()
        .and_then(|id| format.ifaces.get(id))
    else {
        return Err(format!(
            "a packet arrived on interface {interface_id}, but there's no Interface Description Block for that interface"
        ));
    };
    if packet.caplen > snapshot {
        return Err(format!(
            "invalid packet capture length {}, bigger than snaplen of {snapshot}",
            packet.caplen
        ));
    }

    // The arithmetic is unsigned and wraps, like in the original.
    let t = packet.t;
    let sec = (t / iface.tsresol).wrapping_add(iface.tsoffset as u64);
    let frac = t % iface.tsresol;
    let frac = match iface.scale_type {
        TstampScale::PassThrough => frac,
        TstampScale::UpDec => frac.wrapping_mul(iface.scale_factor),
        TstampScale::DownDec => frac / iface.scale_factor,
        TstampScale::UpBin | TstampScale::DownBin => {
            frac.wrapping_mul(format.user_tsresol) / iface.tsresol
        }
    };
    // The original stores the fraction through a C `int`.
    let ts = Timeval {
        sec: sec as i64,
        usec: i64::from(frac as u32 as i32),
    };

    // The data of the packet follows the fixed part of the block.
    let data_end = packet.data_start as u64 + u64::from(packet.caplen);
    if data_end > buffer.len() as u64 {
        return Err(too_short(packet.block_type));
    }
    buffer.truncate(data_end as usize);
    buffer.drain(..packet.data_start);
    Ok(Some(PacketHeader {
        ts,
        caplen: packet.caplen,
        len: packet.len,
    }))
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::super::Savefile;
    use super::super::dlt::{DLT_DBUS, DLT_EN10MB, DLT_RAW};
    use super::*;

    const LINKTYPE_RAW: u16 = 101;

    /// Builds pcapng files block by block.
    struct File {
        bytes: Vec<u8>,
        big_endian: bool,
    }

    impl File {
        /// A file with a Section Header Block of version 1.0.
        fn new(big_endian: bool) -> File {
            let file = File {
                bytes: Vec::new(),
                big_endian,
            };
            file.shb(1, 0)
        }

        fn n16(&self, value: u16) -> [u8; 2] {
            if self.big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        }

        fn n32(&self, value: u32) -> [u8; 4] {
            if self.big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        }

        /// Adds a block with the body padded to 4 bytes.
        fn block(self, block_type: u32, body: &[u8]) -> File {
            let padded = body.len().div_ceil(4) * 4;
            let total = u32::try_from(12 + padded).expect("small block");
            self.raw_block(block_type, total, body, total)
        }

        /// Adds a block with the lengths given as they are.
        fn raw_block(mut self, block_type: u32, total: u32, body: &[u8], trailer: u32) -> File {
            let start = self.bytes.len();
            let (block_type, total, trailer) =
                (self.n32(block_type), self.n32(total), self.n32(trailer));
            self.bytes.extend(block_type);
            self.bytes.extend(total);
            self.bytes.extend(body);
            let padded = (self.bytes.len() - start).div_ceil(4) * 4;
            self.bytes.resize(start + padded, 0);
            self.bytes.extend(trailer);
            self
        }

        fn shb(self, major: u16, minor: u16) -> File {
            let mut body = self.n32(BYTE_ORDER_MAGIC).to_vec();
            body.extend(self.n16(major));
            body.extend(self.n16(minor));
            body.extend([0xff; 8]);
            self.block(BT_SHB, &body)
        }

        fn idb(self, linktype: u16, snaplen: u32, options: &[(u16, &[u8])]) -> File {
            let mut body = self.n16(linktype).to_vec();
            body.extend([0, 0]);
            body.extend(self.n32(snaplen));
            for &(code, value) in options {
                body.extend(self.n16(code));
                body.extend(self.n16(u16::try_from(value.len()).expect("short option")));
                body.extend(value);
                body.resize(body.len().div_ceil(4) * 4, 0);
            }
            self.block(BT_IDB, &body)
        }

        fn epb(self, interface_id: u32, t: u64, len: u32, data: &[u8]) -> File {
            let caplen = u32::try_from(data.len()).expect("short packet");
            let fields = [interface_id, (t >> 32) as u32, t as u32, caplen, len];
            let mut body: Vec<u8> = fields.iter().flat_map(|&f| self.n32(f)).collect();
            body.extend(data);
            self.block(BT_EPB, &body)
        }

        fn pb(self, interface_id: u16, t: u64, len: u32, data: &[u8]) -> File {
            let mut body = self.n16(interface_id).to_vec();
            body.extend(self.n16(0));
            let caplen = u32::try_from(data.len()).expect("short packet");
            for field in [(t >> 32) as u32, t as u32, caplen, len] {
                body.extend(self.n32(field));
            }
            body.extend(data);
            self.block(BT_PB, &body)
        }

        fn spb(self, len: u32, data: &[u8]) -> File {
            let mut body = self.n32(len).to_vec();
            body.extend(data);
            self.block(BT_SPB, &body)
        }

        fn with(mut self, bytes: &[u8]) -> File {
            self.bytes.extend(bytes);
            self
        }

        fn open(&self, precision: TstampPrecision) -> Result<Savefile, String> {
            Savefile::from_reader(Box::new(io::Cursor::new(self.bytes.clone())), precision)
        }

        /// Reads every packet as its time stamp, length and data.
        fn packets(&self, precision: TstampPrecision) -> Result<Vec<Packet>, String> {
            let mut savefile = self.open(precision)?;
            let mut packets = Vec::new();
            while let Some((header, data)) = savefile.next_packet()? {
                assert_eq!(header.caplen as usize, data.len());
                packets.push((header.ts.sec, header.ts.usec, header.len, data.to_vec()));
            }
            Ok(packets)
        }

        /// The time stamp of the only packet.
        fn stamp(&self, precision: TstampPrecision) -> (i64, i64) {
            match self.packets(precision).as_deref() {
                Ok([(sec, usec, _, _)]) => (*sec, *usec),
                other => panic!("one packet expected: {other:?}"),
            }
        }

        /// The error when the file is opened or read.
        fn error(&self) -> String {
            match self.packets(TstampPrecision::Micro) {
                Err(message) => message,
                Ok(packets) => panic!("the file is read: {packets:?}"),
            }
        }
    }

    type Packet = (i64, i64, u32, Vec<u8>);

    /// Options of an Interface Description Block as codes and values.
    type Options<'a> = [(u16, &'a [u8])];

    fn le() -> File {
        File::new(false)
    }

    #[test]
    fn packet_blocks_are_read_in_both_byte_orders() {
        for big_endian in [false, true] {
            let file = File::new(big_endian)
                .idb(1, 0, &[])
                .epb(0, 1234 * 1_000_000 + 56, 60, b"abcde")
                .spb(5, b"hello")
                .pb(0, 7_000_001, 3, b"pkt");
            let savefile = file.open(TstampPrecision::Micro).expect("file");
            assert_eq!(savefile.datalink(), DLT_EN10MB);
            assert_eq!(savefile.snapshot(), 262144);
            assert_eq!(savefile.is_swapped(), big_endian);
            assert_eq!(
                file.packets(TstampPrecision::Micro),
                Ok(vec![
                    (1234, 56, 60, b"abcde".to_vec()),
                    (0, 0, 5, b"hello".to_vec()),
                    (7, 1, 3, b"pkt".to_vec()),
                ])
            );
        }
    }

    #[test]
    fn simple_packet_is_cut_to_the_snapshot_length() {
        let file = le().idb(1, 4, &[]).spb(10, b"0123456789");
        assert_eq!(
            file.packets(TstampPrecision::Micro),
            Ok(vec![(0, 0, 10, b"0123".to_vec())])
        );
    }

    #[test]
    fn blocks_of_other_types_are_skipped() {
        let file = le()
            .block(0xbad, b"custom")
            .idb(1, 0, &[])
            .block(5, b"statistics")
            .epb(0, 1, 1, b"x");
        assert_eq!(file.stamp(TstampPrecision::Micro), (0, 1));
    }

    #[test]
    fn time_stamps_are_scaled_to_the_precision() {
        use TstampPrecision::{Micro, Nano};
        let file = |options: &[(u16, &[u8])], t| le().idb(1, 0, options).epb(0, t, 1, b"x");
        // 10^-9 down to microseconds, and passed through for nanoseconds.
        let nano = file(&[(IF_TSRESOL, &[9])], 1234 * 1_000_000_000 + 567_891_234);
        assert_eq!(nano.stamp(Micro), (1234, 567_891));
        assert_eq!(nano.stamp(Nano), (1234, 567_891_234));
        // 10^-3 up to microseconds.
        let milli = file(&[(IF_TSRESOL, &[3])], 1234 * 1000 + 567);
        assert_eq!(milli.stamp(Micro), (1234, 567_000));
        assert_eq!(milli.stamp(Nano), (1234, 567_000_000));
        // 2^-20 down, and 2^-10 up.
        let bin20 = file(&[(IF_TSRESOL, &[0x94])], 1234 * (1 << 20) + (1 << 19));
        assert_eq!(bin20.stamp(Micro), (1234, 500_000));
        let bin10 = file(&[(IF_TSRESOL, &[0x8a])], 5 * 1024 + 256);
        assert_eq!(bin10.stamp(Micro), (5, 250_000));
        assert_eq!(bin10.stamp(Nano), (5, 250_000_000));
        // The product wraps in 64 bits before the division, like in C.
        let bin63 = file(&[(IF_TSRESOL, &[0xbf])], (1 << 63) + (1 << 62));
        assert_eq!(bin63.stamp(Micro), (1, 0));
    }

    #[test]
    fn time_stamps_are_moved_by_the_offset() {
        let offset = |seconds: i64| (seconds as u64).to_le_bytes();
        let file = |o: &[u8], t| le().idb(1, 0, &[(IF_TSOFFSET, o)]).epb(0, t, 1, b"x");
        assert_eq!(
            file(&offset(1000), 5_000_007).stamp(TstampPrecision::Micro),
            (1005, 7)
        );
        // The sum wraps below zero.
        assert_eq!(
            file(&offset(-2000), 1_234_000_000).stamp(TstampPrecision::Micro),
            (-766, 0)
        );
        let big = File::new(true)
            .idb(1, 0, &[(IF_TSOFFSET, &100u64.to_be_bytes())])
            .epb(0, 1_000_000, 1, b"x");
        assert_eq!(big.stamp(TstampPrecision::Micro), (101, 0));
    }

    #[test]
    fn options_after_the_end_are_ignored() {
        let file = le()
            .idb(1, 0, &[(OPT_ENDOFOPT, &[]), (IF_TSRESOL, &[0xff])])
            .epb(0, 3_000_000, 1, b"x");
        assert_eq!(file.stamp(TstampPrecision::Micro), (3, 0));
    }

    #[test]
    fn bad_options_are_reported() {
        let idb = |options: &[(u16, &[u8])]| le().idb(1, 0, options).error();
        let prefix = "Interface Description Block ";
        let cases: [(&Options, &str); 7] = [
            (
                &[(OPT_ENDOFOPT, &[0; 4])],
                "has opt_endofopt option with length 4 != 0",
            ),
            (
                &[(IF_TSRESOL, &[6, 0])],
                "has if_tsresol option with length 2 != 1",
            ),
            (
                &[(IF_TSRESOL, &[6]), (IF_TSRESOL, &[6])],
                "has more than one if_tsresol option",
            ),
            (
                &[(IF_TSRESOL, &[0xc0])],
                "if_tsresol option resolution 2^-64 is too high",
            ),
            (
                &[(IF_TSRESOL, &[20])],
                "if_tsresol option resolution 10^-20 is too high",
            ),
            (
                &[(IF_TSOFFSET, &[0; 4])],
                "has if_tsoffset option with length 4 != 8",
            ),
            (
                &[(IF_TSOFFSET, &[0; 8]), (IF_TSOFFSET, &[0; 8])],
                "has more than one if_tsoffset option",
            ),
        ];
        for (options, message) in cases {
            assert_eq!(idb(options), format!("{prefix}{message}"));
        }
        // An option that runs past the end of the block.
        let mut body = vec![1, 0, 0, 0, 0, 0, 0, 0];
        body.extend([IF_TSRESOL as u8, 0, 1, 0]);
        assert_eq!(
            le().block(BT_IDB, &body).error(),
            "block of type 1 in pcapng dump file is too short"
        );
    }

    #[test]
    fn other_formats_are_left_to_the_caller() {
        let not_pcapng = |bytes: &[u8]| {
            let file = File {
                bytes: bytes.to_vec(),
                big_endian: false,
            };
            file.error()
        };
        let shb = BT_SHB.to_le_bytes();
        // The file ends inside the length.
        assert_eq!(
            not_pcapng(&[&shb[..], &[28, 0]].concat()),
            "unknown file format"
        );
        // The byte-order magic is wrong.
        assert_eq!(
            not_pcapng(&[&shb[..], &[28, 0, 0, 0, 1, 2, 3, 4]].concat()),
            "unknown file format"
        );
        // The byte-order magic is cut.
        assert_eq!(
            not_pcapng(&[&shb[..], &[28, 0, 0, 0, 0x4d]].concat()),
            "unknown file format"
        );
    }

    #[test]
    fn bad_section_headers_are_reported() {
        let shb = |total: u32| {
            let file = File {
                bytes: Vec::new(),
                big_endian: false,
            };
            let mut body = BYTE_ORDER_MAGIC.to_le_bytes().to_vec();
            body.extend([1, 0, 0, 0]);
            body.extend([0xff; 8]);
            file.raw_block(BT_SHB, total, &body, total).error()
        };
        assert_eq!(
            shb(24),
            "Section Header Block in pcapng dump file has invalid length 28 < _24_ < 1048576 (BT_SHB_INSANE_MAX)"
        );
        assert_eq!(
            shb(BT_SHB_INSANE_MAX + 4),
            "Section Header Block in pcapng dump file has invalid length 28 < _1048580_ < 1048576 (BT_SHB_INSANE_MAX)"
        );
        assert_eq!(
            shb(40),
            "truncated pcapng dump file; tried to read 28 bytes, only got 16"
        );
        let version = |major, minor| {
            let file = File {
                bytes: Vec::new(),
                big_endian: false,
            };
            file.shb(major, minor)
                .idb(1, 0, &[])
                .packets(TstampPrecision::Micro)
        };
        assert_eq!(version(1, 2), Ok(Vec::new()));
        for (major, minor) in [(1, 1), (2, 0), (0, 0)] {
            assert_eq!(
                version(major, minor),
                Err(format!(
                    "unsupported pcapng savefile version {major}.{minor}"
                ))
            );
        }
    }

    #[test]
    fn files_without_interfaces_are_reported() {
        assert_eq!(
            le().block(0xbad, b"").error(),
            "the capture file has no Interface Description Blocks"
        );
        for file in [
            le().epb(0, 0, 1, b"x"),
            le().spb(1, b"x"),
            le().pb(0, 0, 1, b"x"),
        ] {
            assert_eq!(
                file.error(),
                "the capture file has a packet block before any Interface Description Blocks"
            );
        }
    }

    #[test]
    fn bad_block_lengths_are_reported() {
        let header = |total: u32| {
            le().idb(1, 0, &[])
                .with(&BT_EPB.to_le_bytes())
                .with(&total.to_le_bytes())
        };
        assert_eq!(
            header(8).error(),
            "block in pcapng dump file has a length of 8 < 12"
        );
        assert_eq!(
            header(14).error(),
            "block in pcapng dump file has a length of 14 that is not a multiple of 4"
        );
        assert_eq!(
            header(16 * 1024 * 1024 + 4).error(),
            "pcapng block size 16777220 > maximum 16777216"
        );
        assert_eq!(
            header(20).error(),
            "truncated pcapng dump file; tried to read 12 bytes, only got 0"
        );
        assert_eq!(
            le().idb(1, 0, &[]).with(&[6, 0, 0]).error(),
            "truncated pcapng dump file; tried to read 8 bytes, only got 3"
        );
        assert_eq!(
            le().idb(1, 0, &[])
                .raw_block(BT_EPB, 32, &[0; 20], 36)
                .error(),
            "block total length in header 32 and trailer 36 don't match"
        );
    }

    #[test]
    fn block_size_limit_follows_the_link_type() {
        let dbus = le().idb(DLT_DBUS as u16, 0, &[]);
        let limit = 8 + 20 + 128 * 1024 * 1024 + 131072 + 4;
        assert_eq!(
            dbus.open(TstampPrecision::Micro).map(|f| f.snapshot()),
            Ok(128 * 1024 * 1024)
        );
        let dbus = |total: u32| {
            le().idb(DLT_DBUS as u16, 0, &[])
                .with(&BT_EPB.to_le_bytes())
                .with(&total.to_le_bytes())
                .error()
        };
        assert_eq!(
            dbus(16 * 1024 * 1024 + 4),
            "truncated pcapng dump file; tried to read 16777212 bytes, only got 0"
        );
        assert_eq!(
            dbus(limit + 4),
            format!("pcapng block size {} > maximum {limit}", limit + 4)
        );
    }

    #[test]
    fn bad_packet_blocks_are_reported() {
        assert_eq!(
            le().idb(1, 0, &[]).epb(1, 0, 1, b"x").error(),
            "a packet arrived on interface 1, but there's no Interface Description Block for that interface"
        );
        assert_eq!(
            le().idb(1, 0, &[]).pb(2, 0, 1, b"x").error(),
            "a packet arrived on interface 2, but there's no Interface Description Block for that interface"
        );
        assert_eq!(
            le().idb(1, 4, &[]).epb(0, 0, 5, b"01234").error(),
            "invalid packet capture length 5, bigger than snaplen of 4"
        );
        // The captured length runs past the end of the block.
        let mut body: Vec<u8> = [0u32, 0, 0, 10, 10]
            .iter()
            .flat_map(|f| f.to_le_bytes())
            .collect();
        body.extend(b"abcd");
        assert_eq!(
            le().idb(1, 0, &[]).block(BT_EPB, &body).error(),
            "block of type 6 in pcapng dump file is too short"
        );
        // The fixed part is cut.
        assert_eq!(
            le().idb(1, 0, &[]).block(BT_PB, &[0; 16]).error(),
            "block of type 2 in pcapng dump file is too short"
        );
        assert_eq!(
            le().idb(1, 0, &[]).block(BT_SPB, &[]).error(),
            "block of type 3 in pcapng dump file is too short"
        );
    }

    #[test]
    fn later_interfaces_must_match_the_first() {
        // The type of a later interface is compared with the mapped type of
        // the first, so the raw value 101 of LINKTYPE_RAW fails and the
        // value of DLT_RAW passes.
        let raw = || le().idb(LINKTYPE_RAW, 0, &[]);
        assert_eq!(
            raw().open(TstampPrecision::Micro).map(|f| f.datalink()),
            Ok(DLT_RAW)
        );
        assert_eq!(
            raw().idb(LINKTYPE_RAW, 0, &[]).error(),
            "an interface has a type 101 different from the type of the first interface"
        );
        let second = raw()
            .idb(DLT_RAW as u16, 0, &[(IF_TSRESOL, &[3])])
            .epb(1, 2500, 1, b"x");
        assert_eq!(second.stamp(TstampPrecision::Micro), (2, 500_000));
        // A snapshot length is compared after it is adjusted.
        let file = le().idb(1, 0, &[]).idb(1, 262144, &[]).epb(1, 0, 1, b"x");
        assert_eq!(file.stamp(TstampPrecision::Micro), (0, 0));
        assert_eq!(
            le().idb(1, 0, &[]).idb(1, 100, &[]).error(),
            "an interface has a snapshot length 100 different from the snapshot length of the first interface"
        );
    }

    #[test]
    fn new_sections_are_checked_and_reset_the_interfaces() {
        let shb_body = |magic: [u8; 4], major: u16| {
            let mut body = magic.to_vec();
            body.extend(major.to_le_bytes());
            body.extend([0; 10]);
            body
        };
        let file = |body: &[u8]| le().idb(1, 0, &[]).block(BT_SHB, body);
        assert_eq!(
            file(&shb_body(BYTE_ORDER_MAGIC.to_be_bytes(), 1)).error(),
            "the file has sections with different byte orders"
        );
        assert_eq!(
            file(&shb_body([1, 2, 3, 4], 1)).error(),
            "the file has a section with a bad byte order magic field"
        );
        assert_eq!(
            file(&shb_body(BYTE_ORDER_MAGIC.to_le_bytes(), 2)).error(),
            "unknown pcapng savefile major version number 2"
        );
        assert_eq!(
            file(&BYTE_ORDER_MAGIC.to_le_bytes()).error(),
            "block of type 168627466 in pcapng dump file is too short"
        );
        assert_eq!(
            le().idb(1, 0, &[]).shb(1, 0).epb(0, 0, 1, b"x").error(),
            "a packet arrived on interface 0, but there's no Interface Description Block for that interface"
        );
        let file = le()
            .idb(1, 0, &[])
            .shb(1, 5)
            .idb(1, 0, &[(IF_TSRESOL, &[3])])
            .epb(0, 1500, 1, b"x");
        assert_eq!(file.stamp(TstampPrecision::Micro), (1, 500_000));
    }
}
