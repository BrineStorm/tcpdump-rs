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
// sf-pcap.c - libpcap-file-format-specific code from savefile.c
//	Extraction/creation by Jeffrey Mogul, DECWRL
//	Modified by Steve McCanne, LBL.
//
// Used to save the received packet headers, after filtering, to
// a file, and then read them later.
// The first record in the file contains saved values for the machine
// dependent values so we can print the dump file on any architecture.

//! The pcap file format, after sf-pcap.c of libpcap.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};

use super::dlt::{DLT_EN10MB, dlt_to_linktype, linktype_to_dlt, max_snaplen_for_dlt};
use super::{
    FileHeader, Format, INT_MAX, PacketHeader, Savefile, Timeval, TstampPrecision, errno_text,
    read_error, read_full, read_pieces,
};

/// Standard libpcap format.
const TCPDUMP_MAGIC: u32 = 0xa1b2c3d4;
/// Alexey Kuznetzov's modified libpcap format.
const KUZNETZOV_TCPDUMP_MAGIC: u32 = 0xa1b2cd34;
/// Normal libpcap format with time stamps in seconds and nanoseconds.
const NSEC_TCPDUMP_MAGIC: u32 = 0xa1b23c4d;

const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;

/// `sizeof(struct pcap_file_header)`.
const FILE_HEADER_SIZE: usize = 24;
/// `sizeof(struct pcap_sf_pkthdr)`.
const PKTHDR_SIZE: usize = 16;
/// `sizeof(struct pcap_sf_patched_pkthdr)`.
const PATCHED_PKTHDR_SIZE: usize = 24;

/// Whether the caplen and len fields of a record are in the order of the
/// versions before 2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LengthsSwapped {
    NotSwapped,
    Swapped,
    MaybeSwapped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TstampScale {
    PassThrough,
    ScaleUp,
    ScaleDown,
}

/// `struct pcap_sf`, the private data for reading pcap files.
#[derive(Debug)]
pub(super) struct PcapFormat {
    hdrsize: usize,
    lengths_swapped: LengthsSwapped,
    scale_type: TstampScale,
}

/// Reads a 32-bit field of a header. `swapped` stands for a file in the
/// byte order opposite to the little-endian one of the reference platform.
fn get32(bytes: &[u8], at: usize, swapped: bool) -> u32 {
    let mut field = [0u8; 4];
    field.copy_from_slice(&bytes[at..at + 4]);
    if swapped {
        u32::from_be_bytes(field)
    } else {
        u32::from_le_bytes(field)
    }
}

fn get16(bytes: &[u8], at: usize, swapped: bool) -> u16 {
    let mut field = [0u8; 2];
    field.copy_from_slice(&bytes[at..at + 2]);
    if swapped {
        u16::from_be_bytes(field)
    } else {
        u16::from_le_bytes(field)
    }
}

/// Checks whether the file is a pcap file and reads the rest of its header.
/// `Ok(None)` says that the magic number is of another format.
///
/// sf-pcap.c, pcap_check_header.
pub(super) fn check_header(
    magic: [u8; 4],
    input: &mut dyn Read,
    precision: TstampPrecision,
) -> Result<Option<FileHeader>, String> {
    let known = |magic: u32| {
        matches!(
            magic,
            TCPDUMP_MAGIC | KUZNETZOV_TCPDUMP_MAGIC | NSEC_TCPDUMP_MAGIC
        )
    };
    let mut magic_int = u32::from_le_bytes(magic);
    let mut swapped = false;
    if !known(magic_int) {
        magic_int = magic_int.swap_bytes();
        if !known(magic_int) {
            return Ok(None);
        }
        swapped = true;
    }

    let mut hdr = [0u8; FILE_HEADER_SIZE - 4];
    let amt_read = read_full(input, &mut hdr).map_err(read_error)?;
    if amt_read != hdr.len() {
        return Err(format!(
            "truncated dump file; tried to read {FILE_HEADER_SIZE} file header bytes, only got {amt_read}"
        ));
    }
    // The time zone and accuracy fields at 4 and 8 are unused.
    let version_major = get16(&hdr, 0, swapped);
    let version_minor = get16(&hdr, 2, swapped);
    let snaplen = get32(&hdr, 12, swapped);
    let linktype_field = get32(&hdr, 16, swapped);

    if version_major < PCAP_VERSION_MAJOR {
        return Err("archaic pcap savefile format".to_owned());
    }
    // Versions 2.0 to 2.4 are supported, and 543.0 of DG/UX tcpdump.
    let supported = (version_major == PCAP_VERSION_MAJOR && version_minor <= PCAP_VERSION_MINOR)
        || (version_major == 543 && version_minor == 0);
    if !supported {
        return Err(format!(
            "unsupported pcap savefile version {version_major}.{version_minor}"
        ));
    }
    // LT_RESERVED1 in pcap/pcap.h.
    let reserved = linktype_field & 0x03ff_0000;
    if reserved != 0 {
        return Err(format!(
            "savefile linktype reserved field not zero (0x{reserved:08x})"
        ));
    }

    // LT_LINKTYPE and LT_LINKTYPE_EXT.
    let linktype = linktype_to_dlt(linktype_field & 0x0000_ffff);
    let linktype_ext = linktype_field & 0xffff_0000;
    let mut snapshot = adjust_snapshot(linktype, snaplen);

    let scale_type = match (precision, magic_int == NSEC_TCPDUMP_MAGIC) {
        (TstampPrecision::Micro, true) => TstampScale::ScaleDown,
        (TstampPrecision::Nano, false) => TstampScale::ScaleUp,
        _ => TstampScale::PassThrough,
    };

    // The caplen and len fields changed places at version 2.3, but some
    // files of that version have them in the old order.
    let lengths_swapped = match (version_major, version_minor) {
        (2, 0..=2) | (543, _) => LengthsSwapped::Swapped,
        (2, 3) => LengthsSwapped::MaybeSwapped,
        _ => LengthsSwapped::NotSwapped,
    };

    let hdrsize = if magic_int == KUZNETZOV_TCPDUMP_MAGIC {
        // The capture may come from cooked mode, where a faked Ethernet
        // header was added to snapshot-length bytes of data.
        if linktype == DLT_EN10MB {
            snapshot = snapshot.saturating_add(14).min(INT_MAX);
        }
        PATCHED_PKTHDR_SIZE
    } else {
        PKTHDR_SIZE
    };

    Ok(Some(FileHeader {
        swapped,
        linktype,
        linktype_ext,
        snapshot,
        format: Format::Pcap(PcapFormat {
            hdrsize,
            lengths_swapped,
            scale_type,
        }),
    }))
}

/// Replaces a bogus snapshot length with the largest one of the link type.
///
/// savefile.c, pcapint_adjust_snapshot.
pub(super) fn adjust_snapshot(linktype: u32, snaplen: u32) -> u32 {
    if snaplen == 0 || snaplen > INT_MAX {
        max_snaplen_for_dlt(linktype)
    } else {
        snaplen
    }
}

/// Reads the next record. The data of the packet is left in `buffer`, whose
/// length becomes the captured length.
///
/// sf-pcap.c, pcap_next_packet.
pub(super) fn next_packet(
    format: &PcapFormat,
    input: &mut dyn Read,
    swapped: bool,
    linktype: u32,
    snapshot: u32,
    buffer: &mut Vec<u8>,
) -> Result<Option<PacketHeader>, String> {
    let mut sf_hdr = [0u8; PATCHED_PKTHDR_SIZE];
    let sf_hdr = &mut sf_hdr[..format.hdrsize];
    let amt_read = read_full(input, sf_hdr).map_err(read_error)?;
    if amt_read != sf_hdr.len() {
        if amt_read == 0 {
            return Ok(None);
        }
        return Err(format!(
            "truncated dump file; tried to read {} header bytes, only got {amt_read}",
            sf_hdr.len()
        ));
    }
    let tv_sec = get32(sf_hdr, 0, swapped);
    let tv_usec = i64::from(get32(sf_hdr, 4, swapped));
    let mut caplen = get32(sf_hdr, 8, swapped);
    let mut len = get32(sf_hdr, 12, swapped);

    let tv_usec = match format.scale_type {
        TstampScale::PassThrough => tv_usec,
        TstampScale::ScaleUp => tv_usec * 1000,
        TstampScale::ScaleDown => tv_usec / 1000,
    };

    let swap_lengths = match format.lengths_swapped {
        LengthsSwapped::NotSwapped => false,
        // A captured length up to the actual one says that they are in order.
        LengthsSwapped::MaybeSwapped => caplen > len,
        LengthsSwapped::Swapped => true,
    };
    if swap_lengths {
        std::mem::swap(&mut caplen, &mut len);
    }

    let max_snaplen = max_snaplen_for_dlt(linktype);
    if caplen > max_snaplen {
        // This may be a damaged or fuzzed file.
        return Err(if caplen > snapshot {
            format!("invalid packet capture length {caplen}, bigger than snaplen of {snapshot}")
        } else {
            format!("invalid packet capture length {caplen}, bigger than maximum of {max_snaplen}")
        });
    }

    let truncated = |wanted: u32, got: u64| {
        format!("truncated dump file; tried to read {wanted} captured bytes, only got {got}")
    };
    if caplen > snapshot {
        // The record is longer than the snapshot length of the file. The
        // caller gets the first snapshot-length bytes, the rest is skipped.
        let amt_read = read_growing(input, buffer, snapshot)?;
        if amt_read != snapshot as usize {
            return Err(truncated(snapshot, amt_read as u64));
        }
        let bytes_to_discard = u64::from(caplen - snapshot);
        let discarded = read_pieces(input, bytes_to_discard, |_| {}).map_err(read_error)?;
        if discarded != bytes_to_discard {
            return Err(truncated(caplen, u64::from(snapshot) + discarded));
        }
        caplen = snapshot;
    } else {
        let amt_read = read_growing(input, buffer, caplen)?;
        if amt_read != caplen as usize {
            return Err(truncated(caplen, amt_read as u64));
        }
    }

    let ts = Timeval {
        sec: i64::from(tv_sec),
        usec: tv_usec,
    };
    Ok(Some(PacketHeader { ts, caplen, len }))
}

/// Reads up to `len` bytes into `buffer` in place of its contents. The
/// buffer grows as the data comes in, so the length of a damaged record
/// cannot ask for memory that the file does not fill.
fn read_growing(input: &mut dyn Read, buffer: &mut Vec<u8>, len: u32) -> Result<usize, String> {
    buffer.clear();
    read_pieces(input, u64::from(len), |piece| {
        buffer.extend_from_slice(piece)
    })
    .map(|n| n as usize)
    .map_err(read_error)
}

/// Where a dump file goes.
enum Output {
    /// The file name `-`. The standard output stays with its owner, who
    /// lends it to every write.
    Stdout,
    File(BufWriter<File>),
}

/// A capture file that is open for writing, the `pcap_dumper_t` of libpcap.
/// Its numbers are in the byte order of the machine, like the structures
/// that libpcap writes as they are.
pub struct Dumper {
    output: Output,
    /// `ferror` of the stream. Once a write fails, nothing more is written.
    failed: bool,
    /// `ftell` of the stream, or None when it fails, as on a pipe. It
    /// counts the bytes written so far, with the ones still in the buffer.
    position: Option<u64>,
}

/// `ftell` of a stream that nothing has been written to yet. It fails where
/// the stream cannot seek, as on a pipe or a terminal. Otherwise it is the
/// offset of the file, which is past the old data when the shell of Windows
/// opened the standard output with `>>`. A Unix shell opens it with
/// O_APPEND at offset 0, and the original sees the old data only after its
/// first write, so there the port counts from 0.
fn ftell(file: &File) -> Option<u64> {
    use std::io::Seek;
    // The C runtime of Windows seeks only in a disk file, and some pipes
    // let SetFilePointerEx succeed. A pipe has no creation time and a
    // console has no file information at all.
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if !file.metadata().is_ok_and(|m| m.creation_time() != 0) {
            return None;
        }
    }
    let mut file = file;
    file.stream_position().ok()
}

/// [`ftell`] of the standard output.
fn stdout_ftell() -> Option<u64> {
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&io::stdout()).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&io::stdout()).try_clone_to_owned();
    #[cfg(not(any(unix, windows)))]
    let handle: io::Result<File> = Err(io::ErrorKind::Unsupported.into());
    handle.ok().map(File::from).as_ref().and_then(ftell)
}

/// What the file header of a dump file says, taken from the capture that
/// the packets come from. The `pcap_t` that pcap_dump_open reads.
#[derive(Clone, Copy)]
pub struct DumpFormat {
    dlt: u32,
    dlt_ext: u32,
    snapshot: u32,
    precision: TstampPrecision,
}

impl DumpFormat {
    /// The format for the packets of `source`, with time stamps of the
    /// given precision.
    pub fn new(source: &Savefile, precision: TstampPrecision) -> DumpFormat {
        DumpFormat {
            dlt: source.datalink(),
            dlt_ext: source.datalink_ext(),
            snapshot: source.snapshot(),
            precision,
        }
    }

    /// The format for the packets of a capture from an interface, which has
    /// no extension of the link-layer type.
    pub fn live(dlt: u32, snapshot: u32, precision: TstampPrecision) -> DumpFormat {
        DumpFormat {
            dlt,
            dlt_ext: 0,
            snapshot,
            precision,
        }
    }

    /// A format with microsecond time stamps.
    #[cfg(test)]
    pub(crate) fn for_tests(dlt: u32, snapshot: u32) -> DumpFormat {
        DumpFormat {
            dlt,
            dlt_ext: 0,
            snapshot,
            precision: TstampPrecision::Micro,
        }
    }
}

impl Dumper {
    /// Creates the file `name`, `-` being the standard output, and writes
    /// its file header. An error has the text that `pcap_dump_open` leaves
    /// in its error buffer.
    ///
    /// sf-pcap.c, pcap_dump_open, pcap_setup_dump and sf_write_header.
    pub fn open(
        name: &OsStr,
        format: &DumpFormat,
        stdout: &mut dyn Write,
    ) -> Result<Dumper, String> {
        let shown = name.to_string_lossy();
        let dlt = format.dlt;
        let Some(linktype) = dlt_to_linktype(dlt) else {
            return Err(format!(
                "{shown}: link-layer type {dlt} isn't supported in savefiles"
            ));
        };
        let (output, position, shown) = if name == "-" {
            crate::set_stdout_binmode();
            (Output::Stdout, stdout_ftell(), "standard output".into())
        } else {
            match File::create(name) {
                Ok(file) => {
                    let position = ftell(&file);
                    (Output::File(BufWriter::new(file)), position, shown)
                }
                Err(e) => return Err(format!("{shown}: {}", errno_text(&e))),
            }
        };
        let magic = match format.precision {
            TstampPrecision::Micro => TCPDUMP_MAGIC,
            TstampPrecision::Nano => NSEC_TCPDUMP_MAGIC,
        };
        let mut header = Vec::with_capacity(FILE_HEADER_SIZE);
        header.extend_from_slice(&magic.to_ne_bytes());
        header.extend_from_slice(&PCAP_VERSION_MAJOR.to_ne_bytes());
        header.extend_from_slice(&PCAP_VERSION_MINOR.to_ne_bytes());
        // thiszone and sigfigs, which the format reserves.
        header.extend_from_slice(&[0; 8]);
        header.extend_from_slice(&format.snapshot.to_ne_bytes());
        header.extend_from_slice(&(linktype | format.dlt_ext).to_ne_bytes());
        let mut dumper = Dumper {
            output,
            failed: false,
            position,
        };
        if let Err(e) = dumper.write(stdout, &header) {
            return Err(format!("Can't write to {shown}: {}", errno_text(&e)));
        }
        Ok(dumper)
    }

    fn write(&mut self, stdout: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
        self.writer(stdout).write_all(bytes)?;
        if let Some(position) = &mut self.position {
            *position += bytes.len() as u64;
        }
        Ok(())
    }

    fn writer<'a>(&'a mut self, stdout: &'a mut dyn Write) -> &'a mut dyn Write {
        match &mut self.output {
            Output::Stdout => stdout,
            Output::File(file) => file,
        }
    }

    /// Writes a packet. Errors are only remembered, like in the original.
    /// sf-pcap.c, pcap_dump.
    pub fn dump(&mut self, stdout: &mut dyn Write, h: &PacketHeader, sp: &[u8]) {
        if self.failed {
            return;
        }
        // The fields of the record are 32 bits wide, and the casts of the
        // original keep the low bits of the time stamp.
        let mut record = Vec::with_capacity(PKTHDR_SIZE);
        record.extend_from_slice(&(h.ts.sec as u32).to_ne_bytes());
        record.extend_from_slice(&(h.ts.usec as u32).to_ne_bytes());
        record.extend_from_slice(&h.caplen.to_ne_bytes());
        record.extend_from_slice(&h.len.to_ne_bytes());
        let written = self
            .write(stdout, &record)
            .and_then(|()| self.write(stdout, sp));
        self.failed = written.is_err();
    }

    /// The count of bytes written to the file so far, with the ones still
    /// in the buffer, or None when the stream has no position, as with a
    /// pipe. sf-pcap.c, pcap_dump_ftell64.
    pub fn position(&self) -> Option<u64> {
        self.position
    }

    /// Sends the buffered packets to the file. sf-pcap.c, pcap_dump_flush.
    pub fn flush(&mut self, stdout: &mut dyn Write) {
        if self.writer(stdout).flush().is_err() {
            self.failed = true;
        }
    }

    /// Flushes and closes the file, ignoring errors like the original.
    /// sf-pcap.c, pcap_dump_close.
    pub fn close(mut self, stdout: &mut dyn Write) {
        self.flush(stdout);
    }
}

#[cfg(test)]
mod tests {
    use super::super::dlt::{DLT_DBUS, DLT_RAW};
    use super::*;

    const LE: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
    const BE: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
    const LE_NANO: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];
    const LE_KUZNETZOV: [u8; 4] = [0x34, 0xcd, 0xb2, 0xa1];

    /// `ftell` of a stream follows the offset of a file, as after `>>`, and
    /// fails on a pipe.
    #[test]
    fn ftell_takes_the_offset_of_the_stream() {
        use std::io::{Seek, SeekFrom};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&dir).expect("target/tmp");
        let mut file = File::create(dir.join("ftell.pcap")).expect("file");
        assert_eq!(ftell(&file), Some(0));
        file.write_all(&[0; 100]).expect("write");
        file.seek(SeekFrom::Start(60)).expect("seek");
        assert_eq!(ftell(&file), Some(60));
        let (_reader, writer) = io::pipe().expect("pipe");
        #[cfg(unix)]
        let pipe = File::from(std::os::fd::OwnedFd::from(writer));
        #[cfg(windows)]
        let pipe = File::from(std::os::windows::io::OwnedHandle::from(writer));
        assert_eq!(ftell(&pipe), None);
    }

    /// Builds capture files field by field.
    struct Builder {
        bytes: Vec<u8>,
        big_endian: bool,
    }

    impl Builder {
        fn new(magic: [u8; 4], version: (u16, u16), snaplen: u32, linktype: u32) -> Builder {
            let mut builder = Builder {
                bytes: magic.to_vec(),
                big_endian: magic == BE,
            };
            builder.put16(version.0);
            builder.put16(version.1);
            for field in [0, 0, snaplen, linktype] {
                builder.put32(field);
            }
            builder
        }

        fn put16(&mut self, value: u16) {
            let bytes = if self.big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            self.bytes.extend(bytes);
        }

        fn put32(&mut self, value: u32) {
            let bytes = if self.big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            self.bytes.extend(bytes);
        }

        /// Adds a record with the four header fields in the order of the file.
        fn record(mut self, fields: [u32; 4], data: &[u8]) -> Builder {
            for field in fields {
                self.put32(field);
            }
            self.bytes.extend(data);
            self
        }

        /// Adds bytes as they are.
        fn raw(mut self, data: &[u8]) -> Builder {
            self.bytes.extend(data);
            self
        }

        fn open_with(&self, precision: TstampPrecision) -> Savefile {
            let input = Box::new(io::Cursor::new(self.bytes.clone()));
            Savefile::from_reader(input, precision).expect("a valid file header")
        }

        fn open(&self) -> Savefile {
            self.open_with(TstampPrecision::Micro)
        }

        fn open_error(&self) -> String {
            let input = Box::new(io::Cursor::new(self.bytes.clone()));
            match Savefile::from_reader(input, TstampPrecision::Micro) {
                Err(message) => message,
                Ok(_) => panic!("the file header is accepted"),
            }
        }
    }

    fn next(file: &mut Savefile) -> (PacketHeader, Vec<u8>) {
        let (header, data) = file.next_packet().expect("no error").expect("a packet");
        (header, data.to_vec())
    }

    fn header(sec: i64, usec: i64, caplen: u32, len: u32) -> PacketHeader {
        PacketHeader {
            ts: Timeval { sec, usec },
            caplen,
            len,
        }
    }

    #[test]
    fn packets_are_read_in_both_byte_orders() {
        for magic in [LE, BE] {
            let mut file = Builder::new(magic, (2, 4), 65535, 1)
                .record([0x4ac0_0000, 999_999, 3, 60], b"abc")
                .record([0xffff_ffff, 1, 0, 0], b"")
                .record([7, 8, 2, 2], b"xy")
                .open();
            assert_eq!(file.is_swapped(), magic == BE);
            assert_eq!(file.datalink(), DLT_EN10MB);
            assert_eq!(file.snapshot(), 65535);
            assert_eq!(
                next(&mut file),
                (header(0x4ac0_0000, 999_999, 3, 60), b"abc".to_vec())
            );
            // The seconds are unsigned in the file.
            assert_eq!(next(&mut file), (header(0xffff_ffff, 1, 0, 0), Vec::new()));
            assert_eq!(next(&mut file), (header(7, 8, 2, 2), b"xy".to_vec()));
            assert_eq!(file.next_packet(), Ok(None));
            assert_eq!(file.next_packet(), Ok(None));
        }
    }

    #[test]
    fn time_stamps_are_scaled_to_the_wanted_precision() {
        let nano = Builder::new(LE_NANO, (2, 4), 100, 1).record([5, 123_456_789, 0, 0], b"");
        assert_eq!(
            next(&mut nano.open()).0.ts,
            Timeval {
                sec: 5,
                usec: 123_456
            }
        );
        let ts = next(&mut nano.open_with(TstampPrecision::Nano)).0.ts;
        assert_eq!(
            ts,
            Timeval {
                sec: 5,
                usec: 123_456_789
            }
        );

        let micro = Builder::new(LE, (2, 4), 100, 1).record([5, 0xffff_ffff, 0, 0], b"");
        assert_eq!(
            next(&mut micro.open()).0.ts,
            Timeval {
                sec: 5,
                usec: 0xffff_ffff
            }
        );
        // The product is wider than 32 bits, like the C `long` of Linux.
        let ts = next(&mut micro.open_with(TstampPrecision::Nano)).0.ts;
        assert_eq!(
            ts,
            Timeval {
                sec: 5,
                usec: 4_294_967_295_000
            }
        );
    }

    #[test]
    fn old_versions_have_the_length_fields_in_the_other_order() {
        let read = |version, fields| {
            let mut file = Builder::new(LE, version, 100, 1)
                .record(fields, b"ab")
                .open();
            let header = next(&mut file).0;
            (header.caplen, header.len)
        };
        assert_eq!(read((2, 4), [0, 0, 2, 9]), (2, 9));
        assert_eq!(read((2, 2), [0, 0, 9, 2]), (2, 9));
        assert_eq!(read((2, 0), [0, 0, 9, 2]), (2, 9));
        assert_eq!(read((543, 0), [0, 0, 9, 2]), (2, 9));
        // Version 2.3 has either order, the smaller value is the captured length.
        assert_eq!(read((2, 3), [0, 0, 9, 2]), (2, 9));
        assert_eq!(read((2, 3), [0, 0, 2, 9]), (2, 9));
        assert_eq!(read((2, 3), [0, 0, 2, 2]), (2, 2));
    }

    #[test]
    fn file_headers_with_errors_are_refused() {
        let truncated = Builder::new(LE, (2, 4), 100, 1).bytes[..14].to_vec();
        let input = Box::new(io::Cursor::new(truncated));
        assert_eq!(
            Savefile::from_reader(input, TstampPrecision::Micro).err(),
            Some("truncated dump file; tried to read 24 file header bytes, only got 10".to_owned())
        );
        assert_eq!(
            Builder::new(LE, (1, 9), 100, 1).open_error(),
            "archaic pcap savefile format"
        );
        assert_eq!(
            Builder::new(BE, (2, 5), 100, 1).open_error(),
            "unsupported pcap savefile version 2.5"
        );
        assert_eq!(
            Builder::new(LE, (543, 1), 100, 1).open_error(),
            "unsupported pcap savefile version 543.1"
        );
        assert_eq!(
            Builder::new(LE, (3, 0), 100, 1).open_error(),
            "unsupported pcap savefile version 3.0"
        );
        assert_eq!(
            Builder::new(LE, (2, 4), 100, 0x03ff_0001).open_error(),
            "savefile linktype reserved field not zero (0x03ff0000)"
        );
        assert_eq!(
            Builder::new(LE, (2, 4), 100, 0x0001_0001).open_error(),
            "savefile linktype reserved field not zero (0x00010000)"
        );
    }

    #[test]
    fn link_type_field_is_split_and_mapped() {
        let file = Builder::new(LE, (2, 4), 100, 0x3000_0001).open();
        assert_eq!(
            (file.datalink(), file.datalink_ext()),
            (DLT_EN10MB, 0x3000_0000)
        );
        let file = Builder::new(LE, (2, 4), 100, 0x0400_0065).open();
        assert_eq!(
            (file.datalink(), file.datalink_ext()),
            (DLT_RAW, 0x0400_0000)
        );
    }

    #[test]
    fn bogus_snapshot_length_is_replaced() {
        let snapshot = |magic, snaplen, linktype| {
            Builder::new(magic, (2, 4), snaplen, linktype)
                .open()
                .snapshot()
        };
        assert_eq!(snapshot(LE, 0, 1), 262144);
        assert_eq!(snapshot(LE, 0x8000_0000, 1), 262144);
        assert_eq!(snapshot(LE, 0x7fff_ffff, 1), 0x7fff_ffff);
        assert_eq!(snapshot(LE, 0, DLT_DBUS), 134217728);
        // The modified format of Kuznetzov gets room for a faked Ethernet header.
        assert_eq!(snapshot(LE_KUZNETZOV, 100, 1), 114);
        assert_eq!(snapshot(LE_KUZNETZOV, 0x7fff_fffe, 1), 0x7fff_ffff);
        assert_eq!(snapshot(LE_KUZNETZOV, 100, 113), 100);
    }

    #[test]
    fn modified_format_has_longer_record_headers() {
        let mut file = Builder::new(LE_KUZNETZOV, (2, 4), 100, 1)
            .record([1, 2, 3, 4], &[0xee; 8])
            .raw(b"abc")
            .record([5, 6, 1, 1], &[0xee; 8])
            .raw(b"z")
            .open();
        assert_eq!(next(&mut file), (header(1, 2, 3, 4), b"abc".to_vec()));
        assert_eq!(next(&mut file), (header(5, 6, 1, 1), b"z".to_vec()));
        assert_eq!(file.next_packet(), Ok(None));

        let mut file = Builder::new(LE_KUZNETZOV, (2, 4), 100, 1)
            .record([1, 2, 3, 4], b"")
            .open();
        assert_eq!(
            file.next_packet(),
            Err("truncated dump file; tried to read 24 header bytes, only got 16".to_owned())
        );
    }

    #[test]
    fn truncated_records_are_errors() {
        let mut file = Builder::new(LE, (2, 4), 100, 1)
            .record([1, 2, 3, 3], b"abc")
            .open();
        file.input = Box::new(io::Cursor::new(vec![1, 0, 0, 0, 2]));
        assert_eq!(
            file.next_packet(),
            Err("truncated dump file; tried to read 16 header bytes, only got 5".to_owned())
        );

        let mut file = Builder::new(LE, (2, 4), 100, 1)
            .record([1, 2, 1, 1], b"a")
            .record([1, 2, 100, 100], b"abc")
            .open();
        assert_eq!(next(&mut file).1, b"a");
        assert_eq!(
            file.next_packet(),
            Err("truncated dump file; tried to read 100 captured bytes, only got 3".to_owned())
        );
    }

    #[test]
    fn captured_length_above_the_limit_is_an_error() {
        let mut file = Builder::new(LE, (2, 4), 0, 1)
            .record([0, 0, 262145, 262145], b"")
            .open();
        assert_eq!(
            file.next_packet(),
            Err("invalid packet capture length 262145, bigger than snaplen of 262144".to_owned())
        );
        let mut file = Builder::new(LE, (2, 4), 300000, 1)
            .record([0, 0, 262145, 0], b"")
            .open();
        assert_eq!(
            file.next_packet(),
            Err("invalid packet capture length 262145, bigger than maximum of 262144".to_owned())
        );
        // The limit itself passes, and the missing data is what fails then.
        let mut file = Builder::new(LE, (2, 4), 0, 1)
            .record([0, 0, 262144, 262144], b"ab")
            .open();
        assert_eq!(
            file.next_packet(),
            Err("truncated dump file; tried to read 262144 captured bytes, only got 2".to_owned())
        );
    }

    #[test]
    fn record_longer_than_the_snapshot_length_is_cut() {
        let mut file = Builder::new(LE, (2, 4), 4, 1)
            .record([1, 2, 10, 20], b"0123456789")
            .record([3, 4, 2, 2], b"ab")
            .open();
        assert_eq!(next(&mut file), (header(1, 2, 4, 20), b"0123".to_vec()));
        assert_eq!(next(&mut file), (header(3, 4, 2, 2), b"ab".to_vec()));
        assert_eq!(file.next_packet(), Ok(None));

        let mut file = Builder::new(LE, (2, 4), 4, 1)
            .record([1, 2, 10, 20], b"01")
            .open();
        assert_eq!(
            file.next_packet(),
            Err("truncated dump file; tried to read 4 captured bytes, only got 2".to_owned())
        );
        let mut file = Builder::new(LE, (2, 4), 4, 1)
            .record([1, 2, 10, 20], b"0123456")
            .open();
        assert_eq!(
            file.next_packet(),
            Err("truncated dump file; tried to read 10 captured bytes, only got 7".to_owned())
        );
    }

    #[test]
    fn link_types_without_a_savefile_value_are_refused() {
        // pcap-common.c, dlt_to_linktype has no value for 13.
        let format = DumpFormat::for_tests(13, 65535);
        let mut out = Vec::new();
        let result = Dumper::open(OsStr::new("-"), &format, &mut out);
        assert_eq!(
            result.err().as_deref(),
            Some("-: link-layer type 13 isn't supported in savefiles")
        );
        assert!(out.is_empty());
    }
}
