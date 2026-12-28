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
// savefile.c - supports offline use of tcpdump
//	Extraction/creation by Jeffrey Mogul, DECWRL
//	Modified by Steve McCanne, LBL.
//
// Used to save the received packet headers, after filtering, to
// a file, and then read them later.
// The first record in the file contains saved values for the machine
// dependent values so we can print the dump file on any architecture.

//! The parts of libpcap that the program uses. Reading of capture files
//! follows savefile.c, sf-pcap.c and sf-pcapng.c, with the errors of the
//! original. BPF programs follow bpf_filter.c, bpf_image.c and bpf_dump.c.

pub mod bpf;
pub mod bpf_dump;
pub mod bpf_filter;
pub mod bpf_image;
pub mod dlt;
pub mod etherent;
pub mod gencode;
pub mod grammar;
mod headers;
pub mod nametoaddr;
mod optimize;
mod pcap_util;
pub mod scanner;
mod sf_pcap;
mod sf_pcapng;
pub mod tstamp;

pub use sf_pcap::{DumpFormat, Dumper};

/// The version that the port of libpcap follows. pcap.c, pcap_lib_version
/// on systems without a version text of their own.
pub const PCAP_LIB_VERSION: &str = "libpcap version 1.11.1 (64-bit time_t)";

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufReader, Read};

/// `struct timeval` of 64-bit Linux, where the expected output of the tests
/// comes from. Both fields are signed and 64 bits wide there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timeval {
    pub sec: i64,
    /// Microseconds or nanoseconds, by the precision the file was opened with.
    pub usec: i64,
}

/// `struct pcap_pkthdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketHeader {
    pub ts: Timeval,
    /// Length of the portion present in the file.
    pub caplen: u32,
    /// Length of the packet on the wire.
    pub len: u32,
}

/// `PCAP_TSTAMP_PRECISION_MICRO` and `PCAP_TSTAMP_PRECISION_NANO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TstampPrecision {
    #[default]
    Micro,
    Nano,
}

/// The largest value of a C `int`. libpcap keeps the snapshot length in one.
const INT_MAX: u32 = i32::MAX as u32;

/// The private data of a file format.
#[derive(Debug)]
enum Format {
    Pcap(sf_pcap::PcapFormat),
    Pcapng(sf_pcapng::PcapngFormat),
}

/// What the start of a file says.
#[derive(Debug)]
struct FileHeader {
    swapped: bool,
    linktype: u32,
    linktype_ext: u32,
    snapshot: u32,
    format: Format,
}

/// A capture file that is open for reading, the `pcap_t` of libpcap.
pub struct Savefile {
    input: Box<dyn Read>,
    swapped: bool,
    linktype: u32,
    linktype_ext: u32,
    snapshot: u32,
    buffer: Vec<u8>,
    format: Format,
}

impl Savefile {
    /// Opens a capture file by name, `-` being the standard input. An error
    /// has the text that `pcap_open_offline` leaves in its error buffer.
    ///
    /// savefile.c, pcap_open_offline_with_tstamp_precision.
    pub fn open(name: &OsStr, precision: TstampPrecision) -> Result<Savefile, String> {
        let input: Box<dyn Read> = if name == "-" {
            Box::new(io::stdin())
        } else {
            match File::open(name) {
                // A large buffer saves most of the read calls on a big file.
                Ok(file) => Box::new(BufReader::with_capacity(256 * 1024, file)),
                Err(e) => return Err(format!("{}: {}", name.to_string_lossy(), errno_text(&e))),
            }
        };
        Savefile::from_reader(input, precision)
    }

    /// savefile.c, pcap_fopen_offline_with_tstamp_precision.
    pub fn from_reader(
        mut input: Box<dyn Read>,
        precision: TstampPrecision,
    ) -> Result<Savefile, String> {
        let mut magic = [0u8; 4];
        let amt_read = read_full(&mut input, &mut magic).map_err(read_error)?;
        if amt_read != magic.len() {
            return Err(format!(
                "truncated dump file; tried to read {} file header bytes, only got {amt_read}",
                magic.len()
            ));
        }
        let mut buffer = Vec::new();
        let header = match sf_pcap::check_header(magic, &mut input, precision)? {
            Some(header) => header,
            None => sf_pcapng::check_header(magic, &mut input, precision, &mut buffer)?
                .ok_or("unknown file format")?,
        };
        Ok(Savefile {
            input,
            swapped: header.swapped,
            linktype: header.linktype,
            linktype_ext: header.linktype_ext,
            snapshot: header.snapshot,
            buffer,
            format: header.format,
        })
    }

    /// The `DLT_` value of the file, `pcap_datalink`.
    pub fn datalink(&self) -> u32 {
        self.linktype
    }

    /// The upper bits of the link-layer type field, `pcap_datalink_ext`.
    pub fn datalink_ext(&self) -> u32 {
        self.linktype_ext
    }

    /// `pcap_snapshot`. The value is above zero and fits a C `int`.
    pub fn snapshot(&self) -> u32 {
        self.snapshot
    }

    /// `pcap_is_swapped`.
    pub fn is_swapped(&self) -> bool {
        self.swapped
    }

    /// Reads the next packet. `None` stands for the end of the file, an error
    /// has the text that `pcap_geterr` gives after a failed `pcap_loop`.
    pub fn next_packet(&mut self) -> Result<Option<(PacketHeader, &[u8])>, String> {
        let header = match &mut self.format {
            Format::Pcap(format) => sf_pcap::next_packet(
                format,
                &mut self.input,
                self.swapped,
                self.linktype,
                self.snapshot,
                &mut self.buffer,
            )?,
            Format::Pcapng(format) => sf_pcapng::next_packet(
                format,
                &mut self.input,
                self.swapped,
                self.linktype,
                self.snapshot,
                &mut self.buffer,
            )?,
        };
        let Some(mut header) = header else {
            return Ok(None);
        };
        // sf-pcap.c, pcap_next_packet and sf-pcapng.c, pcap_ng_next_packet.
        pcap_util::post_process(self.linktype, self.swapped, &mut header, &mut self.buffer);
        Ok(Some((header, self.buffer.as_slice())))
    }
}

/// `fread` of C. Reads until the buffer is full or the input ends and returns
/// the count of bytes read. Like `fread`, it fails on a read that a signal
/// interrupts, so Ctrl+C ends a read that waits on a pipe.
fn read_full(input: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match input.read(rest)? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// `fread` of `len` bytes in pieces, which go to `sink` as they come in. A
/// damaged length thus cannot ask for memory that the file does not fill.
/// Returns the count of bytes read. Unlike `read_to_end` of std, it fails on
/// a read that a signal interrupts, like [`read_full`].
fn read_pieces(input: &mut dyn Read, len: u64, mut sink: impl FnMut(&[u8])) -> io::Result<u64> {
    let mut piece = [0u8; 64 * 1024];
    let mut total = 0;
    while total < len {
        let want = usize::try_from(len - total).map_or(piece.len(), |left| left.min(piece.len()));
        let part = piece.get_mut(..want).unwrap_or_default();
        let n = read_full(input, part)?;
        sink(part.get(..n).unwrap_or_default());
        total += n as u64;
        if n < want {
            break;
        }
    }
    Ok(total)
}

/// [`read_pieces`] that appends the bytes to `buffer`. It reads straight into
/// the tail of the buffer, which grows by at most 64 KiB a step, so a packet
/// costs no copy and no zeroed scratch buffer.
fn read_append(input: &mut dyn Read, buffer: &mut Vec<u8>, len: u64) -> io::Result<u64> {
    const PIECE: usize = 64 * 1024;
    let mut total = 0;
    while total < len {
        let want = usize::try_from(len - total).map_or(PIECE, |left| left.min(PIECE));
        let start = buffer.len();
        buffer.resize(start + want, 0);
        let read = read_full(input, buffer.get_mut(start..).unwrap_or_default());
        buffer.truncate(start + *read.as_ref().unwrap_or(&0));
        let n = read?;
        total += n as u64;
        if n < want {
            break;
        }
    }
    Ok(total)
}

/// The text of the original for a failed read.
fn read_error(e: io::Error) -> String {
    format!("error reading dump file: {}", errno_text(&e))
}

/// `strerror` of Linux for the errors that have a portable kind.
pub(crate) fn errno_text(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound => "No such file or directory".to_owned(),
        io::ErrorKind::PermissionDenied => "Permission denied".to_owned(),
        io::ErrorKind::IsADirectory => "Is a directory".to_owned(),
        io::ErrorKind::BrokenPipe => "Broken pipe".to_owned(),
        io::ErrorKind::Interrupted => "Interrupted system call".to_owned(),
        io::ErrorKind::StorageFull => "No space left on device".to_owned(),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A text of TESTrun in single quotes with the tabs of the indent and
    /// the empty lines left out.
    fn testrun_text(text: &str, start: &str) -> String {
        let i = text.find(start).expect("the text") + start.len();
        let body = &text[i..];
        let body = &body[..body.find('\'').expect("the end")];
        body.lines()
            .map(|l| l.trim_start_matches('\t'))
            .filter(|l| !l.is_empty())
            .map(|l| format!("{l}\n"))
            .collect()
    }

    /// The output of enumeratetest.c, enumerate_bpf_space.
    fn enumerate_bpf_space(is_valid: impl Fn(&bpf::BpfInsn) -> bool) -> String {
        let mut out = String::new();
        let mut found = 0;
        for ret in [false, true] {
            for code in 0..=u16::MAX {
                let insn = bpf::BpfInsn {
                    code,
                    jt: 1,
                    jf: 0,
                    k: 15,
                };
                if (bpf::bpf_class(code) == bpf::BPF_RET) == ret && is_valid(&insn) {
                    let image = bpf_image::bpf_image(&insn, found);
                    out.push_str(&format!("{image:<50}; {code:#06x}\n"));
                    found += 1;
                }
            }
        }
        out
    }

    /// The enumerate tests of testprogs/TESTrun of libpcap for the BPF
    /// instructions. bpf_image, the interpreter and the optimizer know the
    /// same set of instructions.
    #[test]
    fn enumerate_tests_of_libpcap() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = std::fs::read_to_string(root.join("upstream-libpcap/testprogs/TESTrun"))
            .expect("TESTrun of libpcap");
        let valid = testrun_text(&text, "my $valid_opcodes_enumeration = '");
        assert_eq!(valid.lines().count(), 49);
        let image =
            enumerate_bpf_space(|insn| !bpf_image::bpf_image(insn, 0).starts_with("(000) unimp "));
        assert_eq!(image, valid, "bpf_image");
        assert_eq!(
            enumerate_bpf_space(bpf_filter::valid_insn),
            valid,
            "pcapint_valid_insn"
        );
        let without_k = testrun_text(
            &text,
            "cfunc => 'pcapint_opcode_without_k',\n\t\texpect => '",
        );
        assert_eq!(
            enumerate_bpf_space(|insn| optimize::opcode_without_k(insn.code)),
            without_k,
            "pcapint_opcode_without_k"
        );
    }

    fn message(bytes: &[u8]) -> String {
        let input = Box::new(io::Cursor::new(bytes.to_vec()));
        match Savefile::from_reader(input, TstampPrecision::Micro) {
            Err(message) => message,
            Ok(_) => panic!("the file is accepted"),
        }
    }

    #[test]
    fn short_or_unknown_start_of_a_file_is_refused() {
        assert_eq!(
            message(b""),
            "truncated dump file; tried to read 4 file header bytes, only got 0"
        );
        assert_eq!(
            message(&[0xd4, 0xc3, 0xb2]),
            "truncated dump file; tried to read 4 file header bytes, only got 3"
        );
        assert_eq!(message(b"RIFF and more"), "unknown file format");
    }

    #[test]
    fn missing_file_has_the_message_of_the_original() {
        let result = Savefile::open(OsStr::new("no/such/file.pcap"), TstampPrecision::Micro);
        assert_eq!(
            result.err(),
            Some("no/such/file.pcap: No such file or directory".to_owned())
        );
    }

    #[test]
    fn read_full_stops_at_the_end_of_the_input() {
        /// Gives one byte per call, like a slow pipe.
        struct Trickle(Vec<u8>);
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match (self.0.pop(), buf.first_mut()) {
                    (Some(byte), Some(slot)) => {
                        *slot = byte;
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        let mut buf = [0u8; 4];
        assert_eq!(
            read_full(&mut Trickle(vec![3, 2, 1]), &mut buf).ok(),
            Some(3)
        );
        assert_eq!(buf, [1, 2, 3, 0]);
        assert_eq!(
            read_full(&mut Trickle(vec![5, 4, 3, 2, 1]), &mut buf).ok(),
            Some(4)
        );
        assert_eq!(buf, [1, 2, 3, 4]);
    }

    #[test]
    fn read_pieces_stops_at_the_length_or_the_end() {
        let data: Vec<u8> = (0..=255).cycle().take(200_000).collect();
        let mut got = Vec::new();
        let n = read_pieces(&mut data.as_slice(), 150_000, |p| got.extend_from_slice(p));
        assert_eq!(n.ok(), Some(150_000));
        assert_eq!(got.as_slice(), data.get(..150_000).unwrap_or_default());
        got.clear();
        let n = read_pieces(&mut data.as_slice(), 300_000, |p| got.extend_from_slice(p));
        assert_eq!(n.ok(), Some(200_000));
        assert_eq!(got, data);
    }

    #[test]
    fn read_append_keeps_what_the_buffer_has_and_stops_at_the_end() {
        let data: Vec<u8> = (0..=255).cycle().take(200_000).collect();
        let mut got = vec![7];
        let n = read_append(&mut data.as_slice(), &mut got, 150_000);
        assert_eq!(n.ok(), Some(150_000));
        assert_eq!(got.first(), Some(&7));
        assert_eq!(got.get(1..), data.get(..150_000));
        got.clear();
        let n = read_append(&mut data.as_slice(), &mut got, 300_000);
        assert_eq!(n.ok(), Some(200_000));
        assert_eq!(got, data);
    }

    #[test]
    fn read_append_leaves_whole_pieces_after_a_failed_read() {
        /// Gives the bytes and then fails.
        struct Broken<'a>(&'a [u8]);
        impl Read for Broken<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.0.read(buf)? {
                    0 => Err(io::ErrorKind::PermissionDenied.into()),
                    n => Ok(n),
                }
            }
        }
        let data: Vec<u8> = (0..=255).cycle().take(100_000).collect();
        let mut got = vec![7];
        let e = read_append(&mut Broken(&data), &mut got, 150_000).expect_err("the failed read");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        // The first piece of 64 KiB is there, and no zeros follow it.
        assert_eq!(got.first(), Some(&7));
        assert_eq!(got.get(1..), data.get(..64 * 1024));
    }

    #[test]
    fn an_interrupted_read_fails_like_fread() {
        struct Interrupted;
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::Interrupted.into())
            }
        }
        let e = read_full(&mut Interrupted, &mut [0; 4]).expect_err("interrupted");
        assert_eq!(
            read_error(e),
            "error reading dump file: Interrupted system call"
        );
    }
}
