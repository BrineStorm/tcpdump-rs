//! The parts of libpcap that the program uses. Reading of capture files
//! follows savefile.c, sf-pcap.c and sf-pcapng.c, with the errors of the
//! original. BPF programs follow bpf_filter.c, bpf_image.c and bpf_dump.c.

pub mod bpf;
pub mod bpf_dump;
pub mod bpf_filter;
pub mod bpf_image;
pub mod dlt;
pub mod gencode;
pub mod grammar;
mod headers;
pub mod nametoaddr;
mod optimize;
pub mod scanner;
mod sf_pcap;
mod sf_pcapng;
pub mod tstamp;

pub use sf_pcap::{DumpFormat, Dumper};

/// The version that the port of libpcap follows. pcap.c, pcap_lib_version
/// on systems without a version text of their own.
pub const PCAP_LIB_VERSION: &str = "libpcap version 1.10.7";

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
                Ok(file) => Box::new(BufReader::new(file)),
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
        Ok(header.map(|header| (header, self.buffer.as_slice())))
    }

    /// Names the work of `pcapint_post_process` in pcap-util.c that this file
    /// needs and the port lacks.
    pub fn missing_post_processing(&self) -> Option<&'static str> {
        use dlt::*;
        match self.linktype {
            DLT_USB_LINUX_MMAPPED => Some("length fix of memory-mapped USB captures"),
            DLT_PFLOG | DLT_LINUX_SLL | DLT_LINUX_SLL2 | DLT_USB_LINUX | DLT_NFLOG
                if self.swapped =>
            {
                Some("pseudo-headers of a file in the other byte order")
            }
            _ => None,
        }
    }
}

/// `fread` of C. Reads until the buffer is full or the input ends and returns
/// the count of bytes read.
fn read_full(input: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match input.read(rest) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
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
        io::ErrorKind::StorageFull => "No space left on device".to_owned(),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
