//! Capture from network interfaces through libpcap, the wpcap.dll of Npcap
//! on Windows and the shared libpcap of the system elsewhere. This crate and
//! the sys crate are the only crates of the project with unsafe code, and
//! they give the program safe calls.
//!
//! tcpdump for Windows links wpcap.dll as a delay-loaded DLL, so it starts
//! without Npcap and needs it only to capture. This crate loads libpcap at
//! the first call for the same reason, on every system. The calls and
//! structures are those of pcap/pcap.h of libpcap.

// `struct timeval` of the packet header is two `long` fields on 64-bit Unix
// systems. 32-bit systems may have a 64-bit `time_t`, and NetBSD has an
// `int` for the microseconds. On 32-bit Linux the crate builds and does not
// capture, so the program still reads and writes files there.
#[cfg(all(
    unix,
    any(
        all(not(target_pointer_width = "64"), not(target_os = "linux")),
        target_os = "netbsd"
    )
))]
compile_error!(
    "the layout of struct timeval is checked only on 64-bit Unix systems and Linux, not NetBSD"
);

mod pcap;

pub use pcap::{Capture, break_loop};

/// A network interface that libpcap can capture from. The name and the
/// description are in the code page of the system, since tcpdump does not
/// call pcap_init for UTF-8, and they print as bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub name: Vec<u8>,
    pub description: Option<Vec<u8>>,
    /// The `PCAP_IF_*` flags.
    pub flags: u32,
}

// pcap/pcap.h, the flags of pcap_if_t.
pub const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
pub const PCAP_IF_UP: u32 = 0x0000_0002;
pub const PCAP_IF_RUNNING: u32 = 0x0000_0004;
pub const PCAP_IF_WIRELESS: u32 = 0x0000_0008;
pub const PCAP_IF_CONNECTION_STATUS: u32 = 0x0000_0030;
pub const PCAP_IF_CONNECTION_STATUS_UNKNOWN: u32 = 0x0000_0000;
pub const PCAP_IF_CONNECTION_STATUS_CONNECTED: u32 = 0x0000_0010;
pub const PCAP_IF_CONNECTION_STATUS_DISCONNECTED: u32 = 0x0000_0020;
pub const PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE: u32 = 0x0000_0030;

// pcap/pcap.h, the statuses of pcap_activate and the settings.
pub const PCAP_ERROR: i32 = -1;
pub const PCAP_ERROR_NO_SUCH_DEVICE: i32 = -5;
pub const PCAP_ERROR_PERM_DENIED: i32 = -8;
pub const PCAP_ERROR_CAPTURE_NOTSUP: i32 = -13;
pub const PCAP_WARNING: i32 = 1;
pub const PCAP_WARNING_PROMISC_NOTSUP: i32 = 2;

/// The interfaces that libpcap can capture from, pcap_findalldevs. The error
/// is the text of libpcap or the reason that libpcap can't be loaded.
pub fn find_all_devices() -> Result<Vec<Device>, String> {
    pcap::Pcap::get()?.find_all_devices()
}

/// The name and version of the libpcap that the capture loads,
/// pcap_lib_version. The error is the reason that libpcap can't be loaded.
pub fn lib_version() -> Result<String, String> {
    Ok(pcap::Pcap::get()?.lib_version())
}

/// The header of a captured packet, struct pcap_pkthdr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub sec: i64,
    /// Microseconds or nanoseconds, by the precision that was set.
    pub frac: i64,
    pub caplen: u32,
    pub len: u32,
}

/// What reading a capture gives.
#[derive(Debug)]
pub enum Next<'a> {
    Packet(Header, &'a [u8]),
    /// The reading stopped on Ctrl+C, PCAP_ERROR_BREAK.
    Break,
    /// The text of pcap_geterr.
    Error(String),
}

/// The counters of pcap_stats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub recv: u32,
    pub drop: u32,
    pub ifdrop: u32,
}
