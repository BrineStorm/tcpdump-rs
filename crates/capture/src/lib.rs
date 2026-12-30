//! Capture from network interfaces. On x86-64 and ARM64 Linux the crate reads
//! a packet socket of the kernel itself, as libpcap does. Elsewhere, and for
//! the devices of Linux that only libpcap handles, it goes through libpcap, the
//! wpcap.dll of Npcap on Windows and the shared libpcap of the system. This
//! crate and the sys crate are the only crates of the project with unsafe
//! code, and they give the program safe calls.
//!
//! tcpdump for Windows links wpcap.dll as a delay-loaded DLL, so it starts
//! without Npcap and needs it only to capture. This crate loads libpcap at
//! the first call for the same reason, on every system. The calls and
//! structures are those of pcap/pcap.h of libpcap.

// The time of the packet header has a known layout on 64-bit Unix systems.
// 32-bit systems may have a 64-bit `time_t`. On 32-bit Linux the crate builds
// and does not capture, so the program still reads and writes files there.
#[cfg(all(unix, not(target_pointer_width = "64"), not(target_os = "linux")))]
compile_error!("the layout of struct timeval is checked only on 64-bit Unix systems and Linux");

#[cfg(target_os = "linux")]
mod bpf_extensions;
mod capture;
mod dlt;
#[cfg(own_capture)]
mod findalldevs;
#[cfg(own_capture)]
mod genetlink;
mod pcap;
#[cfg(own_capture)]
mod pcap_linux;
#[cfg(own_capture)]
mod pcap_netfilter_linux;
#[cfg(own_capture)]
mod pcap_usb_linux;
#[cfg(own_capture)]
mod ring;
#[cfg(own_capture)]
mod scan;

pub use capture::{Capture, break_loop, wake};

/// Whether the crate captures through a packet socket of its own.
pub const OWN_CAPTURE: bool = cfg!(own_capture);

/// A filter that the program runs on the data and the length of a packet.
/// The own capture of x86-64 and ARM64 Linux uses it when the kernel can't run the compiled
/// program, and for the packets that came in before the filter. A packet
/// socket also gives what the kernel knows of the packet.
pub type Userland = Box<dyn Fn(&[u8], u32, Option<PacketInfo>) -> bool>;

/// What the Linux kernel knows of a packet beside its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    /// Where the packet goes, `PACKET_OUTGOING` for one that the host sends.
    pub pkttype: u8,
    /// The index of its interface.
    pub ifindex: i32,
    /// The VLAN tag that the kernel took out of it, with its priority.
    pub vlan_tci: Option<u16>,
}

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
pub const PCAP_IF_NO_INJECT: u32 = 0x0000_0080;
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
/// is the text of libpcap or the reason that libpcap can't be loaded. On
/// x86-64 and ARM64 Linux the list is that of libpcap 1.11.1 and needs no
/// libpcap.
pub fn find_all_devices() -> Result<Vec<Device>, String> {
    #[cfg(own_capture)]
    {
        findalldevs::find_all_devices()
    }
    #[cfg(not(own_capture))]
    {
        pcap::Pcap::get()?.find_all_devices()
    }
}

/// The name and version of the libpcap that the capture loads,
/// pcap_lib_version. The error is the reason that libpcap can't be loaded.
/// The own capture on x86-64 and ARM64 Linux gives the text of the libpcap
/// that it follows.
pub fn lib_version() -> Result<String, String> {
    #[cfg(own_capture)]
    {
        Ok("libpcap version 1.11.1 (64-bit time_t, with TPACKET_V3)".to_owned())
    }
    #[cfg(not(own_capture))]
    {
        Ok(pcap::Pcap::get()?.lib_version())
    }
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

/// Whether [`wake`] asked the reading to return.
static WAKE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether [`wake`] asked the reading to return, without clearing it, so
/// that a wait inside a capture gives up for the reading loop to see it.
#[cfg(own_capture)]
fn wake_pending() -> bool {
    WAKE.load(std::sync::atomic::Ordering::SeqCst)
}

/// Clears the request of [`wake`], true when there was one.
fn take_wake() -> bool {
    WAKE.swap(false, std::sync::atomic::Ordering::SeqCst)
}

/// What reading a capture gives.
#[derive(Debug)]
pub enum Next<'a> {
    Packet(Header, &'a [u8]),
    /// The reading stopped on Ctrl+C, PCAP_ERROR_BREAK.
    Break,
    /// [`wake`] asked the reading to return, and the capture goes on.
    /// tcpdump does what a signal asked for at this point.
    Wake,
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
