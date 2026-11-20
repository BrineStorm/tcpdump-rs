//! Capture from network interfaces through the wpcap.dll of Npcap. This is
//! the only crate of the project with unsafe code, and it gives the program
//! safe calls.
//!
//! tcpdump for Windows links wpcap.dll as a delay-loaded DLL, so it starts
//! without Npcap and needs it only to capture. This crate loads the DLL at
//! the first call for the same reason. The calls and structures are those of
//! pcap/pcap.h of libpcap.

#[cfg(windows)]
mod npcap;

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

/// The interfaces that libpcap can capture from, pcap_findalldevs. The error
/// is the text of libpcap or the reason that Npcap can't be loaded.
pub fn find_all_devices() -> Result<Vec<Device>, String> {
    #[cfg(windows)]
    {
        npcap::Npcap::get()?.find_all_devices()
    }
    #[cfg(not(windows))]
    {
        Err(UNSUPPORTED.to_string())
    }
}

#[cfg(not(windows))]
const UNSUPPORTED: &str = "capture from an interface is supported only on Windows";
