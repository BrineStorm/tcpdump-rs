//! Capture on Linux through a packet socket of the kernel, without libpcap.
//! It follows pcap-linux.c of libpcap 1.11.1, which tcpdump links on Linux,
//! so the link-layer types, the cooked headers, the errors and the counters
//! are those of libpcap. libpcap reads the packets from a ring that it maps,
//! TPACKET_V3. This module reads them one at a time with recvmsg, which gives
//! the same packets and headers with less code.
//!
//! The interfaces that libpcap handles in a way of its own, such as wireless
//! ones in monitor mode, CAN or DSA, go through libpcap, see [`Activated`].

use std::cell::Cell;
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    Header, Next, PCAP_ERROR, PCAP_ERROR_CAPTURE_NOTSUP, PCAP_ERROR_NO_SUCH_DEVICE,
    PCAP_ERROR_PERM_DENIED, PCAP_WARNING, PCAP_WARNING_PROMISC_NOTSUP, Stats,
};

// pcap/pcap.h, the statuses that only this module gives.
const PCAP_ERROR_NOT_ACTIVATED: i32 = -3;
const PCAP_ERROR_IFACE_NOT_UP: i32 = -9;

// pcap/dlt.h, the link-layer types of Linux.
const DLT_EN10MB: i32 = 1;
const DLT_RAW: i32 = 12;
const DLT_LINUX_SLL: i32 = 113;
const DLT_DOCSIS: i32 = 143;
const DLT_LINUX_SLL2: i32 = 276;

/// pcap/sll.h, the lengths of the cooked headers.
const SLL_HDR_LEN: usize = 16;
const SLL2_HDR_LEN: usize = 20;
/// pcap-linux.c, the length of a VLAN tag put back into a packet.
const VLAN_TAG_LEN: usize = 4;
/// The room before the packet for the cooked header and a VLAN tag.
const HEADROOM: usize = SLL2_HDR_LEN + VLAN_TAG_LEN;
/// pcap-int.h, MAXIMUM_SNAPLEN.
const MAXIMUM_SNAPLEN: i32 = 262_144;

// linux/socket.h, linux/if_packet.h, linux/if_ether.h and asm-generic,
// the same on x86_64 and aarch64.
const AF_INET: c_int = 2;
const AF_PACKET: c_int = 17;
const SOCK_DGRAM: c_int = 2;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2_000_000;
const SOL_SOCKET: c_int = 1;
const SOL_PACKET: c_int = 263;
const SO_ERROR: c_int = 4;
const SO_RCVBUF: c_int = 8;
const SO_ATTACH_FILTER: c_int = 26;
const SO_DETACH_FILTER: c_int = 27;
const SO_RCVBUFFORCE: c_int = 33;
const SO_TIMESTAMPNS: c_int = 35;
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_MR_PROMISC: u16 = 1;
const PACKET_STATISTICS: c_int = 6;
const PACKET_AUXDATA: c_int = 8;
const PACKET_OUTGOING: u8 = 4;
const TP_STATUS_VLAN_VALID: u32 = 0x10;
const TP_STATUS_VLAN_TPID_VALID: u32 = 0x40;
const ETH_P_ALL: u16 = 0x0003;
const ETH_P_8021Q: u16 = 0x8100;
const MSG_TRUNC: c_int = 0x20;
const MSG_DONTWAIT: c_int = 0x40;
const EFD_CLOEXEC: c_int = 0o2_000_000;
const EFD_NONBLOCK: c_int = 0o4000;
const POLLIN: i16 = 0x1;
const POLLERR: i16 = 0x8;
const POLLHUP: i16 = 0x10;
const POLLNVAL: i16 = 0x20;
const POLLRDHUP: i16 = 0x2000;
const IFF_UP: u16 = 0x1;
const IFNAMSIZ: usize = 16;

// linux/sockios.h.
const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCGIFADDR: c_ulong = 0x8915;
const SIOCGIFNETMASK: c_ulong = 0x891b;
const SIOCGIFHWADDR: c_ulong = 0x8927;
const SIOCGIFINDEX: c_ulong = 0x8933;

// asm-generic/errno.h.
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const ENXIO: i32 = 6;
const EAGAIN: i32 = 11;
const ENOMEM: i32 = 12;
const EACCES: i32 = 13;
const ENODEV: i32 = 19;
const ENONET: i32 = 64;
const ENOPROTOOPT: i32 = 92;
const EOPNOTSUPP: i32 = 95;
const EAFNOSUPPORT: i32 = 97;
const EADDRNOTAVAIL: i32 = 99;
const ENETDOWN: i32 = 100;

// linux/filter.h, the loads of ancillary data.
const SKF_AD_OFF: u32 = 0xffff_f000;
const SKF_AD_PROTOCOL: u32 = 0;
const SKF_AD_PKTTYPE: u32 = 4;
const SKF_AD_IFINDEX: u32 = 8;

// linux/if_arp.h, the hardware types that this module captures from.
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_DLCI: u16 = 15;
const ARPHRD_METRICOM: u16 = 23;
const ARPHRD_SLIP: u16 = 256;
const ARPHRD_CSLIP: u16 = 257;
const ARPHRD_SLIP6: u16 = 258;
const ARPHRD_CSLIP6: u16 = 259;
const ARPHRD_ADAPT: u16 = 264;
const ARPHRD_CAN: u16 = 280;
const ARPHRD_PPP: u16 = 512;
const ARPHRD_RAWHDLC: u16 = 518;
const ARPHRD_TUNNEL: u16 = 768;
const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_SIT: u16 = 776;
const ARPHRD_NONE: u16 = 0xfffe;

/// The other hardware types that map_arphrd_to_dlt of pcap-linux.c knows.
/// They have link-layer types or headers of their own, so libpcap captures
/// from them. A type outside both lists gets cooked headers, as in libpcap.
const ARPHRD_OF_LIBPCAP: &[u16] = &[
    19,   // ATM
    3,    // AX25
    5,    // CHAOS
    513,  // CISCO
    2,    // EETHER
    770,  // FRAD
    774,  // FDDI
    6,    // IEEE802
    7,    // ARCNET
    4,    // PRONET
    280,  // CAN
    773,  // LOCALTLK
    783,  // IRDA
    784,  // FCPP
    785,  // FCAL
    786,  // FCPL
    787,  // FCFABRIC
    800,  // IEEE802_TR
    801,  // IEEE80211
    802,  // IEEE80211_PRISM
    803,  // IEEE80211_RADIOTAP
    804,  // IEEE802154
    824,  // NETLINK
    826,  // VSOCKMON
    8445, // LAPD
];

/// linux/if_packet.h, struct sockaddr_ll.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockaddrLl {
    family: u16,
    /// In network byte order.
    protocol: u16,
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

/// net/if.h, struct ifreq, with the union as bytes.
#[repr(C)]
#[derive(Default)]
struct Ifreq {
    name: [u8; IFNAMSIZ],
    data: [u8; 24],
}

/// linux/if_packet.h, struct packet_mreq.
#[repr(C)]
struct PacketMreq {
    ifindex: i32,
    kind: u16,
    alen: u16,
    address: [u8; 8],
}

/// linux/if_packet.h, struct tpacket_stats.
#[repr(C)]
#[derive(Default)]
struct TpacketStats {
    packets: u32,
    drops: u32,
}

/// linux/filter.h, struct sock_filter.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// linux/filter.h, struct sock_fprog.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// sys/uio.h, struct iovec.
#[repr(C)]
struct Iovec {
    base: *mut c_void,
    len: usize,
}

/// sys/socket.h, struct msghdr of glibc.
#[repr(C)]
struct Msghdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut Iovec,
    iovlen: usize,
    control: *mut c_void,
    controllen: usize,
    flags: c_int,
}

/// poll.h, struct pollfd.
#[repr(C)]
#[derive(Clone, Copy)]
struct Pollfd {
    fd: c_int,
    events: i16,
    revents: i16,
}

/// The control messages of recvmsg, aligned as struct cmsghdr needs.
#[repr(C, align(8))]
struct Control([u8; 128]);

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const SockaddrLl, len: u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn recvmsg(fd: c_int, msg: *mut Msghdr, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn poll(fds: *mut Pollfd, n: c_ulong, timeout: c_int) -> c_int;
    fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn if_nametoindex(name: *const c_char) -> c_uint;
}

/// The errno of the last call.
fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// strerror, the text that Rust puts before ` (os error N)`.
fn strerror(errno: i32) -> String {
    let text = io::Error::from_raw_os_error(errno).to_string();
    match text.rfind(" (os error ") {
        Some(end) => text.get(..end).unwrap_or_default().to_owned(),
        None => text,
    }
}

/// pcapint_fmt_errmsg_for_errno, the message and the text of the error.
fn errmsg(errno: i32, what: &str) -> String {
    format!("{what}: {}", strerror(errno))
}

/// A socket of the kernel, closed when it is dropped.
fn new_socket(domain: c_int, kind: c_int) -> Result<OwnedFd, i32> {
    // SAFETY: socket takes any arguments.
    let fd = unsafe { socket(domain, kind | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: the descriptor is new and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// setsockopt with a value of any type.
fn set_option<T>(fd: RawFd, level: c_int, name: c_int, value: &T) -> Result<(), i32> {
    let len = u32::try_from(size_of::<T>()).unwrap_or(u32::MAX);
    // SAFETY: the value has the size that is passed.
    let status = unsafe { setsockopt(fd, level, name, ptr::from_ref(value).cast(), len) };
    if status < 0 { Err(errno()) } else { Ok(()) }
}

/// getsockopt into a value of any type.
fn get_option<T>(fd: RawFd, level: c_int, name: c_int, value: &mut T) -> Result<(), i32> {
    let mut len = u32::try_from(size_of::<T>()).unwrap_or(u32::MAX);
    // SAFETY: the value has the size that is passed, and the kernel writes
    // at most that many bytes.
    let status = unsafe { getsockopt(fd, level, name, ptr::from_mut(value).cast(), &mut len) };
    if status < 0 { Err(errno()) } else { Ok(()) }
}

/// An ioctl of the interface named in the request.
fn ifreq_ioctl(fd: RawFd, request: c_ulong, device: &[u8], family: u16) -> Result<Ifreq, i32> {
    let mut ifr = Ifreq::default();
    // pcapint_strlcpy keeps room for the NUL.
    for (to, from) in ifr.name.iter_mut().zip(device).take(IFNAMSIZ - 1) {
        *to = *from;
    }
    if let Some(slot) = ifr.data.get_mut(..2) {
        slot.copy_from_slice(&family.to_ne_bytes());
    }
    // SAFETY: the request takes a struct ifreq, which the kernel reads and
    // writes within its size.
    if unsafe { ioctl(fd, request, ptr::from_mut(&mut ifr)) } < 0 {
        return Err(errno());
    }
    Ok(ifr)
}

/// The bytes of the union of a struct ifreq from an offset.
fn ifr_field<const N: usize>(ifr: &Ifreq, at: usize) -> [u8; N] {
    let mut field = [0; N];
    if let Some(bytes) = ifr.data.get(at..at + N) {
        field.copy_from_slice(bytes);
    }
    field
}

/// pcap-linux.c, iface_get_id, the index of an interface.
fn iface_get_id(fd: RawFd, device: &[u8]) -> Result<i32, String> {
    ifreq_ioctl(fd, SIOCGIFINDEX, device, 0)
        .map(|ifr| i32::from_ne_bytes(ifr_field(&ifr, 0)))
        .map_err(|e| errmsg(e, "SIOCGIFINDEX"))
}

/// Whether the system has an interface of this name, in the network
/// namespace of the program.
pub(crate) fn interface_exists(device: &[u8]) -> bool {
    let name = crate::pcap::c_string(device);
    // SAFETY: the name ends with a NUL.
    unsafe { if_nametoindex(name.as_ptr()) != 0 }
}

/// A file of the interface in /sys/class/net.
fn sysfs(device: &[u8], file: &str) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let mut path = std::path::PathBuf::from("/sys/class/net");
    path.push(std::ffi::OsStr::from_bytes(device));
    path.push(file);
    path
}

/// pcap-linux.c, pcap_can_set_rfmon_linux, with get_mac80211_phydev: 1 for
/// an interface of mac80211, which libpcap puts into monitor mode.
pub(crate) fn can_set_rfmon(device: &[u8]) -> i32 {
    i32::from(device != b"any" && std::fs::read_link(sysfs(device, "phy80211")).is_ok())
}

/// pcap-linux.c, linux_if_drops, the packets that the interface dropped.
fn linux_if_drops(device: &[u8]) -> i64 {
    ["rx_dropped", "rx_missed_errors", "rx_fifo_errors"]
        .iter()
        .map(|stat| {
            // linux_get_stat gives 0 for a counter it can't read, and
            // strtoll gives 0 for a text that is not a number.
            std::fs::read_to_string(sysfs(device, &format!("statistics/{stat}")))
                .ok()
                .and_then(|text| text.trim().parse::<i64>().ok())
                .unwrap_or(0)
        })
        .sum()
}

/// pcap.c, pcap_statustostr.
pub(crate) fn statustostr(status: i32) -> String {
    let text = match status {
        1 => "Generic warning",
        2 => "That device doesn't support promiscuous mode",
        3 => "That type of time stamp is not supported by that device",
        0 => "Success",
        -1 => "Generic error",
        -2 => "Loop terminated by pcap_breakloop",
        -3 => "The pcap_t has not been activated",
        -4 => "The setting can't be changed after the pcap_t is activated",
        -5 => "No such device exists",
        -6 => "That device doesn't support monitor mode",
        -7 => "That operation is supported only in monitor mode",
        -8 => "You don't have permission to perform this capture on that device",
        -9 => "That device is not up",
        -10 => "That device doesn't support setting the time stamp type",
        -11 => "You don't have permission to capture in promiscuous mode on that device",
        -12 => "That device doesn't support that time stamp precision",
        -13 => "Packet capture is not supported on that device",
        _ if status > 0 => return format!("Unknown warning: {status}"),
        _ => return format!("Unknown error: {status}"),
    };
    text.to_owned()
}

/// pcap.c, pcap_lookupnet on Linux, the network and the netmask of an
/// interface, both in network byte order as the kernel gives them.
pub(crate) fn lookupnet(device: &[u8]) -> Result<(u32, u32), String> {
    let contains = |part: &[u8]| device.windows(part.len()).any(|w| w == part);
    // libpcap of Debian and Ubuntu has the capture of Bluetooth and USB.
    if device == b"any" || contains(b"bluetooth") || contains(b"usbmon") {
        return Ok((0, 0));
    }
    let name = String::from_utf8_lossy(device);
    let fd = new_socket(AF_INET, SOCK_DGRAM).map_err(|e| errmsg(e, "socket"))?;
    let family = u16::try_from(AF_INET).unwrap_or_default();
    // The address of struct sockaddr_in follows its family and port.
    let net = match ifreq_ioctl(fd.as_raw_fd(), SIOCGIFADDR, device, family) {
        Ok(ifr) => u32::from_ne_bytes(ifr_field(&ifr, 4)),
        Err(EADDRNOTAVAIL) => return Err(format!("{name}: no IPv4 address assigned")),
        Err(e) => return Err(errmsg(e, &format!("SIOCGIFADDR: {name}"))),
    };
    let mut mask = match ifreq_ioctl(fd.as_raw_fd(), SIOCGIFNETMASK, device, family) {
        Ok(ifr) => u32::from_ne_bytes(ifr_field(&ifr, 4)),
        Err(e) => return Err(errmsg(e, &format!("SIOCGIFNETMASK: {name}"))),
    };
    if mask == 0 {
        // netinet/in.h, IN_CLASSA and the others, which libpcap applies to
        // the address as the kernel gives it.
        mask = if net & 0x8000_0000 == 0 {
            0xff00_0000
        } else if net & 0xc000_0000 == 0x8000_0000 {
            0xffff_0000
        } else if net & 0xe000_0000 == 0xc000_0000 {
            0xffff_ff00
        } else {
            return Err(format!("inet class for 0x{net:x} unknown"));
        };
    }
    Ok((net & mask, mask))
}

/// What [`Linux::activate`] gives.
pub(crate) enum Activated {
    /// The status of pcap_activate.
    Status(i32),
    /// The interface needs libpcap, which captures from it.
    Libpcap,
}

/// The settings of pcap_set_* that the activation reads.
#[derive(Clone, Debug, Default)]
pub(crate) struct Settings {
    pub(crate) nano: bool,
    pub(crate) immediate: bool,
    /// 0 when unset, as in libpcap.
    pub(crate) snaplen: i32,
    pub(crate) promisc: bool,
    pub(crate) rfmon: bool,
    pub(crate) timeout: Option<i32>,
    pub(crate) buffer_size: Option<i32>,
}

/// A capture before and after its activation, the `pcap_t` of pcap-linux.c.
pub(crate) struct Linux {
    pub(crate) device: Vec<u8>,
    pub(crate) settings: Settings,
    /// The error buffer of the handle.
    pub(crate) errbuf: String,
    /// pcap_setdirection, a `pcap_direction_t`.
    pub(crate) direction: i32,
    active: Option<Active>,
}

/// The state of an activated capture, struct pcap_linux.
struct Active {
    fd: OwnedFd,
    /// Written by [`break_loop`] to wake the poll.
    event: OwnedFd,
    linktype: i32,
    dlt_list: Vec<i32>,
    cooked: bool,
    snapshot: i32,
    /// Nanosecond time stamps.
    nano: bool,
    vlan_offset: Option<usize>,
    lo_ifindex: i32,
    promisc: bool,
    sysfs_dropped: Cell<i64>,
    stats: Cell<Stats>,
    netdown: bool,
    /// The filter when the kernel does not run it.
    userland: Option<crate::Userland>,
    /// The packet, after room for a cooked header and a VLAN tag.
    buf: Vec<u8>,
}

/// pcap-linux.c, map_arphrd_to_dlt: the link-layer type, the list of
/// `-L`, or None for a hardware type that libpcap captures from.
/// `Some((-1, ..))` is a type that libpcap does not know.
fn map_arphrd_to_dlt(arptype: u16, device: &[u8]) -> Option<(i32, Vec<i32>)> {
    match arptype {
        ARPHRD_ETHER => {
            if device.starts_with(b"cdma_rmnet") {
                return Some((DLT_RAW, Vec::new()));
            }
            if sysfs(device, "wireless").exists() {
                return Some((DLT_EN10MB, Vec::new()));
            }
            // iface_dsa_get_proto_info, a switch port with a tag of its own.
            if sysfs(device, "dsa/tagging").exists() {
                return None;
            }
            Some((DLT_EN10MB, vec![DLT_EN10MB, DLT_DOCSIS]))
        }
        ARPHRD_METRICOM | ARPHRD_LOOPBACK => Some((DLT_EN10MB, Vec::new())),
        ARPHRD_PPP => Some((DLT_LINUX_SLL, Vec::new())),
        ARPHRD_TUNNEL | ARPHRD_SIT | ARPHRD_CSLIP | ARPHRD_SLIP6 | ARPHRD_CSLIP6 | ARPHRD_ADAPT
        | ARPHRD_SLIP | ARPHRD_RAWHDLC | ARPHRD_DLCI | ARPHRD_NONE => Some((DLT_RAW, Vec::new())),
        _ if ARPHRD_OF_LIBPCAP.contains(&arptype) => None,
        _ => Some((-1, Vec::new())),
    }
}

/// pcap-linux.c, set_vlan_offset, where a VLAN tag goes back into the
/// packet.
fn vlan_offset(linktype: i32) -> Option<usize> {
    match linktype {
        DLT_EN10MB => Some(12),
        DLT_LINUX_SLL => Some(SLL_HDR_LEN - 2),
        _ => None,
    }
}

/// pcap-linux.c, iface_bind.
fn iface_bind(fd: RawFd, ifindex: i32, protocol: u16) -> Result<(), (i32, String)> {
    let sll = SockaddrLl {
        family: u16::try_from(AF_PACKET).unwrap_or_default(),
        protocol: protocol.to_be(),
        ifindex: ifindex.max(0),
        ..SockaddrLl::default()
    };
    let len = u32::try_from(size_of::<SockaddrLl>()).unwrap_or_default();
    // SAFETY: the address has the size that is passed.
    if unsafe { bind(fd, &sll, len) } < 0 {
        return Err(match errno() {
            ENETDOWN => (PCAP_ERROR_IFACE_NOT_UP, String::new()),
            ENODEV => (PCAP_ERROR_NO_SUCH_DEVICE, String::new()),
            e => (PCAP_ERROR, errmsg(e, "bind")),
        });
    }
    let mut err: c_int = 0;
    match get_option(fd, SOL_SOCKET, SO_ERROR, &mut err) {
        Err(e) => Err((PCAP_ERROR, errmsg(e, "getsockopt (SO_ERROR)"))),
        Ok(()) if err == ENETDOWN => Err((PCAP_ERROR_IFACE_NOT_UP, String::new())),
        Ok(()) if err > 0 => Err((PCAP_ERROR, errmsg(err, "bind"))),
        Ok(()) => Ok(()),
    }
}

/// The socket and the link-layer type of setup_socket.
struct Socket {
    fd: OwnedFd,
    linktype: i32,
    dlt_list: Vec<i32>,
    cooked: bool,
    ifindex: i32,
    lo_ifindex: i32,
    /// A warning status with its text, or 0.
    status: i32,
    warning: String,
}

impl Linux {
    pub(crate) fn new(device: &[u8]) -> Linux {
        Linux {
            device: device.to_vec(),
            settings: Settings::default(),
            errbuf: String::new(),
            direction: 0,
            active: None,
        }
    }

    /// pcap-linux.c, pcap_activate_linux, with pcap_activate of pcap.c,
    /// which puts the text of the status into an empty error buffer.
    pub(crate) fn activate(&mut self) -> Activated {
        match self.try_activate() {
            Ok(Some(status)) => Activated::Status(status),
            Ok(None) => Activated::Libpcap,
            Err((status, text)) => {
                self.errbuf = if text.is_empty() {
                    statustostr(status)
                } else {
                    text
                };
                Activated::Status(status)
            }
        }
    }

    fn try_activate(&mut self) -> Result<Option<i32>, (i32, String)> {
        let any = self.device == b"any";
        if self.device.len() >= IFNAMSIZ {
            return Err((PCAP_ERROR_NO_SUCH_DEVICE, String::new()));
        }
        let mut snapshot = self.settings.snaplen;
        if snapshot <= 0 || snapshot > MAXIMUM_SNAPLEN {
            snapshot = MAXIMUM_SNAPLEN;
        }
        let mut promisc = self.settings.promisc;
        let mut status = 0;
        if any && promisc {
            promisc = false;
            self.errbuf = r#"Promiscuous mode not supported on the "any" device"#.to_owned();
            status = PCAP_WARNING_PROMISC_NOTSUP;
        }
        let sysfs_dropped = if promisc {
            linux_if_drops(&self.device)
        } else {
            0
        };
        let Some(sock) = self.setup_socket(any, promisc)? else {
            return Ok(None);
        };
        if sock.status > 0 {
            status = sock.status;
            self.errbuf = sock.warning;
        }
        let fd = sock.fd.as_raw_fd();
        if sock.cooked && snapshot < i32::try_from(SLL2_HDR_LEN).unwrap_or_default() + 1 {
            snapshot = i32::try_from(SLL2_HDR_LEN).unwrap_or_default() + 1;
        }
        // libpcap sets nanosecond time stamps only for that precision,
        // since its ring has the time of its own. Here the socket gives the
        // time of each packet.
        if set_option(fd, SOL_SOCKET, SO_TIMESTAMPNS, &1_i32).is_err() {
            return Err((
                PCAP_ERROR,
                "setsockopt: unable to set SO_TIMESTAMPNS".to_owned(),
            ));
        }
        // SAFETY: eventfd takes any arguments.
        let event = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        if event < 0 {
            return Err((PCAP_ERROR, errmsg(errno(), "could not open eventfd")));
        }
        // SAFETY: the descriptor is new and nothing else owns it.
        let event = unsafe { OwnedFd::from_raw_fd(event) };
        // The ring of libpcap has the size of the buffer, 2 MiB unless -B
        // sets it. The socket queue takes its place. Without the right to
        // force the size, the kernel limits it to net.core.rmem_max.
        let buffer_size = self.settings.buffer_size.unwrap_or(2 * 1024 * 1024);
        if set_option(fd, SOL_SOCKET, SO_RCVBUFFORCE, &buffer_size).is_err() {
            let _ = set_option(fd, SOL_SOCKET, SO_RCVBUF, &buffer_size);
        }
        iface_bind(fd, sock.ifindex, ETH_P_ALL)?;
        let size = usize::try_from(snapshot).unwrap_or_default();
        self.active = Some(Active {
            fd: sock.fd,
            event,
            linktype: sock.linktype,
            vlan_offset: vlan_offset(sock.linktype),
            dlt_list: sock.dlt_list,
            cooked: sock.cooked,
            snapshot,
            nano: self.settings.nano,
            lo_ifindex: sock.lo_ifindex,
            promisc,
            sysfs_dropped: Cell::new(sysfs_dropped),
            stats: Cell::default(),
            netdown: false,
            userland: None,
            buf: vec![0; HEADROOM + size],
        });
        Ok(Some(status))
    }

    /// pcap-linux.c, setup_socket. None when the interface needs libpcap.
    fn setup_socket(&self, any: bool, promisc: bool) -> Result<Option<Socket>, (i32, String)> {
        let kind = if any { SOCK_DGRAM } else { SOCK_RAW };
        let mut fd = new_socket(AF_PACKET, kind).map_err(|e| match e {
            EPERM | EACCES => (
                PCAP_ERROR_PERM_DENIED,
                "Attempt to create packet socket failed - CAP_NET_RAW may be required".to_owned(),
            ),
            EAFNOSUPPORT => (
                PCAP_ERROR_CAPTURE_NOTSUP,
                "PF_PACKET sockets not supported - is this WSL1?".to_owned(),
            ),
            e => (PCAP_ERROR, errmsg(e, "socket")),
        })?;
        let lo_ifindex = iface_get_id(fd.as_raw_fd(), b"lo").unwrap_or(-1);
        let mut sock = if any {
            Socket {
                fd,
                linktype: DLT_LINUX_SLL,
                dlt_list: vec![DLT_LINUX_SLL, DLT_LINUX_SLL2],
                cooked: true,
                ifindex: -1,
                lo_ifindex,
                status: 0,
                warning: String::new(),
            }
        } else {
            let arptype = match ifreq_ioctl(fd.as_raw_fd(), SIOCGIFHWADDR, &self.device, 0) {
                Ok(ifr) => u16::from_ne_bytes(ifr_field(&ifr, 0)),
                Err(ENODEV) => return Err((PCAP_ERROR_NO_SUCH_DEVICE, String::new())),
                Err(e) => return Err((PCAP_ERROR, errmsg(e, "SIOCGIFHWADDR"))),
            };
            let Some((mut linktype, mut dlt_list)) = map_arphrd_to_dlt(arptype, &self.device)
            else {
                return Ok(None);
            };
            let isdn = self.device.starts_with(b"isdn") || self.device.starts_with(b"isdY");
            let cooked =
                linktype == -1 || linktype == DLT_LINUX_SLL || (linktype == DLT_EN10MB && isdn);
            let (mut status, mut warning) = (0, String::new());
            if cooked {
                drop(fd);
                fd = new_socket(AF_PACKET, SOCK_DGRAM)
                    .map_err(|e| (PCAP_ERROR, errmsg(e, "socket")))?;
                dlt_list.clear();
                if linktype == -1 {
                    warning = format!(
                        "arptype {arptype} not supported by libpcap - falling back to cooked socket"
                    );
                    status = PCAP_WARNING;
                }
                linktype = DLT_LINUX_SLL;
            }
            let ifindex =
                iface_get_id(fd.as_raw_fd(), &self.device).map_err(|text| (PCAP_ERROR, text))?;
            iface_bind(fd.as_raw_fd(), ifindex, 0)?;
            Socket {
                fd,
                linktype,
                dlt_list,
                cooked,
                ifindex,
                lo_ifindex,
                status,
                warning,
            }
        };
        let raw = sock.fd.as_raw_fd();
        if !any && promisc {
            let mr = PacketMreq {
                ifindex: sock.ifindex,
                kind: PACKET_MR_PROMISC,
                alen: 0,
                address: [0; 8],
            };
            set_option(raw, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr)
                .map_err(|e| (PCAP_ERROR, errmsg(e, "setsockopt (PACKET_ADD_MEMBERSHIP)")))?;
        }
        match set_option(raw, SOL_PACKET, PACKET_AUXDATA, &1_i32) {
            Ok(()) | Err(ENOPROTOOPT) => {}
            Err(e) => return Err((PCAP_ERROR, errmsg(e, "setsockopt (PACKET_AUXDATA)"))),
        }
        sock.lo_ifindex = lo_ifindex;
        Ok(Some(sock))
    }

    /// The state of an activated capture.
    fn active(&self) -> Option<&Active> {
        self.active.as_ref()
    }

    pub(crate) fn datalink(&self) -> i32 {
        self.active()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.linktype)
    }

    pub(crate) fn snapshot(&self) -> i32 {
        self.active()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.snapshot)
    }

    /// pcap.c, pcap_list_datalinks.
    pub(crate) fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        match self.active() {
            None => Err(statustostr(PCAP_ERROR_NOT_ACTIVATED)),
            Some(a) if a.dlt_list.is_empty() => Ok(vec![a.linktype]),
            Some(a) => Ok(a.dlt_list.clone()),
        }
    }

    /// pcap.c, pcap_set_datalink, with pcap_set_datalink_linux. `name` is
    /// the name of the type for the error.
    pub(crate) fn set_datalink(&mut self, dlt: i32, name: Option<&str>) -> i32 {
        let Some(a) = self.active.as_mut() else {
            return PCAP_ERROR_NOT_ACTIVATED;
        };
        let supported = if a.dlt_list.is_empty() {
            a.linktype == dlt
        } else {
            a.dlt_list.contains(&dlt)
        };
        if dlt < 0 || !supported {
            self.errbuf = match name {
                Some(name) => format!("{name} is not one of the DLTs supported by this device"),
                None => format!("DLT {dlt} is not one of the DLTs supported by this device"),
            };
            return PCAP_ERROR;
        }
        a.linktype = dlt;
        // pcap_set_datalink keeps the offset for DOCSIS on Ethernet.
        if !(a.dlt_list == [DLT_EN10MB, DLT_DOCSIS] && dlt == DLT_DOCSIS) {
            a.vlan_offset = vlan_offset(dlt);
        }
        0
    }

    /// pcap-linux.c, pcap_setfilter_linux. The kernel runs the program
    /// when it can, and `userland` runs it otherwise.
    pub(crate) fn setfilter(
        &mut self,
        program: &[(u16, u8, u8, u32)],
        userland: crate::Userland,
    ) -> Result<(), String> {
        let Some(a) = self.active.as_mut() else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        let fd = a.fd.as_raw_fd();
        let mut in_userland = true;
        let kernel = if program.len() > usize::from(u16::MAX) {
            eprintln!("Warning: Filter too complex for kernel");
            None
        } else if tests_vlan_type(program) {
            None
        } else {
            fix_program(program, a.cooked.then_some(a.linktype))
        };
        if let Some(code) = kernel {
            match set_kernel_filter(fd, &code) {
                Ok(()) => in_userland = false,
                Err(KernelFilter::Fatal(text)) => return Err(text),
                Err(KernelFilter::Failed(ENOMEM)) => eprintln!(
                    "Warning: Couldn't allocate kernel memory for filter: try increasing net.core.optmem_max with sysctl"
                ),
                Err(KernelFilter::Failed(ENOPROTOOPT | EOPNOTSUPP)) => {}
                Err(KernelFilter::Failed(e)) => {
                    eprintln!("Warning: Kernel filter failed: {}", strerror(e));
                }
            }
        }
        if in_userland {
            reset_kernel_filter(fd).map_err(|e| errmsg(e, "can't remove kernel filter"))?;
            a.userland = Some(userland);
        } else {
            a.userland = None;
        }
        Ok(())
    }

    /// pcap-linux.c, pcap_stats_linux.
    pub(crate) fn stats(&self) -> Result<Stats, String> {
        let Some(a) = self.active() else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        let mut stats = a.stats.get();
        if a.promisc {
            let now = linux_if_drops(&self.device);
            // The C code adds the difference as an unsigned int.
            let diff = now.wrapping_sub(a.sysfs_dropped.replace(now)) as u32;
            stats.ifdrop = stats.ifdrop.wrapping_add(diff);
        }
        // The kernel clears its counters when it gives them.
        let mut kstats = TpacketStats::default();
        let read = get_option(a.fd.as_raw_fd(), SOL_PACKET, PACKET_STATISTICS, &mut kstats);
        if let Err(e) = read {
            a.stats.set(stats);
            return Err(errmsg(e, "failed to get statistics from socket"));
        }
        stats.recv = stats.recv.wrapping_add(kstats.packets);
        stats.drop = stats.drop.wrapping_add(kstats.drops);
        a.stats.set(stats);
        Ok(stats)
    }

    /// Makes [`break_loop`] stop the reading of this capture.
    pub(crate) fn break_on_interrupt(&self) {
        if let Some(a) = self.active() {
            interrupt::set(a.event.as_raw_fd());
        }
    }

    /// The next packet that the filter accepts. pcap-linux.c,
    /// pcap_read_linux_mmap_v3 with pcap_wait_for_frames_mmap and
    /// pcap_handle_packet_mmap.
    pub(crate) fn next_packet(&mut self) -> Next<'_> {
        let Some(a) = self.active.as_mut() else {
            return Next::Error(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        loop {
            if interrupt::take(a.event.as_raw_fd()) {
                return Next::Break;
            }
            if let Err(stop) = a.wait(&self.device) {
                return stop;
            }
            match a.receive(self.direction) {
                Ok(Some(header)) => {
                    let start = header.1;
                    let header = header.0;
                    let end = start + header.caplen as usize;
                    let data = a.buf.get(start..end).unwrap_or_default();
                    return Next::Packet(header, data);
                }
                Ok(None) => {}
                Err(text) => return Next::Error(text),
            }
        }
    }
}

impl Drop for Linux {
    fn drop(&mut self) {
        if let Some(a) = &self.active {
            interrupt::clear(a.event.as_raw_fd());
        }
    }
}

impl Active {
    /// pcap-linux.c, pcap_wait_for_frames_mmap: waits until the socket has
    /// a packet. The error is what the reading gives.
    fn wait(&mut self, device: &[u8]) -> Result<(), Next<'static>> {
        loop {
            let mut fds = [
                Pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
                Pollfd {
                    fd: self.event.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            // While the interface is down, libpcap looks at it every
            // millisecond.
            let timeout = if self.netdown { 1 } else { -1 };
            // SAFETY: the array has two entries.
            let ret = unsafe { poll(fds.as_mut_ptr(), 2, timeout) };
            if ret < 0 {
                let e = errno();
                if e == EINTR {
                    if interrupt::take(self.event.as_raw_fd()) {
                        return Err(Next::Break);
                    }
                    continue;
                }
                return Err(Next::Error(errmsg(e, "can't poll on packet socket")));
            }
            if ret > 0 {
                let [sock, event] = fds;
                if sock.revents != 0 {
                    if sock.revents & POLLNVAL != 0 {
                        return Err(Next::Error(
                            "Invalid polling request on packet socket".into(),
                        ));
                    }
                    if sock.revents & (POLLHUP | POLLRDHUP) != 0 {
                        return Err(Next::Error("Hangup on packet socket".into()));
                    }
                    if sock.revents & POLLERR != 0 {
                        let mut err: c_int = 0;
                        if let Err(e) =
                            get_option(self.fd.as_raw_fd(), SOL_SOCKET, SO_ERROR, &mut err)
                        {
                            return Err(Next::Error(errmsg(
                                e,
                                "can't get SO_ERROR on packet socket",
                            )));
                        }
                        if err == ENETDOWN {
                            self.netdown = true;
                        } else if err == 0 {
                            return Err(Next::Error(
                                "Error condition on packet socket: Reported error was 0".into(),
                            ));
                        } else {
                            return Err(Next::Error(errmsg(
                                err,
                                "Error condition on packet socket",
                            )));
                        }
                    }
                    if sock.revents & POLLIN != 0 {
                        return Ok(());
                    }
                }
                if event.revents & POLLIN != 0 {
                    let mut value = [0u8; 8];
                    // SAFETY: the buffer has 8 bytes.
                    let n = unsafe { read(self.event.as_raw_fd(), value.as_mut_ptr().cast(), 8) };
                    if n < 0 && errno() != EAGAIN {
                        return Err(Next::Error(errmsg(errno(), "Error reading from event FD")));
                    }
                    if n >= 0 && n != 8 {
                        return Err(Next::Error(format!(
                            "Short read from event FD: expected 8, got {n}"
                        )));
                    }
                    if interrupt::take(self.event.as_raw_fd()) {
                        return Err(Next::Break);
                    }
                }
            }
            if self.netdown {
                match ifreq_ioctl(self.fd.as_raw_fd(), SIOCGIFFLAGS, device, 0) {
                    Ok(ifr) => {
                        if u16::from_ne_bytes(ifr_field(&ifr, 0)) & IFF_UP != 0 {
                            self.netdown = false;
                        }
                    }
                    Err(ENXIO | ENODEV) => {
                        return Err(Next::Error("The interface disappeared".into()));
                    }
                    Err(e) => {
                        let name = String::from_utf8_lossy(device);
                        return Err(Next::Error(errmsg(e, &format!("{name}: Can't get flags"))));
                    }
                }
            }
        }
    }

    /// Reads one packet and builds it as pcap_handle_packet_mmap does.
    /// Gives its header and where it starts in the buffer, or None for a
    /// packet that is dropped or for an empty socket.
    fn receive(&mut self, direction: i32) -> Result<Option<(Header, usize)>, String> {
        let mut sll = SockaddrLl::default();
        let mut control = Control([0; 128]);
        let payload = self.buf.get_mut(HEADROOM..).unwrap_or_default();
        let mut iov = Iovec {
            base: payload.as_mut_ptr().cast(),
            len: payload.len(),
        };
        let mut msg = Msghdr {
            name: ptr::from_mut(&mut sll).cast(),
            namelen: u32::try_from(size_of::<SockaddrLl>()).unwrap_or_default(),
            iov: &mut iov,
            iovlen: 1,
            control: control.0.as_mut_ptr().cast(),
            controllen: control.0.len(),
            flags: 0,
        };
        // SAFETY: the message points to the address, the buffer and the
        // control buffer with their sizes, which outlive the call.
        let n = unsafe { recvmsg(self.fd.as_raw_fd(), &mut msg, MSG_TRUNC | MSG_DONTWAIT) };
        if n < 0 {
            return match errno() {
                EAGAIN | EINTR => Ok(None),
                ENETDOWN => {
                    self.netdown = true;
                    Ok(None)
                }
                e => Err(errmsg(e, "recvfrom")),
            };
        }
        let received = usize::try_from(n).unwrap_or_default();
        let tp_snaplen = received.min(self.buf.len() - HEADROOM);
        let aux = parse_control(control.0.get(..msg.controllen).unwrap_or_default());
        // Without the auxiliary data, which the kernel always gives, the
        // packet keeps the length that recvmsg gives.
        let tp_len = aux.map_or(received, |a| a.len as usize);
        let packet = Packet { aux, tp_snaplen };
        if !check_direction(&sll, self.lo_ifindex, direction) {
            return Ok(None);
        }
        build_cooked(&mut self.buf, self.cooked.then_some(self.linktype), &sll);
        let (start, caplen, len) = self.finish(&packet, tp_len);
        if let Some(filter) = &self.userland {
            // pcap_handle_packet_mmap runs the program before it puts the
            // VLAN tag back, and the program of libpcap reads the tag from
            // the auxiliary data. The port's compiler reads the tag in the
            // packet, as for a file, so the program sees the whole packet.
            let data = self
                .buf
                .get(start..start + caplen as usize)
                .unwrap_or_default();
            if !filter(data, len) {
                return Ok(None);
            }
        }
        let (sec, nsec) = packet_time(&control.0, msg.controllen);
        let header = Header {
            sec,
            frac: if self.nano { nsec } else { nsec / 1000 },
            caplen,
            len,
        };
        Ok(Some((header, start)))
    }

    /// The length of the cooked header of the capture.
    fn cooked_len(&self) -> usize {
        match (self.cooked, self.linktype) {
            (false, _) => 0,
            (true, DLT_LINUX_SLL2) => SLL2_HDR_LEN,
            (true, _) => SLL_HDR_LEN,
        }
    }

    /// Puts a VLAN tag back and limits the length to the snapshot. Gives
    /// where the packet starts, its captured length and its length.
    fn finish(&mut self, packet: &Packet, tp_len: usize) -> (usize, u32, u32) {
        let hdr = self.cooked_len();
        let mut start = HEADROOM - hdr;
        let mut caplen = packet.tp_snaplen + hdr;
        let mut len = tp_len + hdr;
        if let (Some(aux), Some(offset)) = (packet.aux, self.vlan_offset)
            && (aux.vlan_tci != 0 || aux.status & TP_STATUS_VLAN_VALID != 0)
            && packet.tp_snaplen >= offset
        {
            start -= VLAN_TAG_LEN;
            self.buf
                .copy_within(start + VLAN_TAG_LEN..start + VLAN_TAG_LEN + offset, start);
            let tpid = if aux.vlan_tpid != 0 || aux.status & TP_STATUS_VLAN_TPID_VALID != 0 {
                aux.vlan_tpid
            } else {
                ETH_P_8021Q
            };
            let [t0, t1] = tpid.to_be_bytes();
            let [c0, c1] = aux.vlan_tci.to_be_bytes();
            if let Some(tag) = self
                .buf
                .get_mut(start + offset..start + offset + VLAN_TAG_LEN)
            {
                tag.copy_from_slice(&[t0, t1, c0, c1]);
            }
            caplen += VLAN_TAG_LEN;
            len += VLAN_TAG_LEN;
        }
        let snapshot = usize::try_from(self.snapshot).unwrap_or_default();
        caplen = caplen.min(snapshot);
        (
            start,
            u32::try_from(caplen).unwrap_or(u32::MAX),
            u32::try_from(len).unwrap_or(u32::MAX),
        )
    }
}

/// A received packet before its header is built.
struct Packet {
    aux: Option<Auxdata>,
    tp_snaplen: usize,
}

/// linux/if_packet.h, struct tpacket_auxdata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Auxdata {
    status: u32,
    len: u32,
    vlan_tci: u16,
    vlan_tpid: u16,
}

/// The control messages of a packet: the auxiliary data of PACKET_AUXDATA
/// and the time of SO_TIMESTAMPNS. struct cmsghdr has a 64-bit length and
/// two ints, and each message starts at a multiple of 8.
fn control_messages(control: &[u8]) -> impl Iterator<Item = (i32, i32, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let head = control.get(at..at + 16)?;
        let len = usize::try_from(u64::from_ne_bytes(head.get(..8)?.try_into().ok()?)).ok()?;
        let level = i32::from_ne_bytes(head.get(8..12)?.try_into().ok()?);
        let kind = i32::from_ne_bytes(head.get(12..16)?.try_into().ok()?);
        let data = control.get(at + 16..at + len.max(16))?;
        at += len.checked_add(7)? & !7;
        if len < 16 {
            return None;
        }
        Some((level, kind, data))
    })
}

/// The auxiliary data of a packet.
fn parse_control(control: &[u8]) -> Option<Auxdata> {
    control_messages(control)
        .find(|&(level, kind, _)| level == SOL_PACKET && kind == PACKET_AUXDATA)
        .and_then(|(_, _, data)| {
            let u32_at = |i: usize| Some(u32::from_ne_bytes(data.get(i..i + 4)?.try_into().ok()?));
            let u16_at = |i: usize| Some(u16::from_ne_bytes(data.get(i..i + 2)?.try_into().ok()?));
            Some(Auxdata {
                status: u32_at(0)?,
                len: u32_at(4)?,
                vlan_tci: u16_at(16)?,
                vlan_tpid: u16_at(18)?,
            })
        })
}

/// The time of a packet in seconds and nanoseconds, from SO_TIMESTAMPNS,
/// or the time of the system if the kernel gave none.
fn packet_time(control: &[u8], len: usize) -> (i64, i64) {
    let found = control_messages(control.get(..len).unwrap_or_default())
        .find(|&(level, kind, _)| level == SOL_SOCKET && kind == SO_TIMESTAMPNS)
        .and_then(|(_, _, data)| {
            let sec = i64::from_ne_bytes(data.get(..8)?.try_into().ok()?);
            let nsec = i64::from_ne_bytes(data.get(8..16)?.try_into().ok()?);
            Some((sec, nsec))
        });
    found.unwrap_or_else(|| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (
            i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
            i64::from(now.subsec_nanos()),
        )
    })
}

/// Writes the cooked header of SLL or SLL2 just before the packet, as
/// pcap_handle_packet_mmap does. `cooked` is the link-layer type of a
/// cooked capture.
fn build_cooked(buf: &mut [u8], cooked: Option<i32>, sll: &SockaddrLl) {
    match cooked {
        Some(DLT_LINUX_SLL2) => {
            if let Some(h) = buf.get_mut(HEADROOM - SLL2_HDR_LEN..HEADROOM) {
                h[..2].copy_from_slice(&sll.protocol.to_ne_bytes());
                h[2..4].fill(0);
                h[4..8].copy_from_slice(&sll.ifindex.to_be_bytes());
                h[8..10].copy_from_slice(&sll.hatype.to_be_bytes());
                h[10] = sll.pkttype;
                h[11] = sll.halen;
                h[12..20].copy_from_slice(&sll.addr);
            }
        }
        Some(_) => {
            if let Some(h) = buf.get_mut(HEADROOM - SLL_HDR_LEN..HEADROOM) {
                h[..2].copy_from_slice(&u16::from(sll.pkttype).to_be_bytes());
                h[2..4].copy_from_slice(&sll.hatype.to_be_bytes());
                h[4..6].copy_from_slice(&u16::from(sll.halen).to_be_bytes());
                h[6..14].copy_from_slice(&sll.addr);
                h[14..16].copy_from_slice(&sll.protocol.to_ne_bytes());
            }
        }
        None => {}
    }
}

/// pcap-linux.c, linux_check_direction: whether a packet goes to the
/// reader. Outgoing packets of the loopback interface also come in, so only
/// their incoming copy is kept.
fn check_direction(sll: &SockaddrLl, lo_ifindex: i32, direction: i32) -> bool {
    // pcap/pcap.h, pcap_direction_t.
    const PCAP_D_IN: i32 = 1;
    const PCAP_D_OUT: i32 = 2;
    if sll.pkttype == PACKET_OUTGOING {
        !(sll.ifindex == lo_ifindex
            || (sll.hatype == ARPHRD_CAN && direction != PCAP_D_OUT)
            || direction == PCAP_D_IN)
    } else {
        direction != PCAP_D_OUT
    }
}

/// Whether the program compares a value with a type of VLAN tag. The kernel
/// keeps the tag of a received packet outside the packet, and the reader
/// puts it back, so only the reader can run such a program. libpcap
/// compiles `vlan` for a capture with the ancillary loads of the tag
/// instead, gencode.c, gen_vlan_bpf_extensions, which the port's compiler
/// does not do.
fn tests_vlan_type(program: &[(u16, u8, u8, u32)]) -> bool {
    // pcap/bpf.h, BPF_JMP. ethertype.h, ETHERTYPE_8021Q, ETHERTYPE_8021AD
    // and ETHERTYPE_8021QINQ.
    const BPF_JMP: u16 = 0x05;
    program
        .iter()
        .any(|&(code, _, _, k)| code & 0x07 == BPF_JMP && matches!(k, 0x8100 | 0x88a8 | 0x9100))
}

/// pcap-linux.c, fix_program with fix_offset: the program for the kernel,
/// or None when only the reader can run it. The kernel runs it on the
/// packet without the cooked header, so its loads move to the packet or to
/// the ancillary data. `cooked` is the link-layer type of a cooked capture.
fn fix_program(program: &[(u16, u8, u8, u32)], cooked: Option<i32>) -> Option<Vec<SockFilter>> {
    // pcap/bpf.h, the classes and the modes of the loads.
    const BPF_LD: u16 = 0x00;
    const BPF_LDX: u16 = 0x01;
    const BPF_ABS: u16 = 0x20;
    const BPF_IND: u16 = 0x40;
    const BPF_MSH: u16 = 0xa0;
    let mut code = Vec::with_capacity(program.len());
    for &(op, jt, jf, mut k) in program {
        let class = op & 0x07;
        let mode = op & 0xe0;
        if let Some(linktype) = cooked
            && matches!(class, BPF_LD | BPF_LDX)
            && matches!(mode, BPF_ABS | BPF_IND | BPF_MSH)
            && k < SKF_AD_OFF
        {
            let (hdr, fixed): (u32, &[(u32, u32)]) = if linktype == DLT_LINUX_SLL2 {
                (
                    20,
                    &[
                        (0, SKF_AD_PROTOCOL),
                        (4, SKF_AD_IFINDEX),
                        (10, SKF_AD_PKTTYPE),
                    ],
                )
            } else {
                (16, &[(0, SKF_AD_PKTTYPE), (14, SKF_AD_PROTOCOL)])
            };
            if k >= hdr {
                k -= hdr;
            } else if let Some(&(_, ad)) = fixed.iter().find(|&&(at, _)| at == k) {
                k = SKF_AD_OFF + ad;
            } else if i32::try_from(k).is_ok_and(|k| k > 0) {
                return None;
            }
        }
        code.push(SockFilter {
            code: op,
            jt,
            jf,
            k,
        });
    }
    Some(code)
}

/// How [`set_kernel_filter`] fails.
enum KernelFilter {
    /// The kernel refused the program, with errno.
    Failed(i32),
    /// The text of an error that stops the capture.
    Fatal(String),
}

/// pcap-linux.c, set_kernel_filter. A filter that rejects everything goes
/// in first, the packets queued before it are read away, and then the
/// program goes in, so no packet that the program rejects comes through.
/// libpcap keeps the packets of its ring and filters them itself.
fn set_kernel_filter(fd: RawFd, code: &[SockFilter]) -> Result<(), KernelFilter> {
    let total = [SockFilter {
        code: 0x06, // BPF_RET | BPF_K
        jt: 0,
        jf: 0,
        k: 0,
    }];
    let attach = |code: &[SockFilter]| {
        let fprog = SockFprog {
            len: u16::try_from(code.len()).unwrap_or(u16::MAX),
            filter: code.as_ptr(),
        };
        set_option(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog)
    };
    let total_on = attach(&total).is_ok();
    if total_on {
        let mut drain = [0u8; 1];
        loop {
            // SAFETY: the buffer has 1 byte.
            let n = unsafe { recv(fd, drain.as_mut_ptr().cast(), 1, MSG_TRUNC | MSG_DONTWAIT) };
            if n < 0 {
                break;
            }
        }
        let e = errno();
        if e != EAGAIN {
            let _ = reset_kernel_filter(fd);
            return Err(KernelFilter::Fatal(errmsg(
                e,
                "recv failed when changing filter",
            )));
        }
    }
    match attach(code) {
        Ok(()) => Ok(()),
        Err(e) if total_on => match reset_kernel_filter(fd) {
            Ok(()) => Err(KernelFilter::Failed(e)),
            Err(reset) => Err(KernelFilter::Fatal(errmsg(
                reset,
                "can't remove kernel total filter",
            ))),
        },
        Err(e) => Err(KernelFilter::Failed(e)),
    }
}

/// pcap-linux.c, reset_kernel_filter. A socket without a filter is fine.
fn reset_kernel_filter(fd: RawFd) -> Result<(), i32> {
    match set_option(fd, SOL_SOCKET, SO_DETACH_FILTER, &0_i32) {
        Ok(()) | Err(ENOENT | ENONET) => Ok(()),
        Err(e) => Err(e),
    }
}

/// pcap_breakloop for the capture of [`Linux::break_on_interrupt`]: it sets
/// a flag and wakes the poll through the event descriptor, as
/// pcap_breakloop_linux does. A signal handler may call it, so it takes no
/// lock, as the module for libpcap does.
pub(crate) fn break_loop() {
    interrupt::break_loop();
}

mod interrupt {
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    static TARGET: AtomicI32 = AtomicI32::new(-1);
    static BREAK: AtomicBool = AtomicBool::new(false);
    static BUSY: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn set(event: RawFd) {
        BREAK.store(false, Ordering::SeqCst);
        TARGET.store(event, Ordering::SeqCst);
    }

    pub(super) fn clear(event: RawFd) {
        let _ = TARGET.compare_exchange(event, -1, Ordering::SeqCst, Ordering::SeqCst);
        while BUSY.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
    }

    /// Whether the capture of this event descriptor is to stop. The flag
    /// is cleared, as the reading of libpcap clears break_loop.
    pub(super) fn take(event: RawFd) -> bool {
        TARGET.load(Ordering::SeqCst) == event && BREAK.swap(false, Ordering::SeqCst)
    }

    pub(super) fn break_loop() {
        BUSY.fetch_add(1, Ordering::SeqCst);
        let event = TARGET.load(Ordering::SeqCst);
        if event >= 0 {
            BREAK.store(true, Ordering::SeqCst);
            let one = 1u64.to_ne_bytes();
            // SAFETY: the descriptor stays open while this handler is
            // counted as busy, the buffer has 8 bytes, and write may be
            // called from a signal handler.
            let _ = unsafe { super::write(event, one.as_ptr().cast(), 8) };
        }
        BUSY.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_structures_have_the_layout_of_linux() {
        assert_eq!(size_of::<SockaddrLl>(), 20);
        assert_eq!(size_of::<Ifreq>(), 40);
        assert_eq!(size_of::<PacketMreq>(), 16);
        assert_eq!(size_of::<SockFilter>(), 8);
        assert_eq!(size_of::<SockFprog>(), 16);
        assert_eq!(size_of::<Msghdr>(), 56);
        assert_eq!(size_of::<Pollfd>(), 8);
    }

    /// The texts of pcap_statustostr, read from pcap.c.
    #[test]
    fn statuses_have_the_texts_of_libpcap() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../upstream-libpcap/pcap.c");
        let Ok(source) = std::fs::read_to_string(path) else {
            return;
        };
        for status in -13..=3 {
            let text = statustostr(status);
            assert!(source.contains(&format!("\"{text}\"")), "{status}: {text}");
        }
        assert_eq!(statustostr(-99), "Unknown error: -99");
        assert_eq!(statustostr(7), "Unknown warning: 7");
    }

    fn sll(pkttype: u8, ifindex: i32, hatype: u16) -> SockaddrLl {
        SockaddrLl {
            family: 17,
            protocol: 0x0800_u16.to_be(),
            ifindex,
            hatype,
            pkttype,
            halen: 6,
            addr: [1, 2, 3, 4, 5, 6, 0, 0],
        }
    }

    /// pcap/sll.h, the layouts of struct sll_header and struct sll2_header.
    #[test]
    fn cooked_headers_have_the_layout_of_libpcap() {
        let mut buf = vec![0; HEADROOM + 4];
        build_cooked(&mut buf, Some(DLT_LINUX_SLL), &sll(4, 7, 1));
        assert_eq!(
            buf[HEADROOM - 16..HEADROOM],
            [0, 4, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0, 0x08, 0]
        );
        build_cooked(&mut buf, Some(DLT_LINUX_SLL2), &sll(0, 0x0102_0304, 772));
        assert_eq!(
            buf[HEADROOM - 20..HEADROOM],
            [
                0x08, 0, 0, 0, 1, 2, 3, 4, 3, 4, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0
            ]
        );
    }

    #[test]
    fn outgoing_packets_of_loopback_are_dropped() {
        assert!(!check_direction(&sll(PACKET_OUTGOING, 1, 772), 1, 0));
        assert!(check_direction(&sll(PACKET_OUTGOING, 2, 1), 1, 0));
        assert!(!check_direction(&sll(PACKET_OUTGOING, 2, 1), 1, 1));
        assert!(check_direction(&sll(0, 1, 772), 1, 0));
        assert!(!check_direction(&sll(0, 2, 1), 1, 2));
        assert!(!check_direction(&sll(PACKET_OUTGOING, 2, ARPHRD_CAN), 1, 0));
        assert!(check_direction(&sll(PACKET_OUTGOING, 2, ARPHRD_CAN), 1, 2));
    }

    /// fix_offset of pcap-linux.c on the loads of `ip` and `port 53`.
    #[test]
    fn cooked_loads_move_to_the_packet() {
        // ldh [14], jeq #0x800, ldb [23], ret
        let program = [
            (0x28, 0, 0, 14),
            (0x15, 0, 1, 0x800),
            (0x30, 0, 0, 23),
            (0x06, 0, 0, 1),
        ];
        let fixed = fix_program(&program, Some(DLT_LINUX_SLL)).unwrap();
        assert_eq!(fixed[0].k, SKF_AD_OFF + SKF_AD_PROTOCOL);
        assert_eq!(fixed[1].k, 0x800);
        assert_eq!(fixed[2].k, 7);
        assert_eq!(fixed[3].k, 1);
        let fixed = fix_program(&[(0x28, 0, 0, 0), (0x20, 0, 0, 4)], Some(DLT_LINUX_SLL2)).unwrap();
        assert_eq!(fixed[0].k, SKF_AD_OFF + SKF_AD_PROTOCOL);
        assert_eq!(fixed[1].k, SKF_AD_OFF + SKF_AD_IFINDEX);
        // The address in the cooked header has no ancillary load.
        assert!(fix_program(&[(0x20, 0, 0, 6)], Some(DLT_LINUX_SLL)).is_none());
        // Without a cooked header nothing moves.
        assert_eq!(fix_program(&program, None).unwrap()[0].k, 14);
    }

    #[test]
    fn vlan_types_keep_the_program_out_of_the_kernel() {
        // `vlan` on Ethernet: ldh [12], jeq #0x8100, jeq #0x88a8, jeq #0x9100.
        let vlan = [
            (0x28, 0, 0, 12),
            (0x15, 2, 0, 0x8100),
            (0x15, 1, 0, 0x88a8),
            (0x15, 0, 1, 0x9100),
            (0x06, 0, 0, 262_144),
            (0x06, 0, 0, 0),
        ];
        assert!(tests_vlan_type(&vlan));
        assert!(tests_vlan_type(&vlan[3..]));
        // `ip` compares with 0x800, and a load of 0x8100 compares nothing.
        assert!(!tests_vlan_type(&[(0x28, 0, 0, 12), (0x15, 0, 1, 0x800)]));
        assert!(!tests_vlan_type(&[(0x00, 0, 0, 0x8100)]));
    }

    #[test]
    fn hardware_types_map_as_in_libpcap() {
        assert_eq!(
            map_arphrd_to_dlt(ARPHRD_LOOPBACK, b"lo"),
            Some((DLT_EN10MB, vec![]))
        );
        assert_eq!(
            map_arphrd_to_dlt(ARPHRD_NONE, b"wg0"),
            Some((DLT_RAW, vec![]))
        );
        assert_eq!(
            map_arphrd_to_dlt(ARPHRD_PPP, b"ppp0"),
            Some((DLT_LINUX_SLL, vec![]))
        );
        assert_eq!(
            map_arphrd_to_dlt(ARPHRD_ETHER, b"cdma_rmnet0"),
            Some((DLT_RAW, vec![]))
        );
        assert_eq!(map_arphrd_to_dlt(803, b"mon0"), None);
        assert_eq!(map_arphrd_to_dlt(519, b"rmnet0"), Some((-1, vec![])));
    }

    /// The `case ARPHRD_*` labels of map_arphrd_to_dlt are those of the
    /// two lists of this module.
    #[test]
    fn the_hardware_types_are_those_of_libpcap() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../upstream-libpcap/pcap-linux.c"
        );
        let Ok(source) = std::fs::read_to_string(path) else {
            return;
        };
        let start = source.find("map_arphrd_to_dlt(pcap_t *handle").unwrap();
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let labels = body.matches("case ARPHRD_").count();
        // ETHER, METRICOM, LOOPBACK, PPP and the ten raw types are here.
        assert_eq!(labels, ARPHRD_OF_LIBPCAP.len() + 14);
    }

    #[test]
    fn a_vlan_tag_goes_back_into_the_packet() {
        let (fd, event) = (
            new_socket(AF_INET, SOCK_DGRAM),
            new_socket(AF_INET, SOCK_DGRAM),
        );
        let (Ok(fd), Ok(event)) = (fd, event) else {
            return;
        };
        let mut a = Active {
            fd,
            event,
            linktype: DLT_EN10MB,
            dlt_list: Vec::new(),
            cooked: false,
            snapshot: 100,
            nano: false,
            vlan_offset: Some(12),
            lo_ifindex: 1,
            promisc: false,
            sysfs_dropped: Cell::new(0),
            stats: Cell::default(),
            netdown: false,
            userland: None,
            buf: vec![0; HEADROOM + 100],
        };
        let frame: Vec<u8> = (1..=16).collect();
        a.buf[HEADROOM..HEADROOM + 16].copy_from_slice(&frame);
        let aux = Auxdata {
            status: TP_STATUS_VLAN_VALID,
            len: 16,
            vlan_tci: 0x0123,
            vlan_tpid: 0,
        };
        let packet = Packet {
            aux: Some(aux),
            tp_snaplen: 16,
        };
        let (start, caplen, len) = a.finish(&packet, 16);
        assert_eq!((caplen, len), (20, 20));
        assert_eq!(
            a.buf[start..start + 20],
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x81, 0, 0x01, 0x23, 13, 14, 15, 16
            ]
        );
    }

    #[test]
    fn control_messages_give_the_auxiliary_data_and_the_time() {
        let mut control = Vec::new();
        let mut push = |level: i32, kind: i32, data: &[u8]| {
            control.extend_from_slice(&(16 + data.len() as u64).to_ne_bytes());
            control.extend_from_slice(&level.to_ne_bytes());
            control.extend_from_slice(&kind.to_ne_bytes());
            control.extend_from_slice(data);
            while control.len() % 8 != 0 {
                control.push(0);
            }
        };
        let mut aux = Vec::new();
        for v in [0x10_u32, 60, 60] {
            aux.extend_from_slice(&v.to_ne_bytes());
        }
        for v in [14_u16, 14, 5, 0x88a8] {
            aux.extend_from_slice(&v.to_ne_bytes());
        }
        push(SOL_PACKET, PACKET_AUXDATA, &aux);
        let mut time = 1_700_000_000_i64.to_ne_bytes().to_vec();
        time.extend_from_slice(&123_456_789_i64.to_ne_bytes());
        push(SOL_SOCKET, SO_TIMESTAMPNS, &time);
        let parsed = parse_control(&control).unwrap();
        assert_eq!(
            parsed,
            Auxdata {
                status: 0x10,
                len: 60,
                vlan_tci: 5,
                vlan_tpid: 0x88a8
            }
        );
        assert_eq!(
            packet_time(&control, control.len()),
            (1_700_000_000, 123_456_789)
        );
        // A length below the header ends the walk.
        assert!(parse_control(&[1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 8, 0, 0, 0]).is_none());
    }
}
