/*
 *  pcap-linux.c: Packet capture interface to the Linux kernel
 *
 *  Copyright (c) 2000 Torsten Landschoff <torsten@debian.org>
 *		       Sebastian Krahmer  <krahmer@cs.uni-potsdam.de>
 *
 *  License: BSD
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions
 *  are met:
 *
 *  1. Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *  2. Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *  3. The names of the authors may not be used to endorse or promote
 *     products derived from this software without specific prior
 *     written permission.
 *
 *  THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
 *  IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
 *  WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
 *
 *  Modifications:     Added PACKET_MMAP support
 *                     Paolo Abeni <paolo.abeni@email.it>
 *                     Added TPACKET_V3 support
 *                     Gabor Tatarka <gabor.tatarka@ericsson.com>
 *
 *                     based on previous works of:
 *                     Simon Patarin <patarin@cs.unibo.it>
 *                     Phil Wood <cpw@lanl.gov>
 *
 * Monitor-mode support for mac80211 includes code taken from the iw
 * command; the copyright notice for that code is
 *
 * Copyright (c) 2007, 2008	Johannes Berg
 * Copyright (c) 2007		Andy Lutomirski
 * Copyright (c) 2007		Mike Kershaw
 * Copyright (c) 2008		Gábor Stefanik
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) 1993, 1994, 1995, 1996, 1997, 1998
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by the Computer Systems
 *	Engineering Group at Lawrence Berkeley Laboratory.
 * 4. Neither the name of the University nor of the Laboratory may be used
 *    to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

//! Capture on Linux through a packet socket of the kernel, without libpcap.
//! It follows pcap-linux.c of libpcap 1.11.1, which tcpdump links on Linux,
//! so the link-layer types, the cooked headers, the errors and the counters
//! are those of libpcap. The packets come through the ring of [`crate::ring`],
//! which has the blocks and the timeouts of the ring of libpcap.
//!
//! Monitor mode of wireless interfaces goes through nl80211 with the
//! socket of [`crate::libnl`], as libpcap built with libnl does.

use std::cell::Cell;
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::capture::Own;
use crate::libnl;
use crate::ring::{
    Frame, HWTSTAMP_FILTER_ALL, PCAP_TSTAMP_ADAPTER, PCAP_TSTAMP_ADAPTER_UNSYNCED,
    PCAP_TSTAMP_HOST, PCAP_WARNING_TSTAMP_TYPE_NOTSUP, Request, Ring, SIOCETHTOOL,
    SOF_TIMESTAMPING_RAW_HARDWARE, SOF_TIMESTAMPING_SOFTWARE, SOF_TIMESTAMPING_SYS_HARDWARE,
    ifreq_data,
};
use crate::{
    Header, Next, PCAP_ERROR, PCAP_ERROR_CAPTURE_NOTSUP, PCAP_ERROR_NO_SUCH_DEVICE,
    PCAP_ERROR_PERM_DENIED, PCAP_WARNING, PCAP_WARNING_PROMISC_NOTSUP, PacketInfo, Stats,
};

// pcap/pcap.h, the statuses that only this module gives.
pub(crate) const PCAP_ERROR_NOT_ACTIVATED: i32 = -3;
pub(crate) const PCAP_ERROR_ACTIVATED: i32 = -4;
const PCAP_ERROR_IFACE_NOT_UP: i32 = -9;
const PCAP_ERROR_RFMON_NOTSUP: i32 = -6;

// pcap/dlt.h, the link-layer types of Linux.
pub(crate) const DLT_EN10MB: i32 = 1;
const DLT_EN3MB: i32 = 2;
const DLT_PRONET: i32 = 4;
const DLT_CHAOS: i32 = 5;
const DLT_IEEE802: i32 = 6;
const DLT_FDDI: i32 = 10;
const DLT_RAW: i32 = 12;
const DLT_C_HDLC: i32 = 104;
const DLT_IEEE802_11: i32 = 105;
const DLT_FRELAY: i32 = 107;
const DLT_LINUX_SLL: i32 = 113;
const DLT_LTALK: i32 = 114;
const DLT_PRISM_HEADER: i32 = 119;
const DLT_IP_OVER_FC: i32 = 122;
const DLT_IEEE802_11_RADIO: i32 = 127;
const DLT_ARCNET_LINUX: i32 = 129;
const DLT_DOCSIS: i32 = 143;
const DLT_LINUX_IRDA: i32 = 144;
const DLT_LINUX_LAPD: i32 = 177;
const DLT_AX25_KISS: i32 = 202;
const DLT_FC_2: i32 = 224;
const DLT_FC_2_WITH_FRAME_DELIMS: i32 = 225;
const DLT_CAN_SOCKETCAN: i32 = 227;
const DLT_IEEE802_15_4_NOFCS: i32 = 230;
const DLT_NETLINK: i32 = 253;
const DLT_VSOCK: i32 = 271;
const DLT_LINUX_SLL2: i32 = 276;
const DLT_DSA_TAG_BRCM: i32 = 281;
const DLT_DSA_TAG_BRCM_PREPEND: i32 = 282;
const DLT_DSA_TAG_DSA: i32 = 284;
const DLT_DSA_TAG_EDSA: i32 = 285;
const DLT_DEBUG_ONLY: i32 = 303;

// pcap/sll.h and pcap/can_socketcan.h, the kinds of CAN frames and their
// flags.
const LINUX_SLL_P_CAN: u16 = 0x000c;
const LINUX_SLL_P_CANFD: u16 = 0x000d;
const LINUX_SLL_P_CANXL: u16 = 0x000e;
const CANFD_FDF: u8 = 0x04;
const CANXL_XLF: u8 = 0x80;

/// pcap/sll.h, the lengths of the cooked headers.
const SLL_HDR_LEN: usize = 16;
pub(crate) const SLL2_HDR_LEN: usize = 20;
/// pcap-linux.c, the length of a VLAN tag put back into a packet.
pub(crate) const VLAN_TAG_LEN: usize = 4;
/// The room before the packet for the cooked header and a VLAN tag.
pub(crate) const HEADROOM: usize = SLL2_HDR_LEN + VLAN_TAG_LEN;
/// pcap-int.h, MAXIMUM_SNAPLEN.
pub(crate) const MAXIMUM_SNAPLEN: i32 = 262_144;

// linux/socket.h, linux/if_packet.h, linux/if_ether.h and asm-generic,
// the same on x86_64 and aarch64.
pub(crate) const AF_INET: c_int = 2;
const AF_PACKET: c_int = 17;
pub(crate) const SOCK_DGRAM: c_int = 2;
pub(crate) const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2_000_000;
pub(crate) const SOL_SOCKET: c_int = 1;
pub(crate) const SOL_PACKET: c_int = 263;
const SO_ERROR: c_int = 4;
const SO_ATTACH_FILTER: c_int = 26;
const SO_DETACH_FILTER: c_int = 27;
const SO_TIMESTAMPNS: c_int = 35;
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_MR_PROMISC: u16 = 1;
const PACKET_STATISTICS: c_int = 6;
const PACKET_AUXDATA: c_int = 8;
const PACKET_OUTGOING: u8 = 4;
const ETH_P_ALL: u16 = 0x0003;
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
const IFF_RUNNING: u16 = 0x40;
pub(crate) const IFNAMSIZ: usize = 16;

// linux/sockios.h.
const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCSIFFLAGS: c_ulong = 0x8914;
const SIOCGIFADDR: c_ulong = 0x8915;
const SIOCGIFNETMASK: c_ulong = 0x891b;
const SIOCGIFHWADDR: c_ulong = 0x8927;
const SIOCGIFINDEX: c_ulong = 0x8933;

// linux/nl80211.h.
const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_NEW_INTERFACE: u8 = 7;
const NL80211_CMD_DEL_INTERFACE: u8 = 8;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_IFTYPE_MONITOR: u32 = 6;

// asm-generic/errno.h.
pub(crate) const EPERM: i32 = 1;
const ENOENT: i32 = 2;
pub(crate) const EINTR: i32 = 4;
const ENXIO: i32 = 6;
pub(crate) const EAGAIN: i32 = 11;
pub(crate) const ENOMEM: i32 = 12;
const EACCES: i32 = 13;
pub(crate) const ENODEV: i32 = 19;
pub(crate) const EINVAL: i32 = 22;
const ENONET: i32 = 64;
pub(crate) const ENOPROTOOPT: i32 = 92;
pub(crate) const EOPNOTSUPP: i32 = 95;
pub(crate) const EAFNOSUPPORT: i32 = 97;
const EADDRNOTAVAIL: i32 = 99;
const ENETDOWN: i32 = 100;

// linux/filter.h, the loads of ancillary data.
const SKF_AD_OFF: u32 = 0xffff_f000;
const SKF_AD_PROTOCOL: u32 = 0;
const SKF_AD_PKTTYPE: u32 = 4;
const SKF_AD_IFINDEX: u32 = 8;

// linux/if_arp.h, the hardware types of map_arphrd_to_dlt.
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_EETHER: u16 = 2;
const ARPHRD_AX25: u16 = 3;
const ARPHRD_PRONET: u16 = 4;
const ARPHRD_CHAOS: u16 = 5;
const ARPHRD_IEEE802: u16 = 6;
const ARPHRD_ARCNET: u16 = 7;
const ARPHRD_DLCI: u16 = 15;
const ARPHRD_ATM: u16 = 19;
const ARPHRD_METRICOM: u16 = 23;
const ARPHRD_SLIP: u16 = 256;
const ARPHRD_CSLIP: u16 = 257;
const ARPHRD_SLIP6: u16 = 258;
const ARPHRD_CSLIP6: u16 = 259;
const ARPHRD_ADAPT: u16 = 264;
const ARPHRD_CAN: u16 = 280;
const ARPHRD_PPP: u16 = 512;
const ARPHRD_CISCO: u16 = 513;
const ARPHRD_RAWHDLC: u16 = 518;
const ARPHRD_TUNNEL: u16 = 768;
const ARPHRD_FRAD: u16 = 770;
pub(crate) const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_LOCALTLK: u16 = 773;
const ARPHRD_FDDI: u16 = 774;
const ARPHRD_SIT: u16 = 776;
const ARPHRD_IRDA: u16 = 783;
const ARPHRD_FCPP: u16 = 784;
const ARPHRD_FCAL: u16 = 785;
const ARPHRD_FCPL: u16 = 786;
const ARPHRD_FCFABRIC: u16 = 787;
const ARPHRD_IEEE802_TR: u16 = 800;
const ARPHRD_IEEE80211: u16 = 801;
const ARPHRD_IEEE80211_PRISM: u16 = 802;
const ARPHRD_IEEE80211_RADIOTAP: u16 = 803;
const ARPHRD_IEEE802154: u16 = 804;
const ARPHRD_NETLINK: u16 = 824;
const ARPHRD_VSOCKMON: u16 = 826;
const ARPHRD_NONE: u16 = 0xfffe;
/// pcap-linux.c defines it, the headers of Linux do not.
const ARPHRD_LAPD: u16 = 8445;

/// pcap-linux.c, dsa_protos: the tags of DSA with a link-layer type of
/// their own. The other tags get DLT_DEBUG_ONLY.
const DSA_PROTOS: &[(&[u8], i32)] = &[
    (b"brcm", DLT_DSA_TAG_BRCM),
    (b"brcm-prepend", DLT_DSA_TAG_BRCM_PREPEND),
    (b"dsa", DLT_DSA_TAG_DSA),
    (b"edsa", DLT_DSA_TAG_EDSA),
];

/// linux/if_packet.h, struct sockaddr_ll.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SockaddrLl {
    family: u16,
    /// In network byte order.
    pub(crate) protocol: u16,
    pub(crate) ifindex: i32,
    pub(crate) hatype: u16,
    pub(crate) pkttype: u8,
    pub(crate) halen: u8,
    pub(crate) addr: [u8; 8],
}

impl SockaddrLl {
    pub(crate) fn from_bytes(bytes: [u8; 20]) -> SockaddrLl {
        let [
            f0,
            f1,
            p0,
            p1,
            i0,
            i1,
            i2,
            i3,
            h0,
            h1,
            pkttype,
            halen,
            addr @ ..,
        ] = bytes;
        SockaddrLl {
            family: u16::from_ne_bytes([f0, f1]),
            protocol: u16::from_ne_bytes([p0, p1]),
            ifindex: i32::from_ne_bytes([i0, i1, i2, i3]),
            hatype: u16::from_ne_bytes([h0, h1]),
            pkttype,
            halen,
            addr,
        }
    }
}

/// net/if.h, struct ifreq, with the union as bytes.
#[repr(C)]
#[derive(Default)]
pub(crate) struct Ifreq {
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

/// poll.h, struct pollfd.
#[repr(C)]
#[derive(Clone, Copy)]
struct Pollfd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const SockaddrLl, len: u32) -> c_int;
    fn getsockname(fd: c_int, addr: *mut SockaddrLl, len: *mut u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn poll(fds: *mut Pollfd, n: c_ulong, timeout: c_int) -> c_int;
    fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn if_nametoindex(name: *const c_char) -> c_uint;
    fn atexit(function: extern "C" fn()) -> c_int;
}

/// The errno of the last call.
pub(crate) fn errno() -> i32 {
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
pub(crate) fn errmsg(errno: i32, what: &str) -> String {
    format!("{what}: {}", strerror(errno))
}

/// A socket of the kernel, closed when it is dropped.
fn new_socket(domain: c_int, kind: c_int) -> Result<OwnedFd, i32> {
    socket_of(domain, kind, 0)
}

/// A socket of the kernel with a protocol, closed when it is dropped.
pub(crate) fn socket_of(domain: c_int, kind: c_int, protocol: c_int) -> Result<OwnedFd, i32> {
    // SAFETY: socket takes any arguments.
    let fd = unsafe { socket(domain, kind | SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: the descriptor is new and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// setsockopt with a value of any type.
pub(crate) fn set_option<T>(fd: RawFd, level: c_int, name: c_int, value: &T) -> Result<(), i32> {
    let len = u32::try_from(size_of::<T>()).unwrap_or(u32::MAX);
    // SAFETY: the value has the size that is passed.
    let status = unsafe { setsockopt(fd, level, name, ptr::from_ref(value).cast(), len) };
    if status < 0 { Err(errno()) } else { Ok(()) }
}

/// A type of which any bytes are a value, so that the kernel may write to
/// it.
///
/// # Safety
///
/// Every pattern of the bytes of the type is a valid value.
pub(crate) unsafe trait AnyBytes {}

// SAFETY: an integer takes any bytes.
unsafe impl AnyBytes for c_int {}

// SAFETY: two integers with no padding between them.
unsafe impl AnyBytes for TpacketStats {}

/// getsockopt into a value that takes any bytes.
pub(crate) fn get_option<T: AnyBytes>(
    fd: RawFd,
    level: c_int,
    name: c_int,
    value: &mut T,
) -> Result<(), i32> {
    let mut len = u32::try_from(size_of::<T>()).unwrap_or(u32::MAX);
    // SAFETY: the value has the size that is passed, the kernel writes at
    // most that many bytes, and any bytes are a value of T.
    let status = unsafe { getsockopt(fd, level, name, ptr::from_mut(value).cast(), &mut len) };
    if status < 0 { Err(errno()) } else { Ok(()) }
}

/// A warning of libpcap on the standard error. libpcap writes it with
/// fprintf and goes on when the write fails.
fn warn(text: &str) {
    use std::io::Write;
    let _ = writeln!(io::stderr(), "{text}");
}

/// The name of an interface in a request. pcapint_strlcpy keeps room for the
/// NUL.
pub(crate) fn copy_name(device: &[u8]) -> [u8; IFNAMSIZ] {
    let mut name = [0; IFNAMSIZ];
    for (to, from) in name.iter_mut().zip(device).take(IFNAMSIZ - 1) {
        *to = *from;
    }
    name
}

/// An ioctl of the interface named in the request.
pub(crate) fn ifreq_ioctl(
    fd: RawFd,
    request: c_ulong,
    device: &[u8],
    family: u16,
) -> Result<Ifreq, i32> {
    let mut ifr = Ifreq {
        name: copy_name(device),
        ..Ifreq::default()
    };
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
pub(crate) fn ifr_field<const N: usize>(ifr: &Ifreq, at: usize) -> [u8; N] {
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

/// linux/ethtool.h, struct ethtool_ts_info.
#[repr(C)]
#[derive(Default)]
struct EthtoolTsInfo {
    cmd: u32,
    so_timestamping: u32,
    phc_index: i32,
    tx_types: u32,
    tx_reserved: [u32; 3],
    rx_filters: u32,
    rx_reserved: [u32; 3],
}

// linux/socket.h, linux/netlink.h, linux/sockios.h and linux/ethtool.h.
const AF_UNIX: c_int = 1;
const AF_INET6: c_int = 10;
pub(crate) const AF_NETLINK: c_int = 16;
pub(crate) const NETLINK_GENERIC: c_int = 16;
const SIOCGIFNAME: c_ulong = 0x8910;
const ETHTOOL_GET_TS_INFO: u32 = 0x41;

/// pcap-linux.c, sof_ts_type_map.
const SOF_TS_TYPE_MAP: [(u32, i32); 3] = [
    (SOF_TIMESTAMPING_SOFTWARE, PCAP_TSTAMP_HOST),
    (SOF_TIMESTAMPING_SYS_HARDWARE, PCAP_TSTAMP_ADAPTER),
    (SOF_TIMESTAMPING_RAW_HARDWARE, PCAP_TSTAMP_ADAPTER_UNSYNCED),
];

/// pcap-linux.c, get_if_ioctl_socket. A socket for the requests about
/// interfaces, which works without the rights to capture.
pub(crate) fn get_if_ioctl_socket() -> Result<OwnedFd, i32> {
    if let Ok(fd) = socket_of(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC) {
        // A netlink socket of a kernel before 4.6 has no requests about
        // interfaces.
        match ifreq_ioctl(fd.as_raw_fd(), SIOCGIFNAME, b"", 0) {
            Err(EOPNOTSUPP) => {}
            _ => return Ok(fd),
        }
    }
    socket_of(AF_UNIX, SOCK_RAW, 0)
        .or_else(|_| socket_of(AF_INET6, SOCK_DGRAM, 0))
        .or_else(|_| socket_of(AF_INET, SOCK_DGRAM, 0))
}

/// pcap-linux.c, iface_get_ts_types, the types of time stamps that the
/// driver has for all packets. Empty for the time of the host only.
fn iface_get_ts_types(device: &[u8]) -> Result<Vec<i32>, String> {
    // Time stamps of the adapter can't be turned on for all interfaces.
    if device == b"any" {
        return Ok(Vec::new());
    }
    let fd = get_if_ioctl_socket()
        .map_err(|e| errmsg(e, "socket for SIOCETHTOOL(ETHTOOL_GET_TS_INFO)"))?;
    let mut info = EthtoolTsInfo {
        cmd: ETHTOOL_GET_TS_INFO,
        ..EthtoolTsInfo::default()
    };
    // SAFETY: the request writes a struct ethtool_ts_info.
    match unsafe { ifreq_data(fd.as_raw_fd(), SIOCETHTOOL, device, &mut info) } {
        Ok(()) => {}
        // The kernel or the driver can't tell, so all types are possible.
        Err(EOPNOTSUPP | EINVAL) => return Ok(SOF_TS_TYPE_MAP.map(|(_, t)| t).to_vec()),
        // The activation tells that there is no such device.
        Err(ENODEV) => return Ok(Vec::new()),
        Err(e) => {
            let device = String::from_utf8_lossy(device);
            let what = format!("{device}: SIOCETHTOOL(ETHTOOL_GET_TS_INFO) ioctl failed");
            return Err(errmsg(e, &what));
        }
    }
    if info.rx_filters & (1 << HWTSTAMP_FILTER_ALL) == 0 {
        return Ok(Vec::new());
    }
    Ok(SOF_TS_TYPE_MAP
        .iter()
        .filter(|(sof, _)| info.so_timestamping & sof != 0)
        .map(|&(_, tstamp_type)| tstamp_type)
        .collect())
}

/// A file of the interface in /sys/class/net, or its folder for an empty
/// file. The parts are joined as text like the asprintf calls of
/// pcap-linux.c, so a name with `/` stays below /sys/class/net.
pub(crate) fn sysfs(device: &[u8], file: &str) -> std::path::PathBuf {
    sys_class("net", device, file)
}

/// The path of a file of a device of `/sys/class`, joined as text.
pub(crate) fn sys_class(class: &str, device: &[u8], file: &str) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut path = format!("/sys/class/{class}/").into_bytes();
    path.extend_from_slice(device);
    if !file.is_empty() {
        path.push(b'/');
        path.extend_from_slice(file.as_bytes());
    }
    std::ffi::OsString::from_vec(path).into()
}

/// pcap-linux.c, get_mac80211_phydev: whether the interface belongs to
/// mac80211, which libpcap puts into monitor mode.
fn get_mac80211_phydev(device: &[u8]) -> Result<bool, (i32, String)> {
    let name = String::from_utf8_lossy(device);
    let path = sysfs(device, "phy80211");
    let e = match std::fs::read_link(&path) {
        Ok(_) => return Ok(true),
        Err(e) => e.raw_os_error().unwrap_or_default(),
    };
    if e == ENOENT {
        // Either the interface has no phy80211 or it doesn't exist.
        let path = sysfs(device, "");
        let dir = path.to_string_lossy();
        return match std::fs::metadata(&path) {
            Ok(_) => Ok(false),
            Err(e) => match e.raw_os_error().unwrap_or_default() {
                ENOENT => Err((
                    PCAP_ERROR_NO_SUCH_DEVICE,
                    format!("{name}: {dir} doesn't exist"),
                )),
                e => Err((
                    PCAP_ERROR,
                    format!("{name}: Can't stat {dir}: {}", strerror(e)),
                )),
            },
        };
    }
    if e == EINVAL {
        // phy80211 is not a link.
        return Ok(false);
    }
    Err((
        PCAP_ERROR,
        errmsg(e, &format!("{name}: Can't readlink {}", path.display())),
    ))
}

/// pcap-linux.c, pcap_can_set_rfmon_linux: 1 for an interface of mac80211,
/// a status below 0 for an error.
pub(crate) fn can_set_rfmon(device: &[u8]) -> i32 {
    if device == b"any" {
        return 0;
    }
    match get_mac80211_phydev(device) {
        Ok(found) => i32::from(found),
        Err((status, _)) => status,
    }
}

/// struct nl80211_state, a socket of generic netlink and the number of the
/// family of nl80211.
struct Nl80211 {
    sock: libnl::Sock,
    id: u16,
}

/// pcap-linux.c, nl80211_init. The device names the interface in the
/// errors.
fn nl80211_init(device: &[u8]) -> Result<Nl80211, String> {
    let name = String::from_utf8_lossy(device);
    let mut sock = libnl::Sock::connect()
        .map_err(|_| format!("{name}: failed to connect to generic netlink"))?;
    match sock.family_id(b"nl80211") {
        Ok(Some(id)) => Ok(Nl80211 { sock, id }),
        Ok(None) => Err(format!("{name}: nl80211 not found")),
        Err(e) => Err(format!(
            "{name}: failed to allocate generic netlink cache: {}",
            libnl::geterror(e)
        )),
    }
}

/// The index of an interface as an attribute of nl80211.
fn ifindex_attr(fd: RawFd, device: &[u8]) -> Result<[u8; 4], String> {
    iface_get_id(fd, device).map(|ifindex| ifindex.to_ne_bytes())
}

/// pcap-linux.c, get_if_type: the type of the interface in nl80211, or
/// None when the request could not go out.
fn get_if_type(fd: RawFd, nl: &mut Nl80211, device: &[u8]) -> Result<Option<u32>, String> {
    let name = String::from_utf8_lossy(device);
    let ifindex = ifindex_attr(fd, device)?;
    let attrs: [(u16, &[u8]); 1] = [(NL80211_ATTR_IFINDEX, &ifindex)];
    let msg = libnl::genlmsg(nl.id, 0, NL80211_CMD_GET_INTERFACE, 0, &attrs);
    let err = nl.sock.send_auto(msg);
    if err == -libnl::NLE_FAILURE {
        return Ok(None);
    }
    if err < 0 {
        let text = libnl::geterror(err);
        return Err(format!(
            "{name}: nl_send_auto failed getting interface type: {text}"
        ));
    }
    // if_type_cb. The type stays 0 without the attribute.
    let mut kind = 0;
    let err = nl.sock.recvmsgs_with(&mut |msg| {
        if let Some(data) = libnl::genl_attr(msg, NL80211_ATTR_IFTYPE) {
            kind = libnl::nla_get_u32(data);
        }
        libnl::NL_SKIP
    });
    if err < 0 {
        let text = libnl::geterror(err);
        return Err(format!(
            "{name}: nl_recvmsgs failed getting interface type: {text}"
        ));
    }
    let err = nl.sock.wait_for_ack();
    if err < 0 {
        let text = libnl::geterror(err);
        return Err(format!(
            "{name}: nl_wait_for_ack failed getting interface type: {text}"
        ));
    }
    Ok(Some(kind))
}

/// pcap-linux.c, add_mon_if: whether the monitor interface was added. It
/// was not when the kernel gave an error that libnl does not know or asked
/// to try again.
fn add_mon_if(
    fd: RawFd,
    nl: &mut Nl80211,
    device: &[u8],
    mondevice: &[u8],
) -> Result<bool, (i32, String)> {
    let ifindex = ifindex_attr(fd, device).map_err(|text| (PCAP_ERROR, text))?;
    let mut ifname = mondevice.to_vec();
    ifname.push(0);
    let monitor = NL80211_IFTYPE_MONITOR.to_ne_bytes();
    let attrs: [(u16, &[u8]); 3] = [
        (NL80211_ATTR_IFINDEX, &ifindex),
        (NL80211_ATTR_IFNAME, &ifname),
        (NL80211_ATTR_IFTYPE, &monitor),
    ];
    let msg = libnl::genlmsg(nl.id, 0, NL80211_CMD_NEW_INTERFACE, 0, &attrs);
    match nl.sock.send_sync(msg) {
        err if err >= 0 => Ok(true),
        err if err == -libnl::NLE_FAILURE || err == -libnl::NLE_AGAIN => Ok(false),
        err if err == -libnl::NLE_OPNOTSUPP => Err((PCAP_ERROR_RFMON_NOTSUP, String::new())),
        err => Err((
            PCAP_ERROR,
            format!(
                "{}: nl_send_sync failed adding {} interface: {}",
                String::from_utf8_lossy(device),
                String::from_utf8_lossy(mondevice),
                libnl::geterror(err)
            ),
        )),
    }
}

/// pcap-linux.c, del_mon_if.
fn del_mon_if(fd: RawFd, nl: &mut Nl80211, device: &[u8], mondevice: &[u8]) -> Result<(), String> {
    let ifindex = ifindex_attr(fd, mondevice)?;
    let attrs: [(u16, &[u8]); 1] = [(NL80211_ATTR_IFINDEX, &ifindex)];
    let msg = libnl::genlmsg(nl.id, 0, NL80211_CMD_DEL_INTERFACE, 0, &attrs);
    let err = nl.sock.send_sync(msg);
    if err < 0 {
        return Err(format!(
            "{}: nl_send_sync failed deleting {} interface: {}",
            String::from_utf8_lossy(device),
            String::from_utf8_lossy(mondevice),
            libnl::geterror(err)
        ));
    }
    Ok(())
}

/// pcap-linux.c, pcap_cleanup_linux: deletes the monitor interface that
/// the capture added, through the descriptor of the capture. The error
/// takes the place of the error of the capture.
fn delete_monitor(device: &[u8], mondevice: &[u8], fd: RawFd) -> Result<(), String> {
    let result = nl80211_init(device).and_then(|mut nl| del_mon_if(fd, &mut nl, device, mondevice));
    if let Err(text) = &result {
        // fprintf, which goes on when the write fails, also at the exit.
        use std::io::Write;
        let mut line = b"Can't delete monitor interface ".to_vec();
        line.extend_from_slice(mondevice);
        line.extend_from_slice(format!(" ({text}).\nPlease delete manually.\n").as_bytes());
        let _ = io::stderr().write_all(&line);
    }
    result
}

/// A monitor interface to delete at the exit, an entry of pcaps_to_close
/// of pcap.c.
struct ToClose {
    key: usize,
    device: Vec<u8>,
    mondevice: Vec<u8>,
    fd: RawFd,
}

/// pcap.c, pcaps_to_close, the latest first.
static TO_CLOSE: std::sync::Mutex<Vec<ToClose>> = std::sync::Mutex::new(Vec::new());

/// The keys of the captures in [`TO_CLOSE`].
static NEXT_KEY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

fn to_close() -> std::sync::MutexGuard<'static, Vec<ToClose>> {
    TO_CLOSE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// pcap.c, pcap_close_all, which deletes the monitor interfaces of the
/// captures still open at the exit.
extern "C" fn close_all() {
    while let Some(entry) = to_close().pop() {
        let _ = delete_monitor(&entry.device, &entry.mondevice, entry.fd);
    }
}

/// pcap.c, pcapint_do_addexit.
fn do_addexit() -> Result<(), String> {
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !DONE.load(std::sync::atomic::Ordering::Relaxed) {
        // SAFETY: the function takes no arguments and runs once at the exit.
        if unsafe { atexit(close_all) } != 0 {
            return Err("atexit failed".to_owned());
        }
        DONE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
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
    pub(crate) tstamp_type: Option<i32>,
}

/// A capture before and after its activation, the `pcap_t` of pcap-linux.c.
pub(crate) struct Linux {
    pub(crate) device: Vec<u8>,
    pub(crate) settings: Settings,
    /// The error buffer of the handle.
    pub(crate) errbuf: String,
    /// pcap_setdirection, a `pcap_direction_t`.
    pub(crate) direction: i32,
    /// The types of time stamps of iface_get_ts_types. Empty for the time
    /// of the host only.
    tstamp_types: Vec<i32>,
    /// The monitor interface that enter_rfmon_mode added.
    mondevice: Option<Vec<u8>>,
    /// MUST_DELETE_MONIF, with the key of the capture in [`TO_CLOSE`].
    must_delete: Option<usize>,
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
    /// The interface the socket is bound to, -1 for "any".
    ifindex: i32,
    lo_ifindex: i32,
    promisc: bool,
    sysfs_dropped: Cell<i64>,
    stats: Cell<Stats>,
    netdown: bool,
    /// The filter, which the program runs while `filter_in_userland` is set.
    userland: Option<crate::Userland>,
    filter_in_userland: bool,
    /// The frames of the ring after which the kernel has filtered all
    /// packets, or 0.
    blocks_to_filter_in_userland: usize,
    ring: Ring,
    /// The packet, after room for a cooked header and a VLAN tag.
    buf: Vec<u8>,
}

/// pcap-linux.c, map_arphrd_to_dlt: the link-layer type and the list of
/// `-L`. -1 is a type that libpcap does not know, which gets cooked headers.
fn map_arphrd_to_dlt(arptype: u16, device: &[u8]) -> Result<(i32, Vec<i32>), (i32, String)> {
    let linktype = match arptype {
        ARPHRD_ETHER => {
            if device.starts_with(b"cdma_rmnet") {
                return Ok((DLT_RAW, Vec::new()));
            }
            if sysfs(device, "wireless").exists() {
                return Ok((DLT_EN10MB, Vec::new()));
            }
            return Ok(match dsa_linktype(device)? {
                Some(linktype) => (linktype, Vec::new()),
                None => (DLT_EN10MB, vec![DLT_EN10MB, DLT_DOCSIS]),
            });
        }
        ARPHRD_METRICOM | ARPHRD_LOOPBACK => DLT_EN10MB,
        ARPHRD_EETHER => DLT_EN3MB,
        ARPHRD_AX25 => DLT_AX25_KISS,
        ARPHRD_PRONET => DLT_PRONET,
        ARPHRD_CHAOS => DLT_CHAOS,
        ARPHRD_CAN => DLT_CAN_SOCKETCAN,
        ARPHRD_IEEE802_TR | ARPHRD_IEEE802 => DLT_IEEE802,
        ARPHRD_ARCNET => DLT_ARCNET_LINUX,
        ARPHRD_FDDI => DLT_FDDI,
        // Linux always asks for cooked headers here.
        ARPHRD_ATM | ARPHRD_PPP => DLT_LINUX_SLL,
        ARPHRD_IEEE80211 => DLT_IEEE802_11,
        ARPHRD_IEEE80211_PRISM => DLT_PRISM_HEADER,
        ARPHRD_IEEE80211_RADIOTAP => DLT_IEEE802_11_RADIO,
        ARPHRD_CISCO => DLT_C_HDLC,
        ARPHRD_TUNNEL | ARPHRD_SIT | ARPHRD_CSLIP | ARPHRD_SLIP6 | ARPHRD_CSLIP6 | ARPHRD_ADAPT
        | ARPHRD_SLIP | ARPHRD_RAWHDLC | ARPHRD_DLCI | ARPHRD_NONE => DLT_RAW,
        ARPHRD_FRAD => DLT_FRELAY,
        ARPHRD_LOCALTLK => DLT_LTALK,
        // IP over FC of RFC 4338, without a name in Linux.
        18 => DLT_IP_OVER_FC,
        ARPHRD_FCPP | ARPHRD_FCAL | ARPHRD_FCPL | ARPHRD_FCFABRIC => {
            return Ok((
                DLT_FC_2,
                vec![DLT_FC_2, DLT_FC_2_WITH_FRAME_DELIMS, DLT_IP_OVER_FC],
            ));
        }
        ARPHRD_IRDA => DLT_LINUX_IRDA,
        ARPHRD_LAPD => DLT_LINUX_LAPD,
        ARPHRD_IEEE802154 => DLT_IEEE802_15_4_NOFCS,
        ARPHRD_NETLINK => DLT_NETLINK,
        ARPHRD_VSOCKMON => DLT_VSOCK,
        _ => -1,
    };
    Ok((linktype, Vec::new()))
}

/// pcap-linux.c, iface_dsa_get_proto_info: the link-layer type of a port of
/// a switch with tags of DSA, or None for an interface without them.
fn dsa_linktype(device: &[u8]) -> Result<Option<i32>, (i32, String)> {
    use std::io::Read as _;
    let error = |e: io::Error, what| {
        (
            PCAP_ERROR,
            errmsg(e.raw_os_error().unwrap_or_default(), what),
        )
    };
    let mut file = match std::fs::File::open(sysfs(device, "dsa/tagging")) {
        Ok(file) => file,
        Err(e) if e.raw_os_error() == Some(ENOENT) => return Ok(None),
        Err(e) => return Err(error(e, "open")),
    };
    let mut buf = [0; 127];
    let tag = match file.read(&mut buf) {
        Ok(0) => return Err((PCAP_ERROR, errmsg(0, "read"))),
        Ok(r) => buf.get(..r).unwrap_or_default(),
        Err(e) => return Err(error(e, "read")),
    };
    let tag = tag.strip_suffix(b"\n").unwrap_or(tag);
    // strcmp stops at the first null byte.
    let tag = tag.split(|&b| b == 0).next().unwrap_or_default();
    if tag == b"none" {
        return Ok(None);
    }
    Ok(Some(dsa_proto_linktype(tag)))
}

/// The link-layer type of a tag of DSA.
fn dsa_proto_linktype(tag: &[u8]) -> i32 {
    DSA_PROTOS
        .iter()
        .find(|&&(name, _)| name == tag)
        .map_or(DLT_DEBUG_ONLY, |&(_, linktype)| linktype)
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
    /// pcap-linux.c, pcapint_create_interface. The error is that of
    /// iface_get_ts_types.
    pub(crate) fn new(device: &[u8]) -> Result<Linux, String> {
        Ok(Linux {
            device: device.to_vec(),
            settings: Settings::default(),
            errbuf: String::new(),
            direction: 0,
            tstamp_types: iface_get_ts_types(device)?,
            mondevice: None,
            must_delete: None,
            active: None,
        })
    }

    fn try_activate(&mut self) -> Result<i32, (i32, String)> {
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
        // pcap_cleanup_linux at the label fail. The socket of a failed
        // setup_socket is closed, so the monitor interface is deleted
        // through another one.
        let sock = self.setup_socket(any, promisc).map_err(|e| {
            let sock = get_if_ioctl_socket();
            self.fail(e, sock.as_ref().map_or(-1, AsRawFd::as_raw_fd))
        })?;
        if sock.status > 0 {
            status = sock.status;
            self.errbuf = sock.warning;
        }
        let fd = sock.fd.as_raw_fd();
        if sock.cooked && snapshot < i32::try_from(SLL2_HDR_LEN).unwrap_or_default() + 1 {
            snapshot = i32::try_from(SLL2_HDR_LEN).unwrap_or_default() + 1;
        }
        let event = match new_event() {
            Ok(event) => event,
            Err(e) => {
                let e = (PCAP_ERROR, errmsg(e, "could not open eventfd"));
                return Err(self.fail(e, fd));
            }
        };
        // pcap_set_buffer_size ignores what is not above 0.
        let buffer_size = self.settings.buffer_size.filter(|&size| size > 0);
        let request = Request {
            device: &self.device,
            linktype: sock.linktype,
            cooked: sock.cooked,
            snapshot,
            immediate: self.settings.immediate,
            timeout: self.settings.timeout.unwrap_or_default(),
            buffer_size: buffer_size.unwrap_or(2 * 1024 * 1024),
            tstamp_type: self.settings.tstamp_type,
        };
        let ring = Ring::new(fd, &request);
        let (ring, ring_status) = ring.map_err(|e| self.fail(e, fd))?;
        // A warning of setup_mmapped takes the place of the status so far.
        if ring_status > 0 {
            status = ring_status;
        }
        // The socket gets packets from here on, so all of them are in the
        // ring. pcap-linux.c, pcap_activate_linux binds again after
        // setup_mmapped, when the descriptor of the capture is set.
        iface_bind(fd, sock.ifindex, ETH_P_ALL).map_err(|e| self.fail(e, fd))?;
        if let Some(key) = self.must_delete {
            // pcapint_add_to_pcaps_to_close.
            to_close().push(ToClose {
                key,
                device: self.device.clone(),
                mondevice: self.mondevice.clone().unwrap_or_default(),
                fd,
            });
        }
        self.active = Some(Active {
            fd: sock.fd,
            event,
            linktype: sock.linktype,
            vlan_offset: vlan_offset(sock.linktype),
            dlt_list: sock.dlt_list,
            cooked: sock.cooked,
            snapshot,
            nano: self.settings.nano,
            ifindex: sock.ifindex,
            lo_ifindex: sock.lo_ifindex,
            promisc,
            sysfs_dropped: Cell::new(sysfs_dropped),
            stats: Cell::default(),
            netdown: false,
            userland: None,
            filter_in_userland: false,
            blocks_to_filter_in_userland: 0,
            ring,
            buf: Vec::new(),
        });
        Ok(status)
    }

    /// pcap-linux.c, pcap_cleanup_linux after a failed activation: deletes
    /// the monitor interface through the descriptor, whose error then
    /// takes the place of the error of the activation.
    fn fail(&mut self, (status, text): (i32, String), fd: RawFd) -> (i32, String) {
        let Some(_) = self.must_delete.take() else {
            return (status, text);
        };
        let mondevice = self.mondevice.take().unwrap_or_default();
        match delete_monitor(&self.device, &mondevice, fd) {
            Ok(()) => (status, text),
            Err(text) => (status, text),
        }
    }

    /// pcap-linux.c, enter_rfmon_mode: whether the interface is in monitor
    /// mode, itself or through a new interface monN in
    /// [`Linux::mondevice`].
    fn enter_rfmon_mode(&mut self, fd: RawFd) -> Result<bool, (i32, String)> {
        let device = self.device.clone();
        let name = String::from_utf8_lossy(&device);
        if !get_mac80211_phydev(&device)? {
            return Ok(false);
        }
        let error = |text| (PCAP_ERROR, text);
        let mut nl = nl80211_init(&device).map_err(error)?;
        match get_if_type(fd, &mut nl, &device).map_err(error)? {
            None => return Ok(false),
            // The interface is already in monitor mode.
            Some(NL80211_IFTYPE_MONITOR) => return Ok(true),
            Some(_) => {}
        }
        let mut n = 0;
        let mondevice = loop {
            if n == u32::MAX {
                return Err(error(format!("{name}: No free monN interfaces")));
            }
            let mondevice = format!("mon{n}").into_bytes();
            if add_mon_if(fd, &mut nl, &device, &mondevice)? {
                break mondevice;
            }
            n += 1;
        };
        let mon = String::from_utf8_lossy(&mondevice).into_owned();
        self.mondevice = Some(mondevice.clone());
        // A failure deletes the interface on the same socket, whose error
        // then takes the place of the first one.
        let mut undo = |text: String| {
            let text = del_mon_if(fd, &mut nl, &device, &mondevice)
                .err()
                .unwrap_or(text);
            (PCAP_ERROR, text)
        };
        do_addexit().map_err(&mut undo)?;
        let flags = match ifreq_ioctl(fd, SIOCGIFFLAGS, &mondevice, 0) {
            Ok(ifr) => u16::from_ne_bytes(ifr_field(&ifr, 0)),
            Err(e) => {
                return Err(undo(errmsg(
                    e,
                    &format!("{name}: Can't get flags for {mon}"),
                )));
            }
        };
        if let Err(e) = ifreq_ioctl(fd, SIOCSIFFLAGS, &mondevice, flags | IFF_UP | IFF_RUNNING) {
            return Err(undo(errmsg(
                e,
                &format!("{name}: Can't set flags for {mon}"),
            )));
        }
        let key = NEXT_KEY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.must_delete = Some(key);
        Ok(true)
    }

    /// pcap-linux.c, setup_socket.
    fn setup_socket(&mut self, any: bool, promisc: bool) -> Result<Socket, (i32, String)> {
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
        let sock = if any {
            if self.settings.rfmon {
                return Err((PCAP_ERROR_RFMON_NOTSUP, String::new()));
            }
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
            // enter_rfmon_mode, before the link-layer type, which monitor
            // mode changes. The capture then goes on the new interface.
            if self.settings.rfmon && !self.enter_rfmon_mode(fd.as_raw_fd())? {
                return Err((PCAP_ERROR_RFMON_NOTSUP, String::new()));
            }
            let device = self
                .mondevice
                .clone()
                .unwrap_or_else(|| self.device.clone());
            let arptype = match ifreq_ioctl(fd.as_raw_fd(), SIOCGIFHWADDR, &device, 0) {
                Ok(ifr) => u16::from_ne_bytes(ifr_field(&ifr, 0)),
                Err(ENODEV) => return Err((PCAP_ERROR_NO_SUCH_DEVICE, String::new())),
                Err(e) => return Err((PCAP_ERROR, errmsg(e, "SIOCGIFHWADDR"))),
            };
            let (mut linktype, mut dlt_list) = map_arphrd_to_dlt(arptype, &device)?;
            let isdn = device.starts_with(b"isdn") || device.starts_with(b"isdY");
            // These types have the cooked header of SLL.
            let own_cooked = matches!(linktype, DLT_LINUX_IRDA | DLT_LINUX_LAPD | DLT_NETLINK);
            let cooked = linktype == -1
                || linktype == DLT_LINUX_SLL
                || own_cooked
                || (linktype == DLT_EN10MB && isdn);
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
                if !own_cooked {
                    linktype = DLT_LINUX_SLL;
                }
            }
            let ifindex =
                iface_get_id(fd.as_raw_fd(), &device).map_err(|text| (PCAP_ERROR, text))?;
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
        if self.settings.nano && set_option(raw, SOL_SOCKET, SO_TIMESTAMPNS, &1_i32).is_err() {
            return Err((
                PCAP_ERROR,
                "setsockopt: unable to set SO_TIMESTAMPNS".to_owned(),
            ));
        }
        Ok(sock)
    }

    /// The state of an activated capture.
    fn active(&self) -> Option<&Active> {
        self.active.as_ref()
    }
}

impl Own for Linux {
    fn settings(&mut self) -> &mut Settings {
        &mut self.settings
    }

    fn activated(&self) -> bool {
        self.active.is_some()
    }

    fn geterr(&self) -> String {
        self.errbuf.clone()
    }

    fn seterr(&mut self, text: &str) {
        self.errbuf = text.to_owned();
    }

    fn set_tstamp_precision(&mut self, nano: bool) -> i32 {
        self.settings.nano = nano;
        0
    }

    fn can_set_rfmon(&self) -> i32 {
        can_set_rfmon(&self.device)
    }

    fn setdirection(&mut self, direction: i32) -> i32 {
        self.direction = direction;
        0
    }

    /// pcap.c, pcap_set_tstamp_type.
    fn set_tstamp_type(&mut self, tstamp_type: i32) -> i32 {
        let known = if self.tstamp_types.is_empty() {
            tstamp_type == PCAP_TSTAMP_HOST
        } else {
            self.tstamp_types.contains(&tstamp_type)
        };
        if !known {
            return PCAP_WARNING_TSTAMP_TYPE_NOTSUP;
        }
        self.settings.tstamp_type = Some(tstamp_type);
        0
    }

    /// pcap.c, pcap_list_tstamp_types, which gives the time of the host
    /// for an empty list.
    fn list_tstamp_types(&self) -> Vec<i32> {
        if self.tstamp_types.is_empty() {
            vec![PCAP_TSTAMP_HOST]
        } else {
            self.tstamp_types.clone()
        }
    }

    /// pcap-linux.c, pcap_activate_linux, with pcap_activate of pcap.c,
    /// which puts the text of the status into an empty error buffer.
    fn activate(&mut self) -> i32 {
        match self.try_activate() {
            Ok(status) => status,
            Err((status, text)) => {
                self.errbuf = if text.is_empty() {
                    statustostr(status)
                } else {
                    text
                };
                status
            }
        }
    }

    fn datalink(&self) -> i32 {
        self.active()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.linktype)
    }

    /// The flags of [`crate::bpf_extensions::bpf_codegen_flags`] for the socket of the capture.
    fn bpf_codegen_flags(&self) -> u32 {
        self.active().map_or(0, |a| {
            crate::bpf_extensions::bpf_codegen_flags(a.fd.as_raw_fd())
        })
    }

    fn snapshot(&self) -> i32 {
        self.active()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.snapshot)
    }

    /// pcap.c, pcap_list_datalinks.
    fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        match self.active() {
            None => Err(statustostr(PCAP_ERROR_NOT_ACTIVATED)),
            Some(a) if a.dlt_list.is_empty() => Ok(vec![a.linktype]),
            Some(a) => Ok(a.dlt_list.clone()),
        }
    }

    /// pcap.c, pcap_set_datalink, with pcap_set_datalink_linux. `name` is
    /// the name of the type for the error.
    fn set_datalink(&mut self, dlt: i32, name: Option<&str>) -> i32 {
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
    /// when it can. `userland` runs it otherwise, and for the packets that
    /// can be in the ring from before the filter.
    fn setfilter(
        &mut self,
        program: &[(u16, u8, u8, u32)],
        userland: crate::Userland,
    ) -> Result<(), String> {
        let Some(a) = self.active.as_mut() else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        let fd = a.fd.as_raw_fd();
        a.userland = Some(userland);
        a.filter_in_userland = true;
        let kernel = if program.len() > usize::from(u16::MAX) {
            warn("Warning: Filter too complex for kernel");
            None
        } else {
            fix_program(program, a.linktype, a.cooked)
        };
        if let Some(code) = kernel {
            match set_kernel_filter(fd, &code) {
                Ok(()) => a.filter_in_userland = false,
                Err(KernelFilter::Fatal(text)) => return Err(text),
                Err(KernelFilter::Failed(ENOMEM)) => warn(
                    "Warning: Couldn't allocate kernel memory for filter: try increasing net.core.optmem_max with sysctl",
                ),
                Err(KernelFilter::Failed(ENOPROTOOPT | EOPNOTSUPP)) => {}
                Err(KernelFilter::Failed(e)) => {
                    warn(&format!("Warning: Kernel filter failed: {}", strerror(e)));
                }
            }
        }
        if a.filter_in_userland {
            return reset_kernel_filter(fd).map_err(|e| errmsg(e, "can't remove kernel filter"));
        }
        a.blocks_to_filter_in_userland = a.ring.frames_before_filter();
        a.filter_in_userland = true;
        Ok(())
    }

    /// pcap-linux.c, pcap_stats_linux.
    fn stats(&self) -> Result<Stats, String> {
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
    fn break_on_interrupt(&self) {
        if let Some(a) = self.active() {
            interrupt::set(a.event.as_raw_fd());
        }
    }

    /// The next packet that the filter accepts. pcap-linux.c,
    /// pcap_read_linux_mmap_v3 and pcap_read_linux_mmap_v2. The packet is a
    /// copy, so its frame goes back to the kernel before the caller has it.
    fn next_packet(&mut self) -> Next<'_> {
        let Some(a) = self.active.as_mut() else {
            return Next::Error(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        loop {
            if interrupt::take(a.event.as_raw_fd()) {
                return Next::Break;
            }
            if crate::take_wake() {
                return Next::Wake;
            }
            if !a.ring.ready() {
                if let Err(stop) = a.wait(&self.device) {
                    return stop;
                }
                continue;
            }
            let packet = match a.ring.read(a.cooked_len(), &mut a.buf) {
                Ok(frame) => frame.and_then(|frame| a.handle_packet(&frame, self.direction)),
                Err(text) => return Next::Error(text),
            };
            a.advance();
            if let Some((header, start)) = packet {
                let end = start + header.caplen as usize;
                return Next::Packet(header, a.buf.get(start..end).unwrap_or_default());
            }
        }
    }
}

impl Drop for Linux {
    /// pcap_close with pcap_cleanup_linux.
    fn drop(&mut self) {
        if let Some(a) = &self.active {
            interrupt::clear(a.event.as_raw_fd());
            if let Some(key) = self.must_delete.take() {
                to_close().retain(|entry| entry.key != key);
                let mondevice = self.mondevice.take().unwrap_or_default();
                let _ = delete_monitor(&self.device, &mondevice, a.fd.as_raw_fd());
            }
        }
    }
}

impl Active {
    /// pcap-linux.c, device_still_exists. The kernel gives -1 as the
    /// interface of the socket's address once the interface is gone.
    fn device_still_exists(&self) -> Result<bool, Next<'static>> {
        if self.ifindex == -1 {
            return Ok(true);
        }
        let mut addr = SockaddrLl::default();
        let mut len = u32::try_from(size_of::<SockaddrLl>()).unwrap_or_default();
        // SAFETY: the address has the size that is passed, and the kernel
        // writes at most that many bytes.
        if unsafe { getsockname(self.fd.as_raw_fd(), &mut addr, &mut len) } == -1 {
            return Err(Next::Error(errmsg(errno(), "getsockname failed")));
        }
        Ok(addr.ifindex != -1)
    }

    /// pcap-linux.c, pcap_wait_for_frames_mmap: waits until the ring has
    /// a packet, or for the time of the ring when that is 0. The error is
    /// what the reading gives.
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
            let poll_timeout = self.ring.poll_timeout();
            let timeout = if self.netdown && poll_timeout != 0 {
                1
            } else {
                poll_timeout
            };
            // SAFETY: the array has two entries.
            let ret = unsafe { poll(fds.as_mut_ptr(), 2, timeout) };
            if ret < 0 {
                let e = errno();
                if e == EINTR {
                    if interrupt::take(self.event.as_raw_fd()) {
                        return Err(Next::Break);
                    }
                    if crate::wake_pending() {
                        return Ok(());
                    }
                    continue;
                }
                return Err(Next::Error(errmsg(e, "can't poll on packet socket")));
            }
            if ret > 0 {
                let [sock, event] = fds;
                if sock.revents == POLLIN {
                    return Ok(());
                }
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
                        // A failed call gives its own error, as in the original.
                        if let Err(e) =
                            get_option(self.fd.as_raw_fd(), SOL_SOCKET, SO_ERROR, &mut err)
                        {
                            err = e;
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
                }
                if event.revents & POLLIN != 0 {
                    let mut value = [0u8; 8];
                    // SAFETY: the buffer has 8 bytes.
                    let n = unsafe { read(self.event.as_raw_fd(), value.as_mut_ptr().cast(), 8) };
                    if n < 0 {
                        return Err(Next::Error(errmsg(errno(), "Error reading from event FD")));
                    }
                    // An end of file is no error, a short read is.
                    if n != 0 && n < 8 {
                        return Err(Next::Error(format!(
                            "Short read from event FD: expected 8, got {n}"
                        )));
                    }
                    if interrupt::take(self.event.as_raw_fd()) {
                        return Err(Next::Break);
                    }
                    if crate::wake_pending() {
                        return Ok(());
                    }
                }
            }
            if self.netdown {
                if !self.device_still_exists()? {
                    return Err(Next::Error("The interface disappeared".into()));
                }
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
            if poll_timeout == 0 {
                return Ok(());
            }
        }
    }

    /// Goes to the next packet of the ring. The program stops filtering
    /// after the frames that can have packets from before the filter.
    fn advance(&mut self) {
        if self.ring.advance() && self.blocks_to_filter_in_userland != 0 {
            self.blocks_to_filter_in_userland -= 1;
            if self.blocks_to_filter_in_userland == 0 {
                self.filter_in_userland = false;
            }
        }
    }

    /// Builds the packet in the buffer as pcap_handle_packet_mmap does.
    /// Gives its header and where it starts, or None for a packet that is
    /// dropped.
    fn handle_packet(&mut self, frame: &Frame, direction: i32) -> Option<(Header, usize)> {
        build_cooked(
            &mut self.buf,
            self.cooked.then_some(self.linktype),
            &frame.sll,
        );
        if !self.cooked && frame.sll.hatype == ARPHRD_CAN {
            // The whole header is fixed, and the packet keeps the bytes
            // within the snapshot length.
            let packet = self.buf.get_mut(HEADROOM..).unwrap_or_default();
            let mut header = [0; 12];
            header.iter_mut().zip(&*packet).for_each(|(h, p)| *h = *p);
            fix_can_header(&mut header, u16::from_be(frame.sll.protocol));
            packet.iter_mut().zip(header).for_each(|(p, h)| *p = h);
        }
        if self.filter_in_userland
            && let Some(filter) = &self.userland
        {
            // The program runs on the packet with its cooked header and
            // without the VLAN tag, which it gets apart from the bytes. The
            // length leaves the header out.
            let from = HEADROOM - self.cooked_len();
            let data = self.buf.get(from..HEADROOM + frame.snaplen)?;
            let info = PacketInfo {
                pkttype: frame.sll.pkttype,
                ifindex: frame.sll.ifindex,
                vlan_tci: frame.vlan.map(|(tci, _)| tci),
            };
            if !filter(data, frame.len, Some(info)) {
                return None;
            }
        }
        if !check_direction(&frame.sll, self.lo_ifindex, direction) {
            return None;
        }
        let (start, caplen, len) = self.finish(frame);
        let nsec = i64::from(frame.nsec);
        let header = Header {
            sec: i64::from(frame.sec),
            frac: if self.nano { nsec } else { nsec / 1000 },
            caplen,
            len,
        };
        Some((header, start))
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
    fn finish(&mut self, frame: &Frame) -> (usize, u32, u32) {
        let hdr = self.cooked_len();
        let mut start = HEADROOM - hdr;
        let mut caplen = frame.snaplen + hdr;
        let mut len = frame.len as usize + hdr;
        if let (Some((tci, tpid)), Some(offset)) = (frame.vlan, self.vlan_offset)
            && frame.snaplen >= offset
        {
            start -= VLAN_TAG_LEN;
            self.buf
                .copy_within(start + VLAN_TAG_LEN..start + VLAN_TAG_LEN + offset, start);
            let [t0, t1] = tpid.to_be_bytes();
            let [c0, c1] = tci.to_be_bytes();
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

/// pcap-linux.c, pcap_handle_packet_mmap: the header of a CAN frame as
/// DLT_CAN_SOCKETCAN has it. The flags follow the protocol of the frame. The
/// kernel gives the fields in host order, and the link-layer type has the
/// identifier of CAN CC and FD and the priority of CAN XL in big-endian, the
/// other fields of CAN XL in little-endian.
fn fix_can_header(header: &mut [u8; 12], protocol: u16) {
    let [
        id0,
        id1,
        id2,
        id3,
        xl_flags,
        fd_flags,
        len0,
        len1,
        af0,
        af1,
        af2,
        af3,
    ] = header;
    match protocol {
        LINUX_SLL_P_CAN => {
            *xl_flags &= !CANXL_XLF;
            *fd_flags &= !CANFD_FDF;
        }
        LINUX_SLL_P_CANFD => {
            *xl_flags &= !CANXL_XLF;
            *fd_flags |= CANFD_FDF;
        }
        LINUX_SLL_P_CANXL => *xl_flags |= CANXL_XLF,
        _ => {}
    }
    if *xl_flags & CANXL_XLF == 0 || cfg!(target_endian = "little") {
        std::mem::swap(id0, id3);
        std::mem::swap(id1, id2);
    } else {
        std::mem::swap(len0, len1);
        std::mem::swap(af0, af3);
        std::mem::swap(af1, af2);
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

/// pcap-linux.c, fix_program with fix_offset: the program for the kernel,
/// or None when only the reader can run it. The kernel runs it on the
/// packet without the cooked header, so its loads move to the packet or to
/// the ancillary data. `cooked` is the link-layer type of a cooked capture.
fn fix_program(
    program: &[(u16, u8, u8, u32)],
    linktype: i32,
    cooked: bool,
) -> Option<Vec<SockFilter>> {
    if linktype == DLT_CAN_SOCKETCAN {
        return fix_dlt_can_socketcan(program);
    }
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
        if cooked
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

/// pcap-linux.c, fix_dlt_can_socketcan: the program for the kernel, which
/// has the first four bytes of a CAN frame in host order. A load of one of
/// these bytes moves to its place there. A program with other loads of them
/// runs in userland only.
fn fix_dlt_can_socketcan(program: &[(u16, u8, u8, u32)]) -> Option<Vec<SockFilter>> {
    let mut code = Vec::with_capacity(program.len());
    for &(op, jt, jf, mut k) in program {
        if cfg!(target_endian = "little") && k < 4 {
            match op {
                // ldb [k] and ldxb 4*([k]&0xf).
                0x30 | 0xb1 => k = 3 - k,
                // ldh [k], ld [k], ldb [x + k], ldh [x + k] and ld [x + k].
                0x28 | 0x20 | 0x50 | 0x48 | 0x40 => return None,
                _ => {}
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
/// program goes in. The packets that are in the ring stay there, and the
/// program filters them itself.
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

/// A new event descriptor, which `break_loop` writes to wake a wait. The
/// error is an errno.
pub(crate) fn new_event() -> Result<OwnedFd, i32> {
    // SAFETY: eventfd takes any arguments.
    let event = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
    if event < 0 {
        return Err(errno());
    }
    // SAFETY: the descriptor is new and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(event) })
}

/// How [`wait_readable`] ends.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// The descriptor has data.
    Ready,
    /// `break_loop` stopped the wait.
    Break,
    /// `wake` asked the reading to return.
    Wake,
}

/// Waits with no time limit until `fd` has data. The error is an errno.
pub(crate) fn wait_readable(fd: RawFd, event: RawFd) -> Result<Wait, i32> {
    loop {
        let mut fds = [
            Pollfd {
                fd,
                events: POLLIN,
                revents: 0,
            },
            Pollfd {
                fd: event,
                events: POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: the array has two entries.
        let ret = unsafe { poll(fds.as_mut_ptr(), 2, -1) };
        if ret < 0 {
            let e = errno();
            if e != EINTR {
                return Err(e);
            }
        } else {
            let [sock, wake] = fds;
            if wake.revents & POLLIN != 0 {
                let mut value = [0u8; 8];
                // SAFETY: the buffer has 8 bytes.
                let _ = unsafe { read(event, value.as_mut_ptr().cast(), 8) };
            }
            if sock.revents != 0 {
                return Ok(Wait::Ready);
            }
        }
        if interrupt::take(event) {
            return Ok(Wait::Break);
        }
        if crate::wake_pending() {
            return Ok(Wait::Wake);
        }
    }
}

/// recv without waiting, the number of bytes. The error is an errno.
pub(crate) fn recv_into(fd: RawFd, buf: &mut [u8]) -> Result<usize, i32> {
    // SAFETY: the buffer has the length that is passed.
    let n = unsafe { recv(fd, buf.as_mut_ptr().cast(), buf.len(), MSG_DONTWAIT) };
    usize::try_from(n).map_err(|_| errno())
}

/// pcap_breakloop for the capture of [`Linux::break_on_interrupt`]. It sets
/// a flag and wakes the poll through the event descriptor, as
/// pcap_breakloop_linux does. A signal handler may call it, so it takes no
/// lock, as the module for libpcap does.
pub(crate) fn break_loop() {
    interrupt::poke(true);
}

/// Wakes the wait of the capture without stopping it, for [`crate::wake`].
/// A signal handler may call it.
pub(crate) fn wake() {
    interrupt::poke(false);
}

pub(crate) mod interrupt {
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    static TARGET: AtomicI32 = AtomicI32::new(-1);
    static BREAK: AtomicBool = AtomicBool::new(false);
    static BUSY: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn set(event: RawFd) {
        BREAK.store(false, Ordering::SeqCst);
        TARGET.store(event, Ordering::SeqCst);
    }

    pub(crate) fn clear(event: RawFd) {
        let _ = TARGET.compare_exchange(event, -1, Ordering::SeqCst, Ordering::SeqCst);
        while BUSY.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
    }

    /// Whether the capture of this event descriptor is to stop. The flag
    /// is cleared, as the reading of libpcap clears break_loop.
    pub(crate) fn take(event: RawFd) -> bool {
        TARGET.load(Ordering::SeqCst) == event && BREAK.swap(false, Ordering::SeqCst)
    }

    /// Wakes the wait of the capture, and with `stop` makes it stop.
    pub(super) fn poke(stop: bool) {
        BUSY.fetch_add(1, Ordering::SeqCst);
        let event = TARGET.load(Ordering::SeqCst);
        if event >= 0 {
            if stop {
                BREAK.store(true, Ordering::SeqCst);
            }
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
pub(crate) mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use super::*;
    use crate::ring::tests::Sent;

    pub(crate) fn read(name: &str) -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let path = root.join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn sysfs_joins_the_name_as_text() {
        // pcap-linux.c, get_mac80211_phydev: "/sys/class/net/%s/phy80211".
        assert_eq!(
            sysfs(b"/etc", "phy80211"),
            Path::new("/sys/class/net//etc/phy80211")
        );
        assert_eq!(sysfs(b"/etc", ""), Path::new("/sys/class/net//etc"));
        assert_eq!(
            sysfs(b"eth0", "type"),
            Path::new("/sys/class/net/eth0/type")
        );
    }

    /// The names that only this crate has.
    const OWN: &[&str] = &[
        "OWN",
        "HEADROOM",
        "ARPHRD_LAPD",
        "DSA_PROTOS",
        "FIELDS_V2",
        "FIELDS_V3",
        "SOCKADDR_LL_LEN",
        "SOF_TS_TYPE_MAP",
        "NLMSGERR_LEN",
        "SOCKADDR_NL_LEN",
        // ~(NLA_F_NESTED | NLA_F_NET_BYTEORDER) in linux/netlink.h.
        "NLA_TYPE_MASK",
        "ERRMSG",
        "OWN_CAPTURE",
        // An enum of netlink/handlers.h, whose headers clash with those of
        // Linux, so the test of libnl.rs reads them.
        "NL_OK",
        "NL_SKIP",
        "NL_STOP",
    ];

    /// The constants of a source file with their values in C. Fails on
    /// a constant whose value is not a number, unless it is in [`OWN`].
    fn constants(source: &str) -> Vec<(String, String)> {
        let code = source.split("#[cfg(test)]").next().unwrap();
        let mut found = Vec::new();
        for line in code.lines() {
            let line = line
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            let Some((name, rest)) = line
                .strip_prefix("const ")
                .and_then(|rest| rest.split_once(": "))
            else {
                continue;
            };
            if name.starts_with("fn ") || OWN.contains(&name) {
                continue;
            }
            let value = rest.split_once(" = ").expect(line).1;
            let value = value.split(';').next().unwrap().replace('_', "");
            let value = value.replace("0o", "0");
            let digits = value.trim_start_matches('-').trim_start_matches("0x");
            assert!(digits.bytes().all(|b| b.is_ascii_hexdigit()), "{line}");
            found.push((name.to_owned(), value));
        }
        found
    }

    /// The C compiler compares the constants and the structures of this
    /// crate with the headers of Linux and of libpcap.
    #[test]
    fn the_constants_and_the_layouts_are_those_of_the_headers() {
        let mut c = String::from("#define _GNU_SOURCE\n#include <stddef.h>\n");
        for header in [
            // Before the kernel headers, which then give way to it.
            "netinet/in.h",
            "errno.h",
            "poll.h",
            "sys/eventfd.h",
            "sys/ioctl.h",
            "sys/mman.h",
            "sys/socket.h",
            "sys/utsname.h",
            "linux/ethtool.h",
            "linux/filter.h",
            "linux/if.h",
            "linux/if_arp.h",
            "linux/if_ether.h",
            "linux/if_packet.h",
            "linux/net_tstamp.h",
            "linux/netlink.h",
            "linux/sockios.h",
            "pcap/can_socketcan.h",
            "pcap/pcap.h",
            "pcap/sll.h",
            "pcap/vlan.h",
            "linux/netfilter.h",
            "linux/netfilter/nfnetlink.h",
            "linux/netfilter/nfnetlink_log.h",
            "linux/netfilter/nfnetlink_queue.h",
            "linux/usbdevice_fs.h",
            "pcap/usb.h",
            "linux/genetlink.h",
            "linux/nl80211.h",
            "netlink/errno.h",
        ] {
            c += &format!("#include <{header}>\n");
        }
        // The constants of the C files of libpcap.
        for (name, file) in [
            ("MAXIMUM_SNAPLEN", "upstream-libpcap/pcap-int.h"),
            ("MAX_LINKHEADER_SIZE", "upstream-libpcap/pcap-linux.c"),
            ("HDR_LENGTH", "upstream-libpcap/pcap-netfilter-linux.c"),
            ("MAX_GROUP", "upstream-libpcap/pcap-netfilter-linux.c"),
            ("CTRL_VERSION", "upstream-libnl/lib/genl/ctrl.c"),
        ] {
            let define = format!("#define {name}");
            let source = read(file);
            c += source.lines().find(|l| l.starts_with(&define)).expect(name);
            c.push('\n');
        }
        c += &crate::pcap_usb_linux::tests::definitions();
        let mut count = 0;
        for source in [
            include_str!("lib.rs"),
            include_str!("pcap_linux.rs"),
            include_str!("ring.rs"),
            include_str!("findalldevs.rs"),
            include_str!("libnl.rs"),
            include_str!("pcap_netfilter_linux.rs"),
            include_str!("pcap_usb_linux.rs"),
        ] {
            for (name, value) in constants(source) {
                c += &format!("_Static_assert({name} == {value}, \"{name}\");\n");
                count += 1;
            }
        }
        assert!(count > 100, "{count} constants");
        for (record, size) in [
            ("struct sockaddr_ll", size_of::<SockaddrLl>()),
            ("struct ifreq", size_of::<Ifreq>()),
            ("struct packet_mreq", size_of::<PacketMreq>()),
            ("struct tpacket_stats", size_of::<TpacketStats>()),
            ("struct sock_filter", size_of::<SockFilter>()),
            ("struct sock_fprog", size_of::<SockFprog>()),
            ("struct pollfd", size_of::<Pollfd>()),
            ("struct ethtool_ts_info", size_of::<EthtoolTsInfo>()),
        ] {
            c += &format!("_Static_assert(sizeof({record}) == {size}, \"{record}\");\n");
        }
        c += &crate::ring::tests::layout_asserts();
        c += &crate::findalldevs::tests::layout_asserts();
        c += &crate::pcap_netfilter_linux::tests::layout_asserts();
        c += &crate::pcap_usb_linux::tests::layout_asserts();

        let include = concat!(env!("CARGO_MANIFEST_DIR"), "/../../upstream-libpcap");
        let libnl = concat!(env!("CARGO_MANIFEST_DIR"), "/../../upstream-libnl/include");
        let mut cc = Command::new("cc")
            .args(["-fsyntax-only", "-x", "c", "-I", include, "-I", libnl, "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the C compiler");
        cc.stdin.take().unwrap().write_all(c.as_bytes()).unwrap();
        let output = cc.wait_with_output().unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{errors}");
    }

    /// Each `case` of pcap_statustostr with its text, and the numbers of
    /// the names from pcap.h.
    #[test]
    fn statuses_have_the_texts_of_libpcap() {
        let header = read("upstream-libpcap/pcap/pcap.h");
        let number = |name: &str| -> i32 {
            let mut lines = header.lines().map(str::split_whitespace);
            let mut line = lines
                .find(|line| line.clone().take(2).eq(["#define", name]))
                .expect(name);
            line.nth(2).unwrap().parse().expect(name)
        };
        let source = read("upstream-libpcap/pcap.c");
        let start = source.find("\npcap_statustostr(int").expect("the function");
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let mut statuses = Vec::new();
        for case in body.split("case ").skip(1) {
            let (name, rest) = case.split_once(':').unwrap();
            let text = rest.split('"').nth(1).unwrap();
            let status = if name == "0" { 0 } else { number(name) };
            assert_eq!(statustostr(status), text, "{name}");
            statuses.push(status);
        }
        statuses.sort_unstable();
        assert_eq!(statuses, (-13..=3).collect::<Vec<_>>());
        assert_eq!(statustostr(-99), "Unknown error: -99");
        assert_eq!(statustostr(7), "Unknown warning: 7");
    }

    /// pcap-linux.c, get_mac80211_phydev: an interface that is missing is
    /// an error, one without phy80211 has no monitor mode.
    #[test]
    fn monitor_mode_needs_an_interface_of_mac80211() {
        let source = read("upstream-libpcap/pcap-linux.c");
        assert!(source.contains("\"%s: %s doesn't exist\",\n\t\t\t\t\t    device, pathstr);"));
        assert!(source.contains("\"/sys/class/net/%s/phy80211\", device)"));
        assert_eq!(
            get_mac80211_phydev(b"nosuch0"),
            Err((
                PCAP_ERROR_NO_SUCH_DEVICE,
                "nosuch0: /sys/class/net/nosuch0 doesn't exist".to_owned()
            ))
        );
        assert_eq!(can_set_rfmon(b"nosuch0"), PCAP_ERROR_NO_SUCH_DEVICE);
        assert_eq!(get_mac80211_phydev(b"lo"), Ok(false));
        assert_eq!(can_set_rfmon(b"lo"), 0);
        assert_eq!(can_set_rfmon(b"any"), 0);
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
        let fixed = fix_program(&program, DLT_LINUX_SLL, true).unwrap();
        assert_eq!(fixed[0].k, SKF_AD_OFF + SKF_AD_PROTOCOL);
        assert_eq!(fixed[1].k, 0x800);
        assert_eq!(fixed[2].k, 7);
        assert_eq!(fixed[3].k, 1);
        let fixed = fix_program(&[(0x28, 0, 0, 0), (0x20, 0, 0, 4)], DLT_LINUX_SLL2, true).unwrap();
        assert_eq!(fixed[0].k, SKF_AD_OFF + SKF_AD_PROTOCOL);
        assert_eq!(fixed[1].k, SKF_AD_OFF + SKF_AD_IFINDEX);
        // The address in the cooked header has no ancillary load.
        assert!(fix_program(&[(0x20, 0, 0, 6)], DLT_LINUX_SLL, true).is_none());
        // Without a cooked header nothing moves.
        assert_eq!(fix_program(&program, DLT_EN10MB, false).unwrap()[0].k, 14);
    }

    /// fix_dlt_can_socketcan, on a little-endian machine.
    #[test]
    fn programs_on_can_load_the_bytes_of_the_kernel() {
        // ldb [0], ldxb 4*([2]&0xf), ldb [4], ld [4], ret
        let program = [
            (0x30, 0, 0, 0),
            (0xb1, 0, 0, 2),
            (0x30, 0, 0, 4),
            (0x20, 0, 0, 4),
            (0x06, 0, 0, 1),
        ];
        let fixed = fix_program(&program, DLT_CAN_SOCKETCAN, false).unwrap();
        let ks: Vec<u32> = fixed.iter().map(|i| i.k).collect();
        assert_eq!(ks, [3, 1, 4, 4, 1]);
        for op in [0x28, 0x20, 0x50, 0x48, 0x40] {
            assert!(fix_program(&[(op, 0, 0, 3)], DLT_CAN_SOCKETCAN, false).is_none());
            assert!(fix_program(&[(op, 0, 0, 4)], DLT_CAN_SOCKETCAN, false).is_some());
        }
    }

    /// pcap_handle_packet_mmap, on a little-endian machine.
    #[test]
    fn can_headers_are_those_of_dlt_can_socketcan() {
        let frame = [0x23, 0x01, 0, 0x80, 0x88, 0x04, 0, 0, 1, 2, 3, 4];
        let mut cc = frame;
        fix_can_header(&mut cc, LINUX_SLL_P_CAN);
        assert_eq!(cc, [0x80, 0, 0x01, 0x23, 0x08, 0, 0, 0, 1, 2, 3, 4]);
        let mut fd = frame;
        fix_can_header(&mut fd, LINUX_SLL_P_CANFD);
        assert_eq!(fd[4..6], [0x08, 0x04]);
        let mut xl = [0x23, 0x01, 0, 0x80, 0, 0, 0x40, 0, 1, 2, 3, 4];
        fix_can_header(&mut xl, LINUX_SLL_P_CANXL);
        assert_eq!(xl, [0x80, 0, 0x01, 0x23, 0x80, 0, 0x40, 0, 1, 2, 3, 4]);
        // Another protocol keeps the flags.
        let mut other = frame;
        fix_can_header(&mut other, 0x0004);
        assert_eq!(other[..4], [0x80, 0, 0x01, 0x23]);
        assert_eq!(other[4..], frame[4..]);
    }

    #[test]
    fn hardware_types_map_as_in_libpcap() {
        let map = |arptype, device: &[u8]| map_arphrd_to_dlt(arptype, device).unwrap();
        assert_eq!(map(ARPHRD_LOOPBACK, b"lo"), (DLT_EN10MB, vec![]));
        assert_eq!(map(ARPHRD_NONE, b"wg0"), (DLT_RAW, vec![]));
        assert_eq!(map(ARPHRD_PPP, b"ppp0"), (DLT_LINUX_SLL, vec![]));
        assert_eq!(map(ARPHRD_ETHER, b"cdma_rmnet0"), (DLT_RAW, vec![]));
        assert_eq!(
            map(ARPHRD_ETHER, b"nosuch0"),
            (DLT_EN10MB, vec![DLT_EN10MB, DLT_DOCSIS])
        );
        assert_eq!(map(ARPHRD_FCAL, b"fc0").1.len(), 3);
        assert_eq!(map(519, b"rmnet0"), (-1, vec![]));
    }

    /// The values of the `#define`s of a C source whose names start with
    /// `prefix`.
    fn defines(source: &str, prefix: &str) -> std::collections::HashMap<String, u32> {
        let mut found = std::collections::HashMap::new();
        for line in source.lines() {
            let mut words = line.split_whitespace();
            if words.next() != Some("#define") {
                continue;
            }
            let (Some(name), Some(value)) = (words.next(), words.next()) else {
                continue;
            };
            let value = match value.strip_prefix("0x").or(value.strip_prefix("0X")) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => value.parse(),
            };
            if let (true, Ok(value)) = (name.starts_with(prefix), value) {
                found.insert(name.to_owned(), value);
            }
        }
        found
    }

    /// Each `case` of map_arphrd_to_dlt gives the link-layer type that its
    /// first assignment gives in libpcap.
    #[test]
    fn the_hardware_types_are_those_of_libpcap() {
        let source = read("upstream-libpcap/pcap-linux.c");
        let dlt = defines(&read("upstream-libpcap/pcap/dlt.h"), "DLT_");
        let if_arp = std::fs::read_to_string("/usr/include/linux/if_arp.h").unwrap();
        let mut arphrd = defines(&if_arp, "ARPHRD_");
        arphrd.extend(defines(&source, "ARPHRD_"));
        let start = source.find("map_arphrd_to_dlt(pcap_t *handle").unwrap();
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let mut labels = Vec::new();
        let mut checked = 0;
        for line in body.lines().map(str::trim) {
            if let Some(label) = line.strip_prefix("case ").and_then(|l| l.strip_suffix(':')) {
                labels.push(label);
            } else if let Some(name) = line
                .strip_prefix("handle->linktype = ")
                .and_then(|l| l.strip_suffix(';'))
            {
                // The first case gives Ethernet to all but cdma_rmnet.
                for label in labels.drain(..).filter(|&l| l != "ARPHRD_ETHER") {
                    let value = label.parse().unwrap_or_else(|_| arphrd[label]);
                    let expected = dlt[name] as i32;
                    let device = b"nosuch0";
                    let arptype = u16::try_from(value).unwrap();
                    assert_eq!(
                        map_arphrd_to_dlt(arptype, device).unwrap().0,
                        expected,
                        "{label}"
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 39);
    }

    /// The tags of dsa_protos have the link-layer types of libpcap.
    #[test]
    fn the_tags_of_dsa_are_those_of_libpcap() {
        let source = read("upstream-libpcap/pcap-linux.c");
        let dlt = defines(&read("upstream-libpcap/pcap/dlt.h"), "DLT_");
        let table = &source[source.find("} dsa_protos[] = {").unwrap()..];
        let table = &table[..table.find("\n};").unwrap()];
        let mut count = 0;
        for entry in table.split("{ \"").skip(1) {
            let (name, rest) = entry.split_once('"').unwrap();
            let linktype = rest
                .trim_start_matches(", ")
                .split_whitespace()
                .next()
                .unwrap();
            assert_eq!(
                dsa_proto_linktype(name.as_bytes()),
                dlt[linktype] as i32,
                "{name}"
            );
            count += 1;
        }
        assert_eq!(count, 27);
        assert_eq!(dsa_proto_linktype(b"unknown"), DLT_DEBUG_ONLY);
    }

    /// A capture that reads a ring of the test.
    fn capture(ring: Ring, linktype: i32, cooked: bool) -> Linux {
        let socket = || new_socket(AF_INET, SOCK_DGRAM).unwrap();
        let active = Active {
            fd: socket(),
            event: socket(),
            linktype,
            dlt_list: Vec::new(),
            cooked,
            snapshot: 100,
            nano: false,
            vlan_offset: vlan_offset(linktype),
            ifindex: 2,
            lo_ifindex: 1,
            promisc: false,
            sysfs_dropped: Cell::new(0),
            stats: Cell::default(),
            netdown: false,
            userland: None,
            filter_in_userland: false,
            blocks_to_filter_in_userland: 0,
            ring,
            buf: Vec::new(),
        };
        Linux {
            device: b"test0".to_vec(),
            settings: Settings::default(),
            errbuf: String::new(),
            direction: 0,
            tstamp_types: Vec::new(),
            mondevice: None,
            must_delete: None,
            active: Some(active),
        }
    }

    /// The tests that read a capture or stop one share the flags of the
    /// process, so they run one at a time.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn next(capture: &mut Linux) -> (Header, Vec<u8>) {
        let _serial = serial();
        match capture.next_packet() {
            Next::Packet(header, data) => (header, data.to_vec()),
            Next::Break => panic!("break"),
            Next::Wake => panic!("wake"),
            Next::Error(text) => panic!("{text}"),
        }
    }

    /// wait_readable ends with data, with break_loop and with wake, as the
    /// poll of pcap_wait_for_frames_mmap does. A break for another capture
    /// stays with that capture.
    #[test]
    fn waits_end_with_data_break_or_wake() {
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let later = |f: fn()| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                f();
            })
        };
        let _serial = serial();
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let event = new_event().unwrap();
        let (fd, ev) = (theirs.as_raw_fd(), event.as_raw_fd());
        interrupt::set(ev);
        ours.write_all(b"x").unwrap();
        assert_eq!(wait_readable(fd, ev), Ok(Wait::Ready));
        theirs.read_exact(&mut [0]).unwrap();

        let stopper = later(break_loop);
        assert_eq!(wait_readable(fd, ev), Ok(Wait::Break));
        stopper.join().unwrap();
        assert!(!interrupt::take(ev));
        break_loop();
        let other = new_event().unwrap();
        assert!(!interrupt::take(other.as_raw_fd()));
        assert!(interrupt::take(ev));

        let waker = later(crate::wake);
        assert_eq!(wait_readable(fd, ev), Ok(Wait::Wake));
        waker.join().unwrap();
        assert!(crate::take_wake());
        assert!(!crate::take_wake());

        interrupt::clear(ev);
        break_loop();
        assert!(!interrupt::take(ev));
    }

    #[test]
    fn a_vlan_tag_goes_back_into_the_packet() {
        for v3 in [false, true] {
            let mut ring = Ring::fake(v3, 2);
            let data: Vec<u8> = (1..=16).collect();
            let mut sent = Sent::new(&data);
            (sent.tci, sent.len) = (0x0123, 1000);
            ring.fill(0, &[sent]);
            // The tag makes the packet longer than the snapshot.
            let mut sent = Sent::new(&[9; 100]);
            sent.tci = 1;
            ring.fill(1, &[sent]);
            let mut capture = capture(ring, DLT_EN10MB, false);
            let (header, packet) = next(&mut capture);
            assert_eq!((header.sec, header.frac), (1_700_000_000, 123_456));
            assert_eq!((header.caplen, header.len), (20, 1004));
            assert_eq!(
                packet,
                [
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x81, 0, 0x01, 0x23, 13, 14, 15, 16
                ]
            );
            let (header, _) = next(&mut capture);
            assert_eq!((header.caplen, header.len), (100, 104));
        }
    }

    #[test]
    fn a_cooked_packet_has_its_header() {
        let mut ring = Ring::fake(true, 1);
        let mut sent = Sent::new(&[0x45; 30]);
        sent.sll = [17, 0, 8, 0, 7, 0, 0, 0, 1, 0, 4, 6, 1, 2, 3, 4, 5, 6, 0, 0];
        ring.fill(0, &[sent]);
        let mut capture = capture(ring, DLT_LINUX_SLL2, true);
        let (header, packet) = next(&mut capture);
        assert_eq!((header.caplen, header.len), (50, 50));
        assert_eq!(
            packet[..21],
            [
                8, 0, 0, 0, 0, 0, 0, 7, 0, 1, 4, 6, 1, 2, 3, 4, 5, 6, 0, 0, 0x45
            ]
        );
    }

    /// The program filters the blocks from before the filter, and the kernel
    /// the later ones, so what is in them comes through as it is.
    #[test]
    fn the_program_filters_the_first_blocks() {
        let mut ring = Ring::fake(true, 3);
        let mut tagged = Sent::new(&[1; 40]);
        (tagged.tci, tagged.len) = (0x2007, 60);
        tagged.sll = [17, 0, 8, 0, 7, 0, 0, 0, 1, 0, 4, 6, 1, 2, 3, 4, 5, 6, 0, 0];
        ring.fill(0, &[Sent::new(&[2; 40]), tagged, Sent::new(&[1; 40])]);
        ring.fill(1, &[Sent::new(&[2; 41])]);
        let mut capture = capture(ring, DLT_EN10MB, false);
        let a = capture.active.as_mut().unwrap();
        a.userland = Some(Box::new(|data, len, info| {
            let info = info.unwrap();
            data == [1; 40]
                && len == 60
                && (info.pkttype, info.ifindex, info.vlan_tci) == (4, 7, Some(0x2007))
        }));
        a.filter_in_userland = true;
        a.blocks_to_filter_in_userland = 1;
        assert_eq!(next(&mut capture).0.len, 64);
        assert_eq!(next(&mut capture).1, [2; 41]);
    }
}
