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

//! The ring of received packets that the kernel shares with a packet socket,
//! as create_ring and the reading functions of pcap-linux.c use it. The
//! kernel fills blocks of packets with TPACKET_V3, and one frame for each
//! packet with TPACKET_V2, which gives a packet as soon as it arrives.
//!
//! The memory belongs to the kernel or to the program by a status word in
//! it. All access goes through [`Map`], which checks the bounds, and a
//! packet is copied out before its place goes back to the kernel.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::os::fd::RawFd;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::pcap_linux::{
    DLT_EN10MB, EINVAL, ENOMEM, ENOPROTOOPT, EOPNOTSUPP, EPERM, HEADROOM, IFNAMSIZ,
    MAXIMUM_SNAPLEN, SLL2_HDR_LEN, SOCK_DGRAM, SOL_PACKET, SOL_SOCKET, SockaddrLl, VLAN_TAG_LEN,
    copy_name, errmsg, errno, get_option, ifr_field, ifreq_ioctl, set_option,
};
use crate::scan::strtol;
use crate::{PCAP_ERROR, PCAP_ERROR_PERM_DENIED};

// linux/if_packet.h.
const PACKET_RX_RING: c_int = 5;
const PACKET_VERSION: c_int = 10;
const PACKET_HDRLEN: c_int = 11;
const PACKET_RESERVE: c_int = 12;
const TPACKET_V2: c_int = 1;
const TPACKET_V3: c_int = 2;
const TPACKET_ALIGNMENT: u32 = 16;
const TP_STATUS_KERNEL: u32 = 0;
const TP_STATUS_VLAN_VALID: u32 = 0x10;
const TP_STATUS_VLAN_TPID_VALID: u32 = 0x40;

// linux/if_ether.h, asm-generic/socket.h and asm-generic/mman-common.h.
const ETH_P_8021Q: u16 = 0x8100;
const SO_TYPE: c_int = 3;
pub(crate) const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
pub(crate) const MAP_SHARED: c_int = 0x01;

// linux/sockios.h and linux/ethtool.h.
const SIOCGIFMTU: c_ulong = 0x8921;
pub(crate) const SIOCETHTOOL: c_ulong = 0x8946;

/// A command of SIOCETHTOOL that reads a struct ethtool_value. Other
/// commands write more than that struct, so [`ethtool`] takes only these.
#[derive(Clone, Copy)]
pub(crate) struct EthtoolGet(u32);

impl EthtoolGet {
    pub(crate) const GLINK: Self = Self(0xa);
    const GTSO: Self = Self(0x1e);
    const GUFO: Self = Self(0x21);
    const GGSO: Self = Self(0x23);
    const GFLAGS: Self = Self(0x25);
    const GGRO: Self = Self(0x2b);
}

const ETH_FLAG_LRO: u32 = 0x8000;

/// pcap-linux.c, the room for a link-layer header in a frame.
const MAX_LINKHEADER_SIZE: u32 = 256;

/// linux/if_packet.h, struct tpacket_block_desc, where the fields are.
mod block {
    pub(super) const STATUS: usize = 8;
    pub(super) const NUM_PKTS: usize = 12;
    pub(super) const OFFSET_TO_FIRST_PKT: usize = 16;
}

/// Where the fields of the header of a packet are, struct tpacket2_hdr or
/// struct tpacket3_hdr.
struct Fields {
    status: usize,
    len: usize,
    snaplen: usize,
    mac: usize,
    sec: usize,
    nsec: usize,
    /// 16 bits in V2 and 32 in V3, whose low half is read.
    vlan_tci: usize,
    vlan_tpid: usize,
}

const FIELDS_V2: Fields = Fields {
    status: 0,
    len: 4,
    snaplen: 8,
    mac: 12,
    sec: 16,
    nsec: 20,
    vlan_tci: 24,
    vlan_tpid: 26,
};

const FIELDS_V3: Fields = Fields {
    status: 20,
    len: 16,
    snaplen: 12,
    mac: 24,
    sec: 4,
    nsec: 8,
    vlan_tci: 32,
    vlan_tpid: 36,
};

/// linux/if_packet.h, struct tpacket_req3. The kernel reads the first four
/// fields for TPACKET_V2.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TpacketReq3 {
    block_size: c_uint,
    block_nr: c_uint,
    frame_size: c_uint,
    frame_nr: c_uint,
    retire_blk_tov: c_uint,
    sizeof_priv: c_uint,
    feature_req_word: c_uint,
}

/// linux/ethtool.h, struct ethtool_value.
#[repr(C)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

/// net/if.h, struct ifreq with ifr_data.
#[repr(C)]
struct IfreqData {
    name: [u8; IFNAMSIZ],
    data: *mut c_void,
    rest: [u8; 16],
}

/// linux/net_tstamp.h, struct hwtstamp_config.
#[repr(C)]
struct HwtstampConfig {
    flags: c_int,
    tx_type: c_int,
    rx_filter: c_int,
}

// linux/sockios.h, linux/if_packet.h, linux/net_tstamp.h and pcap/pcap.h,
// for the time stamps of the adapter.
const SIOCSHWTSTAMP: c_ulong = 0x89b0;
const PACKET_TIMESTAMP: c_int = 17;
const HWTSTAMP_TX_ON: c_int = 1;
pub(crate) const HWTSTAMP_FILTER_ALL: c_int = 1;
pub(crate) const SOF_TIMESTAMPING_SOFTWARE: u32 = 0x10;
pub(crate) const SOF_TIMESTAMPING_SYS_HARDWARE: u32 = 0x20;
pub(crate) const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 0x40;
pub(crate) const PCAP_TSTAMP_HOST: i32 = 0;
pub(crate) const PCAP_TSTAMP_ADAPTER: i32 = 3;
pub(crate) const PCAP_TSTAMP_ADAPTER_UNSYNCED: i32 = 4;
pub(crate) const PCAP_WARNING_TSTAMP_TYPE_NOTSUP: i32 = 3;
const ERANGE: i32 = 34;

/// sys/utsname.h, struct utsname of Linux.
#[repr(C)]
struct Utsname([[u8; 65]; 6]);

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn getpagesize() -> c_int;
    fn uname(name: *mut c_char) -> c_int;
}

/// The release, the version and the machine of uname.
fn kernel_names() -> Option<[Vec<u8>; 3]> {
    let mut name = Utsname([[0; 65]; 6]);
    // SAFETY: the structure has the size of struct utsname.
    if unsafe { uname(ptr::from_mut(&mut name).cast()) } == -1 {
        return None;
    }
    let [_, _, release, version, machine, _] = name.0;
    Some([release, version, machine].map(|text| {
        text.iter()
            .copied()
            .take_while(|&byte| byte != 0)
            .collect::<Vec<u8>>()
    }))
}

/// pcap-linux.c, has_broken_tpacket_v3: whether the poll of a kernel of
/// this release misses packets of TPACKET_V3, as before 3.19.
fn broken_tpacket_v3(release: &[u8]) -> bool {
    // sscanf with "%ld.%ld%n", and the version ends with a dot or the text.
    let (major, at) = strtol(release, 10);
    let rest = release.get(at..).and_then(|rest| rest.strip_prefix(b"."));
    let Some(rest) = rest.filter(|_| at > 0) else {
        return true;
    };
    let (minor, len) = strtol(rest, 10);
    if len == 0 || !matches!(rest.get(len), None | Some(b'.')) {
        return true;
    }
    major < 3 || (major == 3 && minor < 19)
}

/// The size of a page of memory.
pub(crate) fn page_size() -> u32 {
    // SAFETY: getpagesize takes no arguments.
    u32::try_from(unsafe { getpagesize() }).unwrap_or(4096)
}

/// The memory that the kernel shares, unmapped when it is dropped.
pub(crate) struct Map {
    base: NonNull<u8>,
    len: usize,
    /// Whether the program may write to the memory, which the status words
    /// need.
    writable: bool,
}

impl Map {
    /// A mapping that the program reads and writes.
    fn new(fd: RawFd, flags: c_int, len: usize) -> Result<Map, i32> {
        Map::with_protection(fd, PROT_READ | PROT_WRITE, flags, len)
    }

    pub(crate) fn with_protection(
        fd: RawFd,
        prot: c_int,
        flags: c_int,
        len: usize,
    ) -> Result<Map, i32> {
        // SAFETY: the system picks the address, so no memory of the program
        // is replaced.
        let base = unsafe { mmap(ptr::null_mut(), len, prot, flags, fd, 0) };
        match NonNull::new(base.cast::<u8>()) {
            // MAP_FAILED is -1.
            Some(base) if base.as_ptr().addr() != usize::MAX => Ok(Map {
                base,
                len,
                writable: prot & PROT_WRITE != 0,
            }),
            _ => Err(errno()),
        }
    }

    /// Copies bytes out of the memory. False when they are not all in it.
    pub(crate) fn copy(&self, at: usize, to: &mut [u8]) -> bool {
        if at.checked_add(to.len()).is_none_or(|end| end > self.len) {
            return false;
        }
        // SAFETY: the range is inside the mapping, and `to` is memory of
        // the program outside it.
        unsafe { ptr::copy_nonoverlapping(self.base.as_ptr().add(at), to.as_mut_ptr(), to.len()) };
        true
    }

    fn field<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        self.copy(at, &mut bytes).then_some(bytes)
    }

    fn u32_at(&self, at: usize) -> Option<u32> {
        self.field(at).map(u32::from_ne_bytes)
    }

    fn u16_at(&self, at: usize) -> Option<u16> {
        self.field(at).map(u16::from_ne_bytes)
    }

    /// The status word that says who owns a part of the memory.
    fn status(&self, at: usize) -> Option<&AtomicU32> {
        if !self.writable
            || !at.is_multiple_of(4)
            || at.checked_add(4).is_none_or(|end| end > self.len)
        {
            return None;
        }
        // SAFETY: the word is inside a mapping that the program may write,
        // which starts at a page, so it is aligned. The kernel changes it
        // atomically.
        Some(unsafe { AtomicU32::from_ptr(self.base.as_ptr().add(at).cast()) })
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: the mapping is this one, and no reference to it is left.
        unsafe { munmap(self.base.as_ptr().cast(), self.len) };
    }
}

/// What the ring needs to know of the capture.
pub(crate) struct Request<'a> {
    pub(crate) device: &'a [u8],
    pub(crate) linktype: i32,
    pub(crate) cooked: bool,
    pub(crate) snapshot: i32,
    /// Give each packet as soon as it arrives.
    pub(crate) immediate: bool,
    /// The time in milliseconds after which a block that is not full comes.
    pub(crate) timeout: i32,
    /// The size of the ring in bytes, above 0.
    pub(crate) buffer_size: i32,
    /// pcap_set_tstamp_type, when it was called.
    pub(crate) tstamp_type: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    V2,
    V3,
}

/// The ring of pcap-linux.c.
pub(crate) struct Ring {
    map: Map,
    version: Version,
    /// The length of the header of a packet, tp_hdrlen.
    hdrlen: usize,
    block_size: usize,
    frames_per_block: usize,
    frame_size: usize,
    /// The number of frames, the `cc` of the handle. A frame of TPACKET_V3
    /// is a block of packets.
    frames: usize,
    /// The current frame.
    offset: usize,
    /// The current packet of a block and the number of packets left in it,
    /// current_packet and packets_left.
    current: Option<(usize, u32)>,
    /// The time for poll to wait, or -1 for ever.
    poll_timeout: c_int,
}

/// The header of a packet in the ring. The packet itself is copied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) len: u32,
    pub(crate) snaplen: usize,
    pub(crate) sec: u32,
    pub(crate) nsec: u32,
    /// The tag that the kernel took out of the packet and its Ethernet type.
    pub(crate) vlan: Option<(u16, u16)>,
    pub(crate) sll: SockaddrLl,
}

const fn align(n: u32) -> u32 {
    n.next_multiple_of(TPACKET_ALIGNMENT)
}

/// The size of struct sockaddr_ll, which follows the header of a packet.
const SOCKADDR_LL_LEN: u32 = 20;

impl Ring {
    /// pcap-linux.c, setup_mmapped with prepare_tpacket_socket and
    /// create_ring. Gives the ring with the status of create_ring, 0 or a
    /// warning.
    pub(crate) fn new(fd: RawFd, request: &Request) -> Result<(Ring, i32), (i32, String)> {
        let error = |text| (PCAP_ERROR, text);
        let (version, hdrlen) = prepare(fd, request.immediate).map_err(error)?;
        let mut reserve = VLAN_TAG_LEN;
        if request.cooked {
            reserve += SLL2_HDR_LEN - 16;
        }
        let reserve = u32::try_from(reserve).unwrap_or_default();
        set_option(fd, SOL_PACKET, PACKET_RESERVE, &reserve)
            .map_err(|e| error(errmsg(e, "setsockopt (PACKET_RESERVE)")))?;
        let frame_size = match version {
            Version::V3 => u32::try_from(MAXIMUM_SNAPLEN).unwrap_or_default(),
            Version::V2 => {
                let data = frame_data(fd, request).map_err(error)?;
                let mut kind: c_int = 0;
                get_option(fd, SOL_SOCKET, SO_TYPE, &mut kind)
                    .map_err(|e| error(errmsg(e, "getsockopt (SO_TYPE)")))?;
                frame_size_v2(hdrlen, reserve, kind == SOCK_DGRAM, data)
            }
        };
        let status = match request.tstamp_type {
            Some(PCAP_TSTAMP_ADAPTER) => adapter_time_stamps(fd, request.device, true)?,
            Some(PCAP_TSTAMP_ADAPTER_UNSYNCED) => adapter_time_stamps(fd, request.device, false)?,
            _ => 0,
        };
        let page = page_size();
        let buffer_size = u32::try_from(request.buffer_size).unwrap_or_default();
        let mut req = layout(page, frame_size, buffer_size, request.timeout);
        let frames_per_block = req.block_size / req.frame_size;
        loop {
            req.block_nr = req.frame_nr / frames_per_block;
            req.frame_nr = req.block_nr * frames_per_block;
            match set_option(fd, SOL_PACKET, PACKET_RX_RING, &req) {
                Ok(()) => break,
                // A smaller ring can fit into the memory of the kernel.
                Err(ENOMEM) if req.block_nr > 1 => {
                    req.frame_nr -= if req.frame_nr < 20 {
                        1
                    } else {
                        req.frame_nr / 20
                    };
                }
                Err(e) => return Err(error(errmsg(e, "can't create rx ring on packet socket"))),
            }
        }
        // The kernel frees the ring with the socket, so an error needs no
        // destroy_ring.
        let len = req.block_nr as usize * req.block_size as usize;
        let map =
            Map::new(fd, MAP_SHARED, len).map_err(|e| error(errmsg(e, "can't mmap rx ring")))?;
        let broken = kernel_names().is_none_or(|[release, ..]| broken_tpacket_v3(&release));
        let ring = Ring {
            map,
            version,
            hdrlen: hdrlen as usize,
            block_size: req.block_size as usize,
            frames_per_block: frames_per_block as usize,
            frame_size: req.frame_size as usize,
            frames: req.frame_nr as usize,
            offset: 0,
            current: None,
            poll_timeout: poll_timeout(version, request.timeout, broken),
        };
        Ok((ring, status))
    }

    pub(crate) fn poll_timeout(&self) -> c_int {
        self.poll_timeout
    }

    /// Where a frame starts, RING_GET_FRAME_AT.
    fn frame_at(&self, frame: usize) -> usize {
        frame / self.frames_per_block * self.block_size
            + frame % self.frames_per_block * self.frame_size
    }

    /// The word that says who owns a frame.
    fn owner(&self, frame: usize) -> Option<&AtomicU32> {
        let at = self.frame_at(frame);
        self.map.status(match self.version {
            Version::V2 => at + FIELDS_V2.status,
            Version::V3 => at + block::STATUS,
        })
    }

    /// Whether the kernel gave a frame to the program, packet_mmap_acquire.
    fn owned(&self, frame: usize) -> bool {
        self.owner(frame)
            .is_some_and(|status| status.load(Ordering::Acquire) != TP_STATUS_KERNEL)
    }

    /// Whether [`Ring::read`] has a packet or an empty block to read.
    pub(crate) fn ready(&self) -> bool {
        self.current.is_some() || self.owned(self.offset)
    }

    /// The number of frames that may have packets which came in before a new
    /// filter, blocks_to_filter_in_userland of pcap_setfilter_linux.
    pub(crate) fn frames_before_filter(&self) -> usize {
        let before = |offset: usize| offset.checked_sub(1).unwrap_or(self.frames - 1);
        let mut offset = before(self.offset);
        let mut n = 0;
        while n < self.frames {
            offset = before(offset);
            if self.owned(offset) {
                break;
            }
            n += 1;
        }
        self.frames - n.saturating_sub(1)
    }

    /// Copies the current packet into the buffer after HEADROOM. `cooked` is
    /// the length of the cooked header that goes before it. None for a block
    /// without packets. [`Ring::advance`] goes on after either.
    pub(crate) fn read(
        &mut self,
        cooked: usize,
        buf: &mut Vec<u8>,
    ) -> Result<Option<Frame>, String> {
        let start = self.frame_at(self.offset);
        let (at, fields) = match self.version {
            Version::V2 => (start, &FIELDS_V2),
            Version::V3 => {
                let current = match self.current {
                    Some(current) => current,
                    None => {
                        let word = |field| self.map.u32_at(start + field).unwrap_or_default();
                        let first = word(block::OFFSET_TO_FIRST_PKT) as usize;
                        (start + first, word(block::NUM_PKTS))
                    }
                };
                self.current = Some(current);
                if current.1 == 0 {
                    return Ok(None);
                }
                (current.0, &FIELDS_V3)
            }
        };
        let result = self.copy_packet(at, fields, cooked, buf);
        if result.is_err() {
            self.current = None;
        }
        result.map(Some)
    }

    /// The checks and the fields of pcap_handle_packet_mmap.
    fn copy_packet(
        &self,
        at: usize,
        fields: &Fields,
        cooked: usize,
        buf: &mut Vec<u8>,
    ) -> Result<Frame, String> {
        let word = |field| self.map.u32_at(at + field).unwrap_or_default();
        let half = |field| self.map.u16_at(at + field).unwrap_or_default();
        let mac = usize::from(half(fields.mac));
        let snaplen = word(fields.snaplen) as usize;
        if mac + snaplen > self.frame_size {
            return Err(corrupted(mac, snaplen, self.frame_size));
        }
        let sll_at = self.hdrlen.next_multiple_of(TPACKET_ALIGNMENT as usize);
        if cooked != 0 && mac < sll_at + SOCKADDR_LL_LEN as usize + cooked {
            return Err("cooked-mode frame doesn't have room for sll header".to_owned());
        }
        let sll = self.map.field(at + sll_at).map(SockaddrLl::from_bytes);
        if buf.len() < HEADROOM + snaplen {
            buf.resize(HEADROOM + snaplen, 0);
        }
        let to = buf.get_mut(HEADROOM..HEADROOM + snaplen);
        let copied = to.is_some_and(|to| self.map.copy(at + mac, to));
        let (Some(sll), true) = (sll, copied) else {
            // The packet does not fit in its frame.
            return Err(corrupted(mac, snaplen, self.frame_size));
        };
        // The low half of the 32-bit field of V3 is first on x86_64 and on
        // aarch64 in little-endian order.
        let tci = match self.version {
            Version::V2 => half(fields.vlan_tci),
            Version::V3 => word(fields.vlan_tci) as u16,
        };
        let tpid = half(fields.vlan_tpid);
        let status = word(fields.status);
        let vlan = (tci != 0 || status & TP_STATUS_VLAN_VALID != 0).then(|| {
            let given = tpid != 0 || status & TP_STATUS_VLAN_TPID_VALID != 0;
            (tci, if given { tpid } else { ETH_P_8021Q })
        });
        Ok(Frame {
            len: word(fields.len),
            snaplen,
            sec: word(fields.sec),
            nsec: word(fields.nsec),
            vlan,
            sll,
        })
    }

    /// Goes to the next packet. True when the packet was the last one of its
    /// frame, which then goes back to the kernel.
    pub(crate) fn advance(&mut self) -> bool {
        if let Some((at, left)) = self.current {
            let next = self.map.u32_at(at).unwrap_or_default() as usize;
            let left = left.saturating_sub(1);
            if left > 0 {
                self.current = Some((at.saturating_add(next), left));
                return false;
            }
            self.current = None;
        }
        if let Some(status) = self.owner(self.offset) {
            status.store(TP_STATUS_KERNEL, Ordering::Release);
        }
        self.offset += 1;
        if self.offset >= self.frames {
            self.offset = 0;
        }
        true
    }
}

/// pcap-linux.c, prepare_tpacket_socket: the version of the ring and the
/// length of the header of its packets.
fn prepare(fd: RawFd, immediate: bool) -> Result<(Version, u32), String> {
    // init_tpacket. None when the kernel does not have the version.
    let init = |version: c_int, name: &str| -> Result<Option<u32>, String> {
        let mut val = version;
        match get_option(fd, SOL_PACKET, PACKET_HDRLEN, &mut val) {
            Ok(()) => {}
            Err(EINVAL) => return Ok(None),
            Err(ENOPROTOOPT) => {
                return Err("Kernel doesn't support memory-mapped capture; a 2.6.27 or later 2.x kernel is required, with CONFIG_PACKET_MMAP specified for 2.x kernels".to_owned());
            }
            Err(e) => {
                return Err(errmsg(
                    e,
                    &format!("can't get {name} header len on packet socket"),
                ));
            }
        }
        set_option(fd, SOL_PACKET, PACKET_VERSION, &version)
            .map_err(|e| errmsg(e, &format!("can't activate {name} on packet socket")))?;
        Ok(Some(u32::try_from(val).unwrap_or_default()))
    };
    if !immediate && let Some(hdrlen) = init(TPACKET_V3, "TPACKET_V3")? {
        return Ok((Version::V3, hdrlen));
    }
    match init(TPACKET_V2, "TPACKET_V2")? {
        Some(hdrlen) => Ok((Version::V2, hdrlen)),
        None => Err(
            "Kernel doesn't support TPACKET_V2; a 2.6.27 or later kernel is required".to_owned(),
        ),
    }
}

/// The largest packet of a frame of TPACKET_V2 in create_ring: the snapshot,
/// limited on Ethernet to what the interface gives.
fn frame_data(fd: RawFd, request: &Request) -> Result<u32, String> {
    let snapshot = u32::try_from(request.snapshot).unwrap_or_default();
    if request.linktype != DLT_EN10MB {
        return Ok(snapshot);
    }
    // iface_get_mtu.
    let mtu = ifreq_ioctl(fd, SIOCGIFMTU, request.device, 0)
        .map(|ifr| i32::from_ne_bytes(ifr_field(&ifr, 0)))
        .map_err(|e| errmsg(e, "SIOCGIFMTU"))?;
    let mtu = u32::try_from(mtu).unwrap_or_default();
    let largest = if offload(fd, request.device)? {
        mtu.max(65535)
    } else {
        mtu
    };
    Ok(snapshot.min(largest.saturating_add(18)))
}

/// pcap-linux.c, iface_get_offload: whether the interface joins or splits
/// packets, so that they can be longer than its MTU.
fn offload(fd: RawFd, device: &[u8]) -> Result<bool, String> {
    let features = [
        (EthtoolGet::GTSO, "ETHTOOL_GTSO", u32::MAX, false),
        (EthtoolGet::GGSO, "ETHTOOL_GGSO", u32::MAX, false),
        (EthtoolGet::GFLAGS, "ETHTOOL_GFLAGS", ETH_FLAG_LRO, false),
        (EthtoolGet::GGRO, "ETHTOOL_GGRO", u32::MAX, false),
        (EthtoolGet::GUFO, "ETHTOOL_GUFO", u32::MAX, true),
    ];
    for (cmd, name, mask, eperm_ok) in features {
        if ethtool_value(fd, device, cmd, name, eperm_ok)? & mask != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// pcap-linux.c, iface_ethtool_flag_ioctl.
fn ethtool_value(
    fd: RawFd,
    device: &[u8],
    cmd: EthtoolGet,
    name: &str,
    eperm_ok: bool,
) -> Result<u32, String> {
    ethtool(fd, device, cmd).or_else(|e| match e {
        EOPNOTSUPP | EINVAL => Ok(0),
        EPERM if eperm_ok => Ok(0),
        e => {
            let device = String::from_utf8_lossy(device);
            let what = format!("{device}: SIOCETHTOOL({name}) ioctl failed");
            Err(errmsg(e, &what))
        }
    })
}

/// The SIOCETHTOOL request of a command with a struct ethtool_value. Gives
/// the value or the errno.
pub(crate) fn ethtool(fd: RawFd, device: &[u8], cmd: EthtoolGet) -> Result<u32, i32> {
    let mut value = EthtoolValue {
        cmd: cmd.0,
        data: 0,
    };
    // SAFETY: SIOCETHTOOL reads the command from a struct ethtool_value, and
    // the commands of EthtoolGet write no more than that struct.
    unsafe { ifreq_data(fd, SIOCETHTOOL, device, &mut value) }?;
    Ok(value.data)
}

/// An ioctl with a struct ifreq whose ifr_data points to `data`. Gives the
/// errno.
///
/// # Safety
///
/// The request reads and writes no more than the size of `T` at `data`.
pub(crate) unsafe fn ifreq_data<T>(
    fd: RawFd,
    request: c_ulong,
    device: &[u8],
    data: &mut T,
) -> Result<(), i32> {
    let mut ifr = IfreqData {
        name: copy_name(device),
        data: ptr::from_mut(data).cast(),
        rest: [0; 16],
    };
    // SAFETY: the request takes a struct ifreq, whose data is valid for the
    // request by the contract of the function, and both outlive the call.
    if unsafe { ioctl(fd, request, ptr::from_mut(&mut ifr)) } == -1 {
        return Err(errno());
    }
    Ok(())
}

/// create_ring, the time stamps of the adapter for all packets with the
/// system clock or without it. Gives 0, or the warning when the adapter has
/// no such time stamps and the packets get those of the host.
fn adapter_time_stamps(fd: RawFd, device: &[u8], synced: bool) -> Result<i32, (i32, String)> {
    let mut config = HwtstampConfig {
        flags: 0,
        tx_type: HWTSTAMP_TX_ON,
        rx_filter: HWTSTAMP_FILTER_ALL,
    };
    // SAFETY: SIOCSHWTSTAMP reads and writes a struct hwtstamp_config.
    match unsafe { ifreq_data(fd, SIOCSHWTSTAMP, device, &mut config) } {
        Ok(()) => {}
        Err(EPERM) => {
            let text = "Attempt to set hardware timestamp failed - CAP_NET_ADMIN may be required";
            return Err((PCAP_ERROR_PERM_DENIED, text.to_owned()));
        }
        Err(EOPNOTSUPP | ERANGE) => return Ok(PCAP_WARNING_TSTAMP_TYPE_NOTSUP),
        Err(e) => return Err((PCAP_ERROR, errmsg(e, "SIOCSHWTSTAMP failed"))),
    }
    let source = if synced {
        SOF_TIMESTAMPING_SYS_HARDWARE
    } else {
        SOF_TIMESTAMPING_RAW_HARDWARE
    };
    let source = c_int::try_from(source).unwrap_or_default();
    set_option(fd, SOL_PACKET, PACKET_TIMESTAMP, &source)
        .map_err(|e| (PCAP_ERROR, errmsg(e, "can't set PACKET_TIMESTAMP")))?;
    Ok(0)
}

/// The size of a frame of TPACKET_V2 in create_ring, which follows
/// tpacket_rcv of the kernel.
fn frame_size_v2(hdrlen: u32, reserve: u32, dgram: bool, data: u32) -> u32 {
    let maclen = if dgram { 0 } else { MAX_LINKHEADER_SIZE };
    let hdrlen = align(hdrlen) + SOCKADDR_LL_LEN;
    let netoff = align(hdrlen + maclen.max(16)) + reserve;
    align(netoff - maclen + data)
}

/// The first request of create_ring, before the number of frames is made to
/// fill the blocks.
fn layout(page: u32, frame_size: u32, buffer_size: u32, timeout: i32) -> TpacketReq3 {
    let mut block_size = page;
    while block_size < frame_size {
        block_size <<= 1;
    }
    TpacketReq3 {
        block_size,
        block_nr: 0,
        frame_size,
        frame_nr: buffer_size.div_ceil(frame_size),
        retire_blk_tov: match u32::try_from(timeout) {
            Ok(0) => u32::MAX,
            Ok(timeout) => timeout,
            Err(_) => 0,
        },
        sizeof_priv: 0,
        feature_req_word: 0,
    }
}

/// pcap-linux.c, set_poll_timeout. TPACKET_V3 ends the poll by its own
/// timeout, except in the kernels where that is broken.
fn poll_timeout(version: Version, timeout: i32, broken: bool) -> c_int {
    let by_block = version == Version::V3;
    match timeout {
        0 if by_block && broken => 1,
        0 => -1,
        1.. if by_block && !broken => -1,
        1.. => timeout,
        _ => 0,
    }
}

/// The error of pcap_handle_packet_mmap for a frame that does not fit.
fn corrupted(mac: usize, snaplen: usize, frame_size: usize) -> String {
    corrupted_text(mac, snaplen, frame_size, kernel_names())
}

/// pcap-linux.c, pcap_handle_packet_mmap: "%.32s" for the release, "%s" for
/// the version and "%.16s" for the machine, and snprintf into the error
/// buffer of PCAP_ERRBUF_SIZE bytes keeps 255 of the message.
fn corrupted_text(
    mac: usize,
    snaplen: usize,
    frame_size: usize,
    names: Option<[Vec<u8>; 3]>,
) -> String {
    const PCAP_ERRBUF_SIZE: usize = 256;
    let mut text = format!(
        "corrupted frame on kernel ring mac offset {mac} + caplen {snaplen} > frame len {frame_size}"
    )
    .into_bytes();
    if let Some([release, version, machine]) = names {
        let cut = |name: &[u8], len| name.get(..len).unwrap_or(name).to_vec();
        text.extend_from_slice(b" (kernel ");
        text.extend(cut(&release, 32));
        text.extend_from_slice(b" version ");
        text.extend(version);
        text.extend_from_slice(b", machine ");
        text.extend(cut(&machine, 16));
        text.push(b')');
    }
    text.truncate(PCAP_ERRBUF_SIZE - 1);
    String::from_utf8_lossy(&text).into_owned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    const MAP_ANONYMOUS: c_int = 0x20;

    /// A packet to put into a ring, as tpacket_rcv of the kernel writes it.
    pub(crate) struct Sent<'a> {
        pub(crate) data: &'a [u8],
        pub(crate) len: u32,
        pub(crate) status: u32,
        pub(crate) tci: u16,
        pub(crate) tpid: u16,
        pub(crate) sll: [u8; 20],
    }

    impl Sent<'_> {
        pub(crate) fn new(data: &[u8]) -> Sent<'_> {
            Sent {
                data,
                len: u32::try_from(data.len()).unwrap(),
                status: 1,
                tci: 0,
                tpid: 0,
                sll: [0; 20],
            }
        }
    }

    /// Where the packet starts after its header in the rings of the tests.
    const MAC: usize = 96;

    impl Map {
        /// Memory of `len` bytes that no kernel shares.
        pub(crate) fn fake(len: usize) -> Map {
            Map::new(-1, MAP_SHARED | MAP_ANONYMOUS, len).unwrap()
        }

        /// Writes as the kernel does.
        pub(crate) fn write(&mut self, at: usize, bytes: &[u8]) {
            assert!(at + bytes.len() <= self.len);
            // SAFETY: the range is inside the mapping.
            unsafe {
                let to = self.base.as_ptr().add(at);
                ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len());
            }
        }
    }

    impl Ring {
        /// A ring in memory that no kernel fills, of blocks of a page.
        pub(crate) fn fake(v3: bool, frames: usize) -> Ring {
            let (version, hdrlen) = if v3 {
                (Version::V3, 48)
            } else {
                (Version::V2, 32)
            };
            Ring {
                map: Map::fake(frames * 4096),
                version,
                hdrlen,
                block_size: 4096,
                frames_per_block: 1,
                frame_size: 4096,
                frames,
                offset: 0,
                current: None,
                poll_timeout: -1,
            }
        }

        fn write(&mut self, at: usize, bytes: &[u8]) {
            self.map.write(at, bytes);
        }

        fn write_packet(&mut self, at: usize, fields: &Fields, sent: &Sent) {
            let snaplen = u32::try_from(sent.data.len()).unwrap();
            self.write(at + fields.len, &sent.len.to_ne_bytes());
            self.write(at + fields.snaplen, &snaplen.to_ne_bytes());
            self.write(at + fields.mac, &(MAC as u16).to_ne_bytes());
            self.write(at + fields.sec, &1_700_000_000_u32.to_ne_bytes());
            self.write(at + fields.nsec, &123_456_789_u32.to_ne_bytes());
            self.write(at + fields.vlan_tci, &sent.tci.to_ne_bytes());
            self.write(at + fields.vlan_tpid, &sent.tpid.to_ne_bytes());
            self.write(at + self.hdrlen, &sent.sll);
            self.write(at + MAC, sent.data);
            // The status is last, since it gives a frame of V2 away.
            self.write(at + fields.status, &sent.status.to_ne_bytes());
        }

        /// Fills a frame as the kernel does and gives it to the program. V2
        /// has one packet in a frame.
        pub(crate) fn fill(&mut self, frame: usize, packets: &[Sent]) {
            let start = self.frame_at(frame);
            if self.version == Version::V2 {
                self.write_packet(start, &FIELDS_V2, &packets[0]);
                return;
            }
            let mut at = start + 48;
            for sent in packets {
                let next = (MAC + sent.data.len()).next_multiple_of(16);
                self.write_packet(at, &FIELDS_V3, sent);
                self.write(at, &u32::try_from(next).unwrap().to_ne_bytes());
                at += next;
            }
            let count = u32::try_from(packets.len()).unwrap();
            self.write(start + block::NUM_PKTS, &count.to_ne_bytes());
            self.write(start + block::OFFSET_TO_FIRST_PKT, &48_u32.to_ne_bytes());
            self.write(start + block::STATUS, &1_u32.to_ne_bytes());
        }
    }

    /// The first byte of each packet that the ring gives, with whether its
    /// frame went back.
    fn drain(ring: &mut Ring) -> Vec<(Option<u8>, bool)> {
        let mut buf = Vec::new();
        let mut got = Vec::new();
        while ring.ready() {
            let frame = ring.read(0, &mut buf).unwrap();
            got.push((frame.map(|_| buf[HEADROOM]), ring.advance()));
        }
        got
    }

    #[test]
    fn a_block_goes_back_after_its_last_packet() {
        let mut ring = Ring::fake(true, 3);
        assert!(!ring.ready());
        ring.fill(0, &[Sent::new(&[1; 60]), Sent::new(&[2; 61])]);
        ring.fill(1, &[]);
        ring.fill(2, &[Sent::new(&[3])]);
        assert_eq!(
            drain(&mut ring),
            [
                (Some(1), false),
                (Some(2), true),
                (None, true),
                (Some(3), true)
            ]
        );
        // The ring goes on at its start.
        assert_eq!(ring.offset, 0);
        ring.fill(0, &[Sent::new(&[4])]);
        assert_eq!(drain(&mut ring), [(Some(4), true)]);
    }

    #[test]
    fn a_frame_of_v2_has_one_packet() {
        let mut ring = Ring::fake(false, 2);
        ring.fill(0, &[Sent::new(&[1; 60])]);
        ring.fill(1, &[Sent::new(&[2; 60])]);
        assert_eq!(drain(&mut ring), [(Some(1), true), (Some(2), true)]);
        assert!(!ring.ready());
    }

    #[test]
    fn a_packet_has_the_fields_of_its_header() {
        for v3 in [false, true] {
            let mut ring = Ring::fake(v3, 1);
            let mut sent = Sent::new(&[7; 60]);
            sent.len = 1514;
            sent.status = 1 | TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID;
            sent.tci = 0x2007;
            sent.tpid = 0x88a8;
            sent.sll = [17, 0, 8, 0, 3, 0, 0, 0, 1, 0, 4, 6, 1, 2, 3, 4, 5, 6, 0, 0];
            ring.fill(0, &[sent]);
            let mut buf = Vec::new();
            let frame = ring.read(0, &mut buf).unwrap().unwrap();
            assert_eq!(
                (frame.len, frame.snaplen, frame.sec, frame.nsec, frame.vlan),
                (1514, 60, 1_700_000_000, 123_456_789, Some((0x2007, 0x88a8)))
            );
            assert_eq!(buf[HEADROOM..], [7; 60]);
            let sll = frame.sll;
            assert_eq!(
                (sll.protocol.to_be(), sll.ifindex, sll.hatype, sll.pkttype),
                (0x0800, 3, 1, 4)
            );
            assert_eq!((sll.halen, sll.addr), (6, [1, 2, 3, 4, 5, 6, 0, 0]));
        }
    }

    /// VLAN_VALID and VLAN_TPID of pcap-linux.c.
    #[test]
    fn a_tag_needs_a_value_or_its_flag() {
        let vlan = |status, tci, tpid| {
            let mut ring = Ring::fake(true, 1);
            let mut sent = Sent::new(&[0; 60]);
            (sent.status, sent.tci, sent.tpid) = (status, tci, tpid);
            ring.fill(0, &[sent]);
            ring.read(0, &mut Vec::new()).unwrap().unwrap().vlan
        };
        assert_eq!(vlan(1, 0, 0), None);
        assert_eq!(vlan(1, 0, 0x88a8), None);
        assert_eq!(vlan(1, 5, 0), Some((5, 0x8100)));
        assert_eq!(vlan(0x11, 0, 0), Some((0, 0x8100)));
        assert_eq!(vlan(0x51, 0, 0), Some((0, 0)));
    }

    #[test]
    fn only_a_writable_mapping_has_status_words() {
        let map = Map::with_protection(-1, PROT_READ, MAP_SHARED | MAP_ANONYMOUS, 4096).unwrap();
        assert!(map.status(0).is_none());
        let map = Map::fake(4096);
        assert!(map.status(0).is_some());
        assert!(map.status(2).is_none());
        assert!(map.status(4096).is_none());
    }

    #[test]
    fn a_frame_that_does_not_fit_is_an_error() {
        let mut ring = Ring::fake(true, 2);
        ring.fill(0, &[Sent::new(&[0; 60])]);
        ring.write(48 + FIELDS_V3.snaplen, &5000_u32.to_ne_bytes());
        let text = ring.read(0, &mut Vec::new()).unwrap_err();
        let start =
            "corrupted frame on kernel ring mac offset 96 + caplen 5000 > frame len 4096 (kernel ";
        assert!(text.starts_with(start), "{text}");

        // The release and the machine are cut, the version is whole, and the
        // message keeps 255 bytes.
        let names = |version: usize| [vec![b'r'; 40], vec![b'v'; version], vec![b'm'; 20]];
        let text = corrupted_text(1, 2, 3, Some(names(40)));
        let want = format!(
            "corrupted frame on kernel ring mac offset 1 + caplen 2 > frame len 3 (kernel {} version {}, machine {})",
            "r".repeat(32),
            "v".repeat(40),
            "m".repeat(16)
        );
        assert_eq!(text, want);
        assert_eq!(corrupted_text(1, 2, 3, Some(names(400))).len(), 255);
        assert_eq!(
            corrupted_text(1, 2, 3, None),
            "corrupted frame on kernel ring mac offset 1 + caplen 2 > frame len 3"
        );

        // A header past the end of the memory.
        let mut ring = Ring::fake(true, 1);
        ring.fill(0, &[Sent::new(&[0; 60]), Sent::new(&[0; 60])]);
        ring.write(48, &u32::MAX.to_ne_bytes());
        assert!(ring.read(0, &mut Vec::new()).is_ok());
        assert!(!ring.advance());
        assert!(ring.read(0, &mut Vec::new()).is_err());

        // 96 bytes are 48 of the header, 20 of the address and 28 of room.
        let mut ring = Ring::fake(true, 1);
        ring.fill(0, &[Sent::new(&[0; 60])]);
        ring.write(48 + FIELDS_V3.mac, &87_u16.to_ne_bytes());
        assert_eq!(
            ring.read(20, &mut Vec::new()).unwrap_err(),
            "cooked-mode frame doesn't have room for sll header"
        );
        assert!(ring.read(16, &mut Vec::new()).is_ok());
    }

    /// The loop at the end of pcap_setfilter_linux, by hand from the C code.
    /// With 4 frames it looks at offset - 2, - 3, - 4 and - 5.
    #[test]
    fn frames_before_a_filter_are_counted() {
        let count = |offset: usize, filled: &[usize]| {
            let mut ring = Ring::fake(true, 4);
            for &frame in filled {
                ring.fill(frame, &[Sent::new(&[0])]);
            }
            ring.offset = offset;
            ring.frames_before_filter()
        };
        assert_eq!(count(0, &[]), 1);
        assert_eq!(count(0, &[2]), 4);
        assert_eq!(count(0, &[1]), 4);
        assert_eq!(count(0, &[0]), 3);
        assert_eq!(count(0, &[0, 1]), 4);
        assert_eq!(count(0, &[3]), 2);
        assert_eq!(count(1, &[]), 1);
        assert_eq!(count(1, &[1]), 3);
    }

    /// create_ring for the ring of 2 MiB and for one of a frame.
    #[test]
    fn the_ring_has_the_sizes_of_libpcap() {
        let req = layout(4096, 262_144, 2 * 1024 * 1024, 1000);
        assert_eq!(
            (req.block_size, req.frame_nr, req.retire_blk_tov),
            (262_144, 8, 1000)
        );
        assert_eq!(layout(4096, 262_144, 1, 0).frame_nr, 1);
        assert_eq!(layout(4096, 262_144, 1, 0).retire_blk_tov, u32::MAX);
        assert_eq!(layout(4096, 262_144, 1, -1).retire_blk_tov, 0);
        assert_eq!(layout(65536, 1920, 1, 0).block_size, 65536);
        // 32 + 20 + 256 is 308, aligned 320, with 4 of the tag 324, less 256
        // is 68, with 1518 of the packet 1586, aligned 1600.
        assert_eq!(frame_size_v2(32, 4, false, 1518), 1600);
        // 52 + 16 is 68, aligned 80, with 8 is 88, with 262144 is 262232.
        assert_eq!(frame_size_v2(32, 8, true, 262_144), 262_240);
        assert_eq!(layout(4096, 262_240, 1, 0).block_size, 524_288);
    }

    #[test]
    fn the_poll_waits_as_in_libpcap() {
        assert_eq!(poll_timeout(Version::V3, 1000, false), -1);
        assert_eq!(poll_timeout(Version::V3, 1000, true), 1000);
        assert_eq!(poll_timeout(Version::V3, 0, false), -1);
        assert_eq!(poll_timeout(Version::V3, 0, true), 1);
        assert_eq!(poll_timeout(Version::V2, 1000, false), 1000);
        assert_eq!(poll_timeout(Version::V2, 0, true), -1);
        assert_eq!(poll_timeout(Version::V3, -1, false), 0);
        assert!(broken_tpacket_v3(b"3.18.9"));
        assert!(broken_tpacket_v3(b"2.6.32"));
        assert!(!broken_tpacket_v3(b"3.19"));
        assert!(!broken_tpacket_v3(b"6.18.58.1-microsoft"));
        assert!(broken_tpacket_v3(b"4.1-rc1"));
        assert!(broken_tpacket_v3(b"four"));
        // sscanf skips blanks before a number and takes a sign.
        assert!(!broken_tpacket_v3(b" 4. 0"));
        assert!(broken_tpacket_v3(b"+3.-19"));
        assert!(broken_tpacket_v3(b"4."));
        assert!(broken_tpacket_v3(b".19"));
    }

    /// The asserts for the C compiler of the layouts in this file.
    pub(crate) fn layout_asserts() -> String {
        let mut asserts = String::new();
        let mut field = |record: &str, name: &str, at: usize| {
            asserts +=
                &format!("_Static_assert(offsetof({record}, {name}) == {at}, \"{name}\");\n");
        };
        for (record, tci, f) in [
            ("struct tpacket2_hdr", "", &FIELDS_V2),
            ("struct tpacket3_hdr", "hv1.", &FIELDS_V3),
        ] {
            field(record, "tp_status", f.status);
            field(record, "tp_len", f.len);
            field(record, "tp_snaplen", f.snaplen);
            field(record, "tp_mac", f.mac);
            field(record, "tp_sec", f.sec);
            field(record, "tp_nsec", f.nsec);
            field(record, &format!("{tci}tp_vlan_tci"), f.vlan_tci);
            field(record, &format!("{tci}tp_vlan_tpid"), f.vlan_tpid);
        }
        field("struct tpacket3_hdr", "tp_next_offset", 0);
        let desc = "struct tpacket_block_desc";
        field(desc, "hdr.bh1.block_status", block::STATUS);
        field(desc, "hdr.bh1.num_pkts", block::NUM_PKTS);
        field(
            desc,
            "hdr.bh1.offset_to_first_pkt",
            block::OFFSET_TO_FIRST_PKT,
        );
        for (record, size) in [
            ("struct tpacket_req3", size_of::<TpacketReq3>()),
            ("struct ethtool_value", size_of::<EthtoolValue>()),
            ("struct ifreq", size_of::<IfreqData>()),
            ("struct hwtstamp_config", size_of::<HwtstampConfig>()),
            ("struct utsname", size_of::<Utsname>()),
            ("struct sockaddr_ll", SOCKADDR_LL_LEN as usize),
        ] {
            asserts += &format!("_Static_assert(sizeof({record}) == {size}, \"{record}\");\n");
        }
        asserts
    }

    /// The loopback interface has no time stamps of its own. Without
    /// CAP_NET_ADMIN the kernel refuses the request first.
    #[test]
    fn the_loopback_interface_has_no_adapter_time_stamps() {
        let fd = crate::pcap_linux::get_if_ioctl_socket().unwrap();
        for synced in [true, false] {
            match adapter_time_stamps(fd.as_raw_fd(), b"lo", synced) {
                Ok(status) => assert_eq!(status, PCAP_WARNING_TSTAMP_TYPE_NOTSUP),
                Err((status, text)) => {
                    assert_eq!(status, PCAP_ERROR_PERM_DENIED, "{text}");
                    assert!(text.starts_with("Attempt to set hardware timestamp"));
                }
            }
        }
    }
}
