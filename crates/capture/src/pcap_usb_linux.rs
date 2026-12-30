/*
 * Copyright (c) 2006 Paolo Abeni (Italy)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 * products derived from this software without specific prior written
 * permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * USB sniffing API implementation for Linux platform
 * By Paolo Abeni <paolo.abeni@email.it>
 * Modifications: Kris Katterjohn <katterjohn@gmail.com>
 *
 */

//! Capture from the USB buses, the devices `usbmonN`, without libpcap. It
//! follows pcap-usb-linux.c and pcap-usb-linux-common.h of libpcap 1.11.1,
//! so the link-layer types, the snapshot length, the probe of the devices
//! and the counters are those of libpcap.

use std::cell::Cell;
use std::ffi::{c_int, c_ulong, c_void};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::capture::Own;
use crate::pcap_linux::{
    EAGAIN, EINTR, MAXIMUM_SNAPLEN, PCAP_ERROR_NOT_ACTIVATED, Settings, Wait, errmsg, errno,
    interrupt, new_event, statustostr, wait_readable,
};
use crate::ring::{MAP_SHARED, Map, PROT_READ, page_size};
use crate::{
    Header, Next, PCAP_ERROR, PCAP_ERROR_NO_SUCH_DEVICE, PCAP_ERROR_PERM_DENIED, Stats, Userland,
};

// pcap/dlt.h.
const DLT_USB_LINUX: i32 = 189;
const DLT_USB_LINUX_MMAPPED: i32 = 220;

// pcap/pcap.h.
const PCAP_ERROR_RFMON_NOTSUP: i32 = -6;
const PCAP_ERROR_TSTAMP_PRECISION_NOTSUP: i32 = -12;
const PCAP_TSTAMP_HOST: i32 = 0;
const PCAP_WARNING_TSTAMP_TYPE_NOTSUP: i32 = 3;

// errno.h.
const ENOENT: i32 = 2;
const EACCES: i32 = 13;

// pcap-usb-linux.c.
const MON_IOCG_STATS: c_ulong = 0x8008_9203;
const MON_IOCT_RING_SIZE: c_ulong = 0x9204;
const MON_IOCX_GET: c_ulong = 0x4018_9206;
const MON_IOCX_MFETCH: c_ulong = 0xc010_9207;
const MON_IOCH_MFLUSH: c_ulong = 0x9208;
const MAX_RING_SIZE: i32 = 1_228_800;
const MIN_RING_SIZE: i32 = 8192;
const VEC_SIZE: usize = 32;
const CTRL_TIMEOUT: u32 = 5000;
const USB_DIR_IN: u8 = 0x80;
const USB_TYPE_STANDARD: u8 = 0x00;
const USB_RECIP_DEVICE: u8 = 0x00;
const USB_REQ_GET_DESCRIPTOR: u8 = 6;
const USB_DT_DEVICE: u16 = 1;
const USB_DT_CONFIG: u16 = 2;
const USB_DEVICE_DESCRIPTOR_SIZE: usize = 18;
const USB_CONFIG_DESCRIPTOR_SIZE: usize = 9;

// linux/usbdevice_fs.h.
const USBDEVFS_CONTROL: c_ulong = 0xc018_5500;

// pcap/usb.h.
const URB_TRANSFER_IN: u8 = 0x80;
const URB_ISOCHRONOUS: u8 = 0x0;
const URB_COMPLETE: u8 = 0x43;

/// The sizes of pcap_usb_header, pcap_usb_header_mmapped and usb_isodesc
/// of pcap/usb.h, and where their fields are.
mod usb {
    pub(super) const HEADER: usize = 48;
    pub(super) const HEADER_MMAPPED: usize = 64;
    pub(super) const ISODESC: usize = 16;
    pub(super) const EVENT_TYPE: usize = 8;
    pub(super) const TRANSFER_TYPE: usize = 9;
    pub(super) const ENDPOINT_NUMBER: usize = 10;
    pub(super) const DATA_FLAG: usize = 15;
    pub(super) const TS_SEC: usize = 16;
    pub(super) const TS_USEC: usize = 24;
    pub(super) const URB_LEN: usize = 32;
    pub(super) const DATA_LEN: usize = 36;
    pub(super) const NDESC: usize = 60;
    pub(super) const ISODESC_OFFSET: usize = 4;
    pub(super) const ISODESC_LEN: usize = 8;
}

/// struct mon_bin_stats of pcap-usb-linux.c.
#[repr(C)]
#[derive(Default)]
struct MonBinStats {
    queued: u32,
    dropped: u32,
}

/// struct mon_bin_get.
#[repr(C)]
struct MonBinGet {
    hdr: *mut u8,
    data: *mut u8,
    data_len: usize,
}

/// struct mon_bin_mfetch.
#[repr(C)]
struct MonBinMfetch {
    offvec: *mut i32,
    nfetch: i32,
    nflush: i32,
}

/// linux/usbdevice_fs.h, struct usbdevfs_ctrltransfer.
#[repr(C)]
struct UsbdevfsCtrltransfer {
    b_request_type: u8,
    b_request: u8,
    w_value: u16,
    w_index: u16,
    w_length: u16,
    timeout: u32,
    data: *mut c_void,
}

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

/// pcapint_get_decuint with no end pointer: a whole decimal number that
/// fits an unsigned int, with no sign and no space in front.
fn get_decuint(text: &[u8]) -> Option<u32> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// The bus of the name, when usb_create takes it, as `usbmon` followed by a
/// number.
pub(crate) fn bus_of(device: &[u8]) -> Option<u32> {
    get_decuint(device.strip_prefix(b"usbmon")?)
}

/// usb_set_ring_size: the size of the ring for the snapshot length, which
/// it raises to the header and lowers to what the biggest ring takes.
fn ring_size(snapshot: &mut i32, header: i32) -> i32 {
    if *snapshot < header {
        *snapshot = header;
    }
    let size = (*snapshot - header) * 5;
    if size > MAX_RING_SIZE {
        *snapshot = header + MAX_RING_SIZE / 5;
        MAX_RING_SIZE
    } else {
        size.max(MIN_RING_SIZE)
    }
}

/// usb_set_ring_size with its ioctl.
fn set_ring_size(fd: RawFd, snapshot: &mut i32, header: i32) -> Result<i32, String> {
    let size = ring_size(snapshot, header);
    // SAFETY: the request takes its argument by value.
    if unsafe { ioctl(fd, MON_IOCT_RING_SIZE, c_ulong::try_from(size).unwrap_or(0)) } == -1 {
        return Err(errmsg(
            errno(),
            &format!("Can't set ring size from fd {fd}"),
        ));
    }
    Ok(size)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let field = bytes.get(at..at + 4).and_then(|b| b.try_into().ok());
    field.map_or(0, u32::from_ne_bytes)
}

fn byte_at(bytes: &[u8], at: usize) -> u8 {
    bytes.get(at).copied().unwrap_or(0)
}

/// The time of the header, ts_sec and ts_usec.
fn time_of(header: &[u8]) -> (i64, i64) {
    let sec = header.get(usb::TS_SEC..usb::TS_SEC + 8);
    let sec = sec
        .and_then(|b| b.try_into().ok())
        .map_or(0, i64::from_ne_bytes);
    let usec = u32_at(header, usb::TS_USEC).cast_signed();
    (sec, i64::from(usec))
}

/// pcap-usb-linux-common.h, incoming_isochronous_transfer_completed_len,
/// over the captured bytes of the event. The size of the descriptors is
/// computed as in C, in 64 bits and then cut to 32.
fn incoming_isochronous_transfer_completed_len(caplen: u32, bytes: &[u8]) -> u32 {
    let ndesc = u32_at(bytes, usb::NDESC);
    let mut bytes_left = caplen as usize - usb::HEADER_MMAPPED;
    let mut end = 0u32;
    let mut at = usb::HEADER_MMAPPED;
    let mut desc = 0;
    while desc < ndesc && bytes_left >= usb::ISODESC {
        let len = u32_at(bytes, at + usb::ISODESC_LEN);
        if len != 0 {
            end = end.max(u32_at(bytes, at + usb::ISODESC_OFFSET).saturating_add(len));
        }
        desc += 1;
        bytes_left -= usb::ISODESC;
        at += usb::ISODESC;
    }
    let headers = (usb::HEADER_MMAPPED as u64 + u64::from(ndesc) * usb::ISODESC as u64) as u32;
    headers.saturating_add(end)
}

/// The lengths of an event of the memory-mapped ring, as in
/// usb_read_linux_mmap, with the bytes of the event that it captures.
/// None for the filler at the end of the ring. The original length is None
/// for an incoming isochronous completion, whose descriptors give it.
fn mmapped_lengths(header: &[u8], max_clen: u32) -> Option<(u32, Option<u32>)> {
    if byte_at(header, usb::EVENT_TYPE) == b'@' {
        return None;
    }
    let data_len = u32_at(header, usb::DATA_LEN);
    let caplen = usb::HEADER_MMAPPED as u32 + max_clen.min(data_len);
    let len = if byte_at(header, usb::DATA_FLAG) != 0 {
        Some((usb::HEADER_MMAPPED as u32).saturating_add(data_len))
    } else if byte_at(header, usb::TRANSFER_TYPE) == URB_ISOCHRONOUS
        && byte_at(header, usb::EVENT_TYPE) == URB_COMPLETE
        && byte_at(header, usb::ENDPOINT_NUMBER) & URB_TRANSFER_IN != 0
    {
        // The descriptors in front of the data are read by the caller.
        None
    } else {
        Some((usb::HEADER_MMAPPED as u32).saturating_add(u32_at(header, usb::URB_LEN)))
    };
    Some((caplen, len))
}

/// The lengths of an event of MON_IOCX_GET, as in usb_read_linux_bin,
/// which writes the shorter data length into the header.
fn bin_lengths(header: &mut [u8], clen: u32) -> (u32, u32) {
    let clen = clen.min(u32_at(header, usb::DATA_LEN));
    if let Some(field) = header.get_mut(usb::DATA_LEN..usb::DATA_LEN + 4) {
        field.copy_from_slice(&clen.to_ne_bytes());
    }
    let caplen = usb::HEADER as u32 + clen;
    // The sizes add up in the unsigned int of the original.
    let len = if byte_at(header, usb::DATA_FLAG) != 0 {
        caplen
    } else {
        (usb::HEADER as u32).wrapping_add(u32_at(header, usb::URB_LEN))
    };
    (caplen, len)
}

/// MON_IOCH_MFLUSH of the events read since the last flush.
fn flush(fd: RawFd, read: usize, flushed: &Cell<usize>) -> Result<(), String> {
    let count = read - flushed.get();
    // SAFETY: the request takes the number of events by value.
    if count > 0 && unsafe { ioctl(fd, MON_IOCH_MFLUSH, count as c_ulong) } == -1 {
        return Err(errmsg(errno(), &format!("Can't mflush fd {fd}")));
    }
    flushed.set(read);
    Ok(())
}

/// The path of the devices of the bus for probe_devices, `%03d`.
fn bus_directory(bus: u32) -> String {
    format!("/dev/bus/usb/{:03}", bus.cast_signed())
}

/// USBDEVFS_CONTROL, the result of the ioctl.
///
/// # Safety
///
/// The data of `ctrl` points at a buffer of at least the length it gives.
unsafe fn control(file: &File, ctrl: &mut UsbdevfsCtrltransfer) -> c_int {
    // SAFETY: the structure is a struct usbdevfs_ctrltransfer, and its data
    // has the length that it gives by the contract.
    unsafe { ioctl(file.as_raw_fd(), USBDEVFS_CONTROL, ptr_of(ctrl)) }
}

fn ptr_of<T>(value: &mut T) -> *mut c_void {
    std::ptr::from_mut(value).cast()
}

/// probe_devices: asks each device on the bus for its descriptors, so that
/// they appear in the capture. The first error stops the probe, as in the
/// original.
fn probe_devices(bus: u32) {
    let directory = bus_directory(bus);
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return;
    };
    let mut ret = 0;
    for entry in entries {
        if ret < 0 {
            break;
        }
        let Ok(entry) = entry else {
            break;
        };
        let name = entry.file_name();
        if name.as_encoded_bytes().first() == Some(&b'.') {
            continue;
        }
        let path = format!("{directory}/{}", name.to_string_lossy());
        let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
            continue;
        };
        let mut descriptor = [0u8; USB_DEVICE_DESCRIPTOR_SIZE];
        let mut config = [0u8; USB_CONFIG_DESCRIPTOR_SIZE];
        let mut ctrl = UsbdevfsCtrltransfer {
            b_request_type: USB_DIR_IN | USB_TYPE_STANDARD | USB_RECIP_DEVICE,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: USB_DT_DEVICE << 8,
            w_index: 0,
            w_length: USB_DEVICE_DESCRIPTOR_SIZE as u16,
            timeout: CTRL_TIMEOUT,
            data: descriptor.as_mut_ptr().cast(),
        };
        // SAFETY: `data` points to `descriptor`, which has `w_length` bytes.
        unsafe { control(&file, &mut ctrl) };
        // The configuration descriptor alone, for its wTotalLength.
        ctrl.w_value = USB_DT_CONFIG << 8;
        ctrl.w_length = USB_CONFIG_DESCRIPTOR_SIZE as u16;
        ctrl.data = config.as_mut_ptr().cast();
        // SAFETY: `data` points to `config`, which has `w_length` bytes.
        ret = unsafe { control(&file, &mut ctrl) };
        if ret >= 0 {
            let total = u16::from_le_bytes([config[2], config[3]]);
            let mut all = vec![0u8; usize::from(total)];
            ctrl.w_length = total;
            ctrl.data = all.as_mut_ptr().cast();
            // SAFETY: `data` points to `all`, which has `w_length` bytes.
            ret = unsafe { control(&file, &mut ctrl) };
        }
    }
}

/// A capture from a USB bus before and after its activation.
pub(crate) struct Usb {
    bus: u32,
    settings: Settings,
    errbuf: String,
    active: Option<Active>,
}

/// How the events come, through the memory of the ring or one by one.
enum Reader {
    /// usb_read_linux_mmap. The offsets of the last fetch, the next one to
    /// read and the number of them that are flushed.
    Mmap {
        map: Map,
        offsets: [i32; VEC_SIZE],
        fetched: usize,
        next: usize,
        flushed: Cell<usize>,
    },
    /// usb_read_linux_bin.
    Bin,
}

/// The state of an activated capture, with struct pcap_usb_linux.
struct Active {
    file: File,
    /// Written by `break_loop` to wake the wait.
    event: OwnedFd,
    reader: Reader,
    linktype: i32,
    snapshot: i32,
    /// The bytes of the last packet.
    packet: Vec<u8>,
    filter: Option<Userland>,
    packets_read: u32,
}

impl Usb {
    pub(crate) fn new(bus: u32) -> Usb {
        Usb {
            bus,
            settings: Settings::default(),
            errbuf: String::new(),
            active: None,
        }
    }

    /// usb_activate.
    fn try_activate(&mut self) -> Result<Active, (i32, String)> {
        let snaplen = self.settings.snaplen;
        let mut snapshot = if snaplen <= 0 || snaplen > MAXIMUM_SNAPLEN {
            MAXIMUM_SNAPLEN
        } else {
            snaplen
        };
        // The bus goes to %d.
        let path = format!("/dev/usbmon{}", self.bus.cast_signed());
        let file = match OpenOptions::new().read(true).open(&path) {
            Ok(file) => file,
            Err(e) => {
                return Err(match e.raw_os_error().unwrap_or(0) {
                    ENOENT => (PCAP_ERROR_NO_SUCH_DEVICE, String::new()),
                    EACCES => (
                        PCAP_ERROR_PERM_DENIED,
                        format!(
                            "Attempt to open {path} failed with EACCES - root privileges may be required"
                        ),
                    ),
                    e => (
                        PCAP_ERROR,
                        errmsg(e, &format!("Can't open USB bus file {path}")),
                    ),
                });
            }
        };
        if self.settings.rfmon {
            return Err((PCAP_ERROR_RFMON_NOTSUP, String::new()));
        }
        let fd = file.as_raw_fd();
        // usb_mmap, which falls back on the reads of single events.
        let mmapped = set_ring_size(fd, &mut snapshot, usb::HEADER_MMAPPED as i32)
            .ok()
            .and_then(|size| {
                let page = page_size() as usize;
                let len = (size as usize).div_ceil(page) * page;
                Map::with_protection(fd, PROT_READ, MAP_SHARED, len).ok()
            });
        let (reader, linktype) = match mmapped {
            Some(map) => {
                let reader = Reader::Mmap {
                    map,
                    offsets: [0; VEC_SIZE],
                    fetched: 0,
                    next: 0,
                    flushed: Cell::new(0),
                };
                (reader, DLT_USB_LINUX_MMAPPED)
            }
            None => {
                set_ring_size(fd, &mut snapshot, usb::HEADER as i32)
                    .map_err(|text| (PCAP_ERROR, text))?;
                (Reader::Bin, DLT_USB_LINUX)
            }
        };
        probe_devices(self.bus);
        let event = new_event().map_err(|e| (PCAP_ERROR, errmsg(e, "could not open eventfd")))?;
        Ok(Active {
            file,
            event,
            reader,
            linktype,
            snapshot,
            packet: Vec::new(),
            filter: None,
            packets_read: 0,
        })
    }
}

impl Own for Usb {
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

    /// pcap.c, pcap_set_tstamp_precision with no precisions in the list,
    /// which allows microseconds only.
    fn set_tstamp_precision(&mut self, nano: bool) -> i32 {
        if nano {
            return PCAP_ERROR_TSTAMP_PRECISION_NOTSUP;
        }
        self.settings.nano = false;
        0
    }

    /// pcap.c, pcap_set_tstamp_type with no types in the list.
    fn set_tstamp_type(&mut self, tstamp_type: i32) -> i32 {
        if tstamp_type != PCAP_TSTAMP_HOST {
            return PCAP_WARNING_TSTAMP_TYPE_NOTSUP;
        }
        self.settings.tstamp_type = Some(tstamp_type);
        0
    }

    fn list_tstamp_types(&self) -> Vec<i32> {
        vec![PCAP_TSTAMP_HOST]
    }

    /// pcap_cant_set_rfmon.
    fn can_set_rfmon(&self) -> i32 {
        0
    }

    /// usb_setdirection_linux, which keeps the direction and filters
    /// nothing by it.
    fn setdirection(&mut self, _direction: i32) -> i32 {
        if self.active.is_none() {
            self.errbuf = "This handle hasn't been activated yet".into();
            return PCAP_ERROR_NOT_ACTIVATED;
        }
        0
    }

    /// pcap.c, pcap_activate, which puts the text of the status into an
    /// empty error buffer.
    fn activate(&mut self) -> i32 {
        match self.try_activate() {
            Ok(active) => {
                self.active = Some(active);
                0
            }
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
        self.active
            .as_ref()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.linktype)
    }

    /// The kernel runs no programs for usbmon.
    fn bpf_codegen_flags(&self) -> u32 {
        0
    }

    fn snapshot(&self) -> i32 {
        self.active
            .as_ref()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.snapshot)
    }

    /// pcap.c, pcap_list_datalinks with the one type of the device.
    fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        match &self.active {
            None => Err(statustostr(PCAP_ERROR_NOT_ACTIVATED)),
            Some(a) => Ok(vec![a.linktype]),
        }
    }

    /// pcap.c, pcap_set_datalink with no operation for the device.
    fn set_datalink(&mut self, dlt: i32, name: Option<&str>) -> i32 {
        let Some(a) = self.active.as_ref() else {
            return PCAP_ERROR_NOT_ACTIVATED;
        };
        if dlt == a.linktype {
            return 0;
        }
        self.errbuf = match name {
            Some(name) => format!("{name} is not one of the DLTs supported by this device"),
            None => format!("DLT {dlt} is not one of the DLTs supported by this device"),
        };
        PCAP_ERROR
    }

    /// pcapint_install_bpf_program, a filter that the program runs.
    fn setfilter(
        &mut self,
        _program: &[(u16, u8, u8, u32)],
        userland: Userland,
    ) -> Result<(), String> {
        let Some(a) = self.active.as_mut() else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        a.filter = Some(userland);
        Ok(())
    }

    /// usb_stats_linux_bin. The original flushes the events it read at the
    /// end of each read, so the events read since the last fetch go first.
    fn stats(&self) -> Result<Stats, String> {
        let Some(a) = &self.active else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        let fd = a.file.as_raw_fd();
        if let Reader::Mmap { next, flushed, .. } = &a.reader {
            flush(fd, *next, flushed)?;
        }
        let mut st = MonBinStats::default();
        // SAFETY: the request writes a struct mon_bin_stats.
        if unsafe { ioctl(fd, MON_IOCG_STATS, ptr_of(&mut st)) } < 0 {
            return Err(errmsg(errno(), &format!("Can't read stats from fd {fd}")));
        }
        Ok(Stats {
            recv: a.packets_read.wrapping_add(st.queued),
            drop: st.dropped,
            ifdrop: 0,
        })
    }

    fn break_on_interrupt(&self) {
        if let Some(a) = &self.active {
            interrupt::set(a.event.as_raw_fd());
        }
    }

    /// usb_read_linux_mmap and usb_read_linux_bin, one packet at a time.
    fn next_packet(&mut self) -> Next<'_> {
        let Some(a) = self.active.as_mut() else {
            return Next::Error(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        loop {
            if crate::take_wake() {
                return Next::Wake;
            }
            let got = match a.reader {
                Reader::Mmap { .. } => a.next_mmapped(),
                Reader::Bin => a.next_bin(),
            };
            match got {
                Ok(Some(header)) => return Next::Packet(header, &a.packet),
                Ok(None) => {}
                Err(None) => return Next::Break,
                Err(Some(text)) => return Next::Error(text),
            }
        }
    }
}

impl Active {
    /// Waits for events, false when `wake` ends the wait. The error None
    /// stops the reading.
    fn wait(&self, what: &str) -> Result<bool, Option<String>> {
        let fd = self.file.as_raw_fd();
        match wait_readable(fd, self.event.as_raw_fd()) {
            Ok(Wait::Ready) => Ok(true),
            Ok(Wait::Wake) => Ok(false),
            Ok(Wait::Break) => Err(None),
            Err(e) => Err(Some(errmsg(e, &format!("{what} {fd}")))),
        }
    }

    /// Runs the filter over the packet in `self.packet`.
    fn deliver(&mut self, sec: i64, frac: i64, caplen: u32, len: u32) -> Option<Header> {
        let accepted = self
            .filter
            .as_ref()
            .is_none_or(|filter| filter(&self.packet, len, None));
        if !accepted {
            return None;
        }
        self.packets_read = self.packets_read.wrapping_add(1);
        Some(Header {
            sec,
            frac,
            caplen,
            len,
        })
    }

    /// One event of the ring. None for an event that the filter drops or
    /// for the filler, the error None to stop.
    fn next_mmapped(&mut self) -> Result<Option<Header>, Option<String>> {
        let max_clen = (self.snapshot as usize - usb::HEADER_MMAPPED) as u32;
        let Reader::Mmap {
            map,
            offsets,
            fetched,
            next,
            flushed,
        } = &mut self.reader
        else {
            return Ok(None);
        };
        if *next >= *fetched {
            let fd = self.file.as_raw_fd();
            // The original flushes the events of a fetch once it has read
            // them all.
            flush(fd, *next, flushed).map_err(Some)?;
            match wait_readable(fd, self.event.as_raw_fd()) {
                Ok(Wait::Ready) => {}
                Ok(Wait::Wake) => return Ok(None),
                Ok(Wait::Break) => return Err(None),
                Err(e) => return Err(Some(errmsg(e, &format!("Can't mfetch fd {fd}")))),
            }
            let mut fetch = MonBinMfetch {
                offvec: offsets.as_mut_ptr(),
                nfetch: VEC_SIZE as i32,
                nflush: 0,
            };
            // SAFETY: the request reads a struct mon_bin_mfetch and writes
            // up to `nfetch` offsets into the array it points to.
            let ret = unsafe { ioctl(fd, MON_IOCX_MFETCH, ptr_of(&mut fetch)) };
            let e = errno();
            if interrupt::take(self.event.as_raw_fd()) {
                // The events stay in the ring, and the next fetch gives
                // them again.
                *fetched = 0;
                *next = 0;
                flushed.set(0);
                return Err(None);
            }
            if ret < 0 {
                if e == EINTR || e == EAGAIN {
                    return Ok(None);
                }
                return Err(Some(errmsg(e, &format!("Can't mfetch fd {fd}"))));
            }
            *fetched = usize::try_from(fetch.nfetch).unwrap_or(0).min(VEC_SIZE);
            *next = 0;
            flushed.set(0);
            return Ok(None);
        }
        let at = usize::try_from(offsets.get(*next).copied().unwrap_or(-1)).unwrap_or(usize::MAX);
        *next += 1;
        let mut header = [0u8; usb::HEADER_MMAPPED];
        if !map.copy(at, &mut header) {
            return Ok(None);
        }
        let Some((caplen, len)) = mmapped_lengths(&header, max_clen) else {
            return Ok(None);
        };
        self.packet.resize(caplen as usize, 0);
        if !map.copy(at, &mut self.packet) {
            return Ok(None);
        }
        let len = len
            .unwrap_or_else(|| incoming_isochronous_transfer_completed_len(caplen, &self.packet));
        let (sec, frac) = time_of(&header);
        Ok(self.deliver(sec, frac, caplen, len))
    }

    /// One event of MON_IOCX_GET.
    fn next_bin(&mut self) -> Result<Option<Header>, Option<String>> {
        let clen = (self.snapshot as usize - usb::HEADER) as u32;
        if !self.wait("Can't read from fd")? {
            return Ok(None);
        }
        self.packet.resize(usb::HEADER + clen as usize, 0);
        let (hdr, data) = self.packet.split_at_mut(usb::HEADER);
        let mut info = MonBinGet {
            hdr: hdr.as_mut_ptr(),
            data: data.as_mut_ptr(),
            data_len: data.len(),
        };
        let fd = self.file.as_raw_fd();
        // SAFETY: the request writes a struct pcap_usb_header to `hdr` and
        // up to `data_len` bytes to `data`.
        let ret = unsafe { ioctl(fd, MON_IOCX_GET, ptr_of(&mut info)) };
        let e = errno();
        if interrupt::take(self.event.as_raw_fd()) {
            return Err(None);
        }
        if ret < 0 {
            if e == EINTR || e == EAGAIN {
                return Ok(None);
            }
            return Err(Some(errmsg(e, &format!("Can't read from fd {fd}"))));
        }
        let (caplen, len) = bin_lengths(&mut self.packet, clen);
        self.packet.truncate(caplen as usize);
        let (sec, frac) = time_of(&self.packet);
        Ok(self.deliver(sec, frac, caplen, len))
    }
}

impl Drop for Usb {
    fn drop(&mut self) {
        if let Some(a) = &self.active {
            interrupt::clear(a.event.as_raw_fd());
        }
    }
}

/// pcap-usb-linux.c, usb_findalldevs and usb_dev_add, a device for each
/// `/dev/usbmonN`. The names and descriptions are cut to the buffers of
/// snprintf, 10 and 30 bytes with the NUL.
pub(crate) fn usb_findalldevs(list: &mut Vec<crate::Device>) {
    let Ok(dir) = std::fs::read_dir("/dev") else {
        return;
    };
    for entry in dir.flatten() {
        use std::os::unix::ffi::OsStrExt;
        let file = entry.file_name();
        let Some(n) = file
            .as_bytes()
            .strip_prefix(b"usbmon")
            .and_then(crate::scan::scan_int)
        else {
            continue;
        };
        let mut name = format!("usbmon{n}").into_bytes();
        name.truncate(9);
        if n == 0 {
            crate::findalldevs::add_dev(
                list,
                &name,
                crate::PCAP_IF_NO_INJECT | crate::PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE,
                Some(b"Raw USB traffic, all USB buses"),
            );
        } else {
            let mut description = format!("Raw USB traffic, bus number {n}").into_bytes();
            description.truncate(29);
            crate::findalldevs::add_dev(list, &name, crate::PCAP_IF_NO_INJECT, Some(&description));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The structures, requests and sizes that pcap-usb-linux.c defines
    /// itself, for the C compiler.
    pub(crate) fn definitions() -> String {
        let source = crate::pcap_linux::tests::read("upstream-libpcap/pcap-usb-linux.c");
        let start = source.find("struct mon_bin_stats {").unwrap();
        let end = source.find("#define MON_BIN_SETUP\t").unwrap();
        let mut definitions = source[start..end].to_owned();
        for line in source.lines() {
            let line = line.replace('\t', " ");
            for name in [
                "MAX_RING_SIZE",
                "MIN_RING_SIZE",
                "VEC_SIZE",
                "CTRL_TIMEOUT",
                "USB_DIR_IN",
                "USB_TYPE_STANDARD",
                "USB_RECIP_DEVICE",
                "USB_REQ_GET_DESCRIPTOR",
                "USB_DT_DEVICE",
                "USB_DT_CONFIG",
                "USB_DEVICE_DESCRIPTOR_SIZE",
                "USB_CONFIG_DESCRIPTOR_SIZE",
            ] {
                if line.starts_with(&format!("#define {name} ")) {
                    definitions += &format!("#undef {name}\n{line}\n");
                }
            }
        }
        definitions
    }

    /// The layouts of the structures of usbmon for the C compiler.
    pub(crate) fn layout_asserts() -> String {
        let mut asserts = String::new();
        for (record, size) in [
            ("struct mon_bin_stats", size_of::<MonBinStats>()),
            ("struct mon_bin_get", size_of::<MonBinGet>()),
            ("struct mon_bin_mfetch", size_of::<MonBinMfetch>()),
            (
                "struct usbdevfs_ctrltransfer",
                size_of::<UsbdevfsCtrltransfer>(),
            ),
            ("pcap_usb_header", usb::HEADER),
            ("pcap_usb_header_mmapped", usb::HEADER_MMAPPED),
            ("usb_isodesc", usb::ISODESC),
        ] {
            asserts += &format!("_Static_assert(sizeof({record}) == {size}, \"{record}\");\n");
        }
        for (record, field, at) in [
            ("pcap_usb_header_mmapped", "event_type", usb::EVENT_TYPE),
            (
                "pcap_usb_header_mmapped",
                "transfer_type",
                usb::TRANSFER_TYPE,
            ),
            (
                "pcap_usb_header_mmapped",
                "endpoint_number",
                usb::ENDPOINT_NUMBER,
            ),
            ("pcap_usb_header_mmapped", "data_flag", usb::DATA_FLAG),
            ("pcap_usb_header_mmapped", "ts_sec", usb::TS_SEC),
            ("pcap_usb_header_mmapped", "ts_usec", usb::TS_USEC),
            ("pcap_usb_header_mmapped", "urb_len", usb::URB_LEN),
            ("pcap_usb_header_mmapped", "data_len", usb::DATA_LEN),
            ("pcap_usb_header_mmapped", "ndesc", usb::NDESC),
            ("pcap_usb_header", "data_len", usb::DATA_LEN),
            ("pcap_usb_header", "urb_len", usb::URB_LEN),
            ("pcap_usb_header", "data_flag", usb::DATA_FLAG),
            ("usb_isodesc", "offset", usb::ISODESC_OFFSET),
            ("usb_isodesc", "len", usb::ISODESC_LEN),
            ("struct usbdevfs_ctrltransfer", "wValue", 2),
            ("struct usbdevfs_ctrltransfer", "wLength", 6),
            ("struct usbdevfs_ctrltransfer", "timeout", 8),
            ("struct usbdevfs_ctrltransfer", "data", 16),
        ] {
            asserts += &format!(
                "_Static_assert(offsetof({record}, {field}) == {at}, \"{record} {field}\");\n"
            );
        }
        asserts
    }

    /// usb_create takes `usbmon` with the number of pcapint_get_decuint.
    #[test]
    fn buses_are_those_of_usb_create() {
        assert_eq!(bus_of(b"usbmon0"), Some(0));
        assert_eq!(bus_of(b"usbmon1"), Some(1));
        assert_eq!(bus_of(b"usbmon007"), Some(7));
        assert_eq!(bus_of(b"usbmon4294967295"), Some(u32::MAX));
        for name in [
            &b"usbmon"[..],
            b"usbmon4294967296",
            b"usbmon1x",
            b"usbmon+1",
            b"usbmon-1",
            b"usbmon 1",
            b"usbmon0x1",
            b"usbmo1",
            b"xusbmon1",
            b"usbmon\xd91",
        ] {
            assert_eq!(bus_of(name), None, "{}", String::from_utf8_lossy(name));
        }
        // The bus goes to %d, as in the paths of usb_activate and
        // probe_devices.
        assert_eq!(bus_directory(3), "/dev/bus/usb/003");
        assert_eq!(bus_directory(u32::MAX), "/dev/bus/usb/-01");
        assert_eq!(bus_directory(1234), "/dev/bus/usb/1234");
    }

    /// usb_set_ring_size: five times the payload of the snapshot, between
    /// the bounds of the kernel, and the snapshot that comes with it.
    #[test]
    fn ring_sizes_are_those_of_usb_set_ring_size() {
        let cases = [
            // The default snapshot is lowered to the biggest ring.
            (MAXIMUM_SNAPLEN, 64, MAX_RING_SIZE, 64 + MAX_RING_SIZE / 5),
            (MAXIMUM_SNAPLEN, 48, MAX_RING_SIZE, 48 + MAX_RING_SIZE / 5),
            // A short snapshot is raised to the header, with the smallest ring.
            (10, 64, MIN_RING_SIZE, 64),
            (100, 64, MIN_RING_SIZE, 100),
            (2000, 64, (2000 - 64) * 5, 2000),
            (
                64 + MAX_RING_SIZE / 5,
                64,
                MAX_RING_SIZE,
                64 + MAX_RING_SIZE / 5,
            ),
            (
                65 + MAX_RING_SIZE / 5,
                64,
                MAX_RING_SIZE,
                64 + MAX_RING_SIZE / 5,
            ),
        ];
        for (snapshot, header, size, after) in cases {
            let mut s = snapshot;
            assert_eq!(ring_size(&mut s, header), size, "{snapshot} {header}");
            assert_eq!(s, after, "{snapshot} {header}");
        }
        assert_eq!(64 + MAX_RING_SIZE / 5, 245_824);
    }

    fn header(
        event: u8,
        transfer: u8,
        endpoint: u8,
        data_flag: u8,
        urb: u32,
        data: u32,
    ) -> Vec<u8> {
        let mut h = vec![0u8; usb::HEADER_MMAPPED];
        h[usb::EVENT_TYPE] = event;
        h[usb::TRANSFER_TYPE] = transfer;
        h[usb::ENDPOINT_NUMBER] = endpoint;
        h[usb::DATA_FLAG] = data_flag;
        h[usb::TS_SEC..usb::TS_SEC + 8].copy_from_slice(&1_700_000_000i64.to_ne_bytes());
        h[usb::TS_USEC..usb::TS_USEC + 4].copy_from_slice(&123_456i32.to_ne_bytes());
        h[usb::URB_LEN..usb::URB_LEN + 4].copy_from_slice(&urb.to_ne_bytes());
        h[usb::DATA_LEN..usb::DATA_LEN + 4].copy_from_slice(&data.to_ne_bytes());
        h
    }

    /// The lengths of usb_read_linux_mmap: the snapshot cuts the data, the
    /// URB length gives the original length, and an event without data
    /// takes the length of the data in the ring.
    #[test]
    fn events_of_the_ring_have_the_lengths_of_libpcap() {
        let bulk = header(b'C', 3, 0x81, 0, 512, 512);
        assert_eq!(
            mmapped_lengths(&bulk, 1000),
            Some((64 + 512, Some(64 + 512)))
        );
        assert_eq!(
            mmapped_lengths(&bulk, 100),
            Some((64 + 100, Some(64 + 512)))
        );
        assert_eq!(mmapped_lengths(&bulk, 0), Some((64, Some(64 + 512))));
        let submit = header(b'S', 3, 0x81, b'<', 512, 0);
        assert_eq!(mmapped_lengths(&submit, 1000), Some((64, Some(64))));
        let huge = header(b'S', 3, 0x01, 0, u32::MAX - 10, 0);
        assert_eq!(mmapped_lengths(&huge, 1000), Some((64, Some(u32::MAX))));
        // A sum clamped at UINT_MAX stays the length of the URB.
        let huge_in = header(b'C', 3, 0x81, 0, 0xffff_ffc0, 0);
        assert_eq!(mmapped_lengths(&huge_in, 1000), Some((64, Some(u32::MAX))));
        let flag = header(b'S', 3, 0x01, b'>', 0, u32::MAX);
        assert_eq!(mmapped_lengths(&flag, 1000), Some((1064, Some(u32::MAX))));
        assert_eq!(mmapped_lengths(&header(b'@', 0, 0, 0, 0, 0), 1000), None);
        // Isochronous completions going in take their length from the
        // descriptors, outgoing ones and submissions from the URB.
        let iso = header(b'C', 0, 0x81, 0, 30, 64);
        assert_eq!(mmapped_lengths(&iso, 1000), Some((128, None)));
        assert_eq!(
            mmapped_lengths(&header(b'C', 0, 0x01, 0, 30, 64), 1000),
            Some((128, Some(94)))
        );
        assert_eq!(
            mmapped_lengths(&header(b'S', 0, 0x81, 0, 30, 64), 1000),
            Some((128, Some(94)))
        );
        let (sec, usec) = time_of(&bulk);
        assert_eq!((sec, usec), (1_700_000_000, 123_456));
    }

    /// incoming_isochronous_transfer_completed_len: the end of the furthest
    /// chunk of data after the headers and the descriptors, over the
    /// descriptors that the capture has.
    #[test]
    fn isochronous_lengths_are_those_of_libpcap() {
        let event = |ndesc: u32, descs: &[(u32, u32)]| {
            let mut e = header(b'C', 0, 0x81, 0, 0, 0);
            e[usb::NDESC..usb::NDESC + 4].copy_from_slice(&ndesc.to_ne_bytes());
            for &(offset, len) in descs {
                let mut d = [0u8; usb::ISODESC];
                d[4..8].copy_from_slice(&offset.to_ne_bytes());
                d[8..12].copy_from_slice(&len.to_ne_bytes());
                e.extend_from_slice(&d);
            }
            e
        };
        let e = event(3, &[(0, 10), (100, 0), (40, 20)]);
        assert_eq!(
            incoming_isochronous_transfer_completed_len(e.len() as u32, &e),
            64 + 48 + 60
        );
        // Descriptors past the capture are left out.
        assert_eq!(
            incoming_isochronous_transfer_completed_len(64 + 16, &e),
            64 + 48 + 10
        );
        // The sums are clamped at UINT_MAX.
        let e = event(1, &[(u32::MAX - 5, 10)]);
        assert_eq!(
            incoming_isochronous_transfer_completed_len(80, &e),
            u32::MAX
        );
        // The size of the descriptors wraps as the cast of the original.
        let e = event(0x1000_0000, &[]);
        assert_eq!(incoming_isochronous_transfer_completed_len(64, &e), 64);
    }

    /// usb_read_linux_bin cuts the data length in the header itself.
    #[test]
    fn single_events_have_the_lengths_of_libpcap() {
        let mut h = header(b'C', 3, 0x81, 0, 512, 512);
        h.truncate(usb::HEADER);
        assert_eq!(bin_lengths(&mut h, 100), (148, 48 + 512));
        assert_eq!(u32_at(&h, usb::DATA_LEN), 100);
        let mut h = header(b'S', 3, 0x81, b'<', 512, 0);
        assert_eq!(bin_lengths(&mut h, 100), (48, 48));
        let mut h = header(b'S', 3, 0x01, 0, u32::MAX, 0);
        assert_eq!(bin_lengths(&mut h, 100), (48, 47));
    }

    /// A capture of the ring in memory that no kernel fills, with the
    /// events at `offsets` as the last fetch gave them.
    fn fake(map: Map, offsets: &[i32], snapshot: i32, filter: Option<Userland>) -> Active {
        let mut all = [0; VEC_SIZE];
        all[..offsets.len()].copy_from_slice(offsets);
        Active {
            file: File::open("/dev/null").unwrap(),
            event: new_event().unwrap(),
            reader: Reader::Mmap {
                map,
                offsets: all,
                fetched: offsets.len(),
                next: 0,
                flushed: Cell::new(0),
            },
            linktype: DLT_USB_LINUX_MMAPPED,
            snapshot,
            packet: Vec::new(),
            filter,
            packets_read: 0,
        }
    }

    /// usb_read_linux_mmap over the events of one fetch: the snapshot cuts
    /// the data, the filler and an event past the end of the ring give
    /// nothing, and the filter sees the cut packet with its whole length.
    #[test]
    fn events_are_read_from_the_ring_as_in_libpcap() {
        let mut map = Map::fake(4096);
        let data: Vec<u8> = (0..=255).collect();
        map.write(0, &header(b'C', 3, 0x81, 0, 256, 256));
        map.write(64, &data);
        map.write(512, &header(b'@', 0, 0, 0, 0, 0));
        map.write(1024, &header(b'S', 3, 0x01, 0, 40, 0));
        let mut a = fake(map, &[0, 512, 4064, 1024], 64 + 100, None);
        let first = a.next_mmapped().unwrap().unwrap();
        assert_eq!((first.caplen, first.len), (164, 320));
        assert_eq!((first.sec, first.frac), (1_700_000_000, 123_456));
        assert_eq!(a.packet.get(64..), Some(&data[..100]));
        assert_eq!(a.next_mmapped().unwrap(), None);
        assert_eq!(a.next_mmapped().unwrap(), None);
        let last = a.next_mmapped().unwrap().unwrap();
        assert_eq!((last.caplen, last.len), (64, 104));
        assert_eq!(a.packets_read, 2);

        let mut map = Map::fake(4096);
        map.write(0, &header(b'C', 3, 0x81, 0, 256, 256));
        map.write(256, &header(b'S', 3, 0x01, 0, 8, 0));
        let filter: Userland = Box::new(|packet, len, _| packet.len() == 64 && len > 64);
        let mut a = fake(map, &[0, 256], 64 + 100, Some(filter));
        assert_eq!(a.next_mmapped().unwrap(), None);
        let kept = a.next_mmapped().unwrap().unwrap();
        assert_eq!((kept.caplen, kept.len), (64, 72));
        assert_eq!(a.packets_read, 1);
    }

    /// Names that libpcap 1.11.1 does not take for buses go to the
    /// interfaces, and never to an older libpcap of the system.
    #[test]
    fn other_names_of_usbmon_stay_out_of_libpcap() {
        for name in [&b"usbmon4294967296"[..], b"usbmon", b"usbmon+1", b"nflogx"] {
            let capture = crate::Capture::create(name).unwrap();
            assert!(!capture.uses_libpcap(), "{}", String::from_utf8_lossy(name));
        }
    }

    /// The activation has the statuses and texts of usb_activate. A bus
    /// that the system does not have has no device.
    #[test]
    fn missing_buses_have_no_device() {
        let mut usb = Usb::new(u32::MAX);
        assert_eq!(usb.setdirection(1), PCAP_ERROR_NOT_ACTIVATED);
        assert_eq!(usb.geterr(), "This handle hasn't been activated yet");
        assert_eq!(usb.activate(), PCAP_ERROR_NO_SUCH_DEVICE);
        assert_eq!(usb.geterr(), statustostr(PCAP_ERROR_NO_SUCH_DEVICE));
        assert_eq!(
            usb.set_tstamp_precision(true),
            PCAP_ERROR_TSTAMP_PRECISION_NOTSUP
        );
        assert_eq!(usb.set_tstamp_type(1), PCAP_WARNING_TSTAMP_TYPE_NOTSUP);
    }
}
