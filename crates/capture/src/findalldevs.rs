/*
 * Copyright (c) 1994, 1995, 1996, 1997, 1998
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

//! The list of interfaces on Linux, pcap_findalldevs of libpcap 1.11.1. It
//! has the interfaces of the kernel from pcap-linux.c and fad-getad.c,
//! `any`, the USB buses of pcap-usb-linux.c and the netfilter queues of
//! pcap-netfilter-linux.c. The devices of the other modules, such as
//! Bluetooth, D-Bus and RDMA, come from the libpcap of the system when there
//! is one, since the capture from them goes through it.

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::os::fd::AsRawFd;
use std::ptr;

use crate::pcap_linux::{
    ARPHRD_LOOPBACK, EINVAL, ENODEV, EOPNOTSUPP, EPERM, errmsg, errno, get_if_ioctl_socket, sysfs,
};
use crate::scan::scan_unsigned;
use crate::{
    Device, PCAP_IF_CONNECTION_STATUS, PCAP_IF_CONNECTION_STATUS_CONNECTED,
    PCAP_IF_CONNECTION_STATUS_DISCONNECTED, PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE,
    PCAP_IF_LOOPBACK, PCAP_IF_NO_INJECT, PCAP_IF_RUNNING, PCAP_IF_UP, PCAP_IF_WIRELESS,
};

// linux/if.h, the flags of an interface.
const IFF_UP: c_uint = 0x1;
const IFF_LOOPBACK: c_uint = 0x8;
const IFF_RUNNING: c_uint = 0x40;

// linux/if_arp.h, the wireless hardware types of get_if_flags.
const ARPHRD_IRDA: u32 = 783;
const ARPHRD_IEEE80211: u32 = 801;
const ARPHRD_IEEE80211_PRISM: u32 = 802;
const ARPHRD_IEEE80211_RADIOTAP: u32 = 803;
const ARPHRD_IEEE802154: u32 = 804;
const ARPHRD_IEEE802154_MONITOR: u32 = 805;
const ARPHRD_6LOWPAN: u32 = 825;

/// ifaddrs.h, struct ifaddrs.
#[repr(C)]
struct Ifaddrs {
    next: *mut Ifaddrs,
    name: *mut c_char,
    flags: c_uint,
    addr: *mut c_void,
    netmask: *mut c_void,
    ifu: *mut c_void,
    data: *mut c_void,
}

unsafe extern "C" {
    fn getifaddrs(list: *mut *mut Ifaddrs) -> c_int;
    fn freeifaddrs(list: *mut Ifaddrs);
}

/// pcap.c, pcap_findalldevs.
pub(crate) fn find_all_devices() -> Result<Vec<Device>, String> {
    // A libpcap that can't be loaded or that gives no list adds nothing.
    let others = crate::pcap::Pcap::get()
        .and_then(|pcap| pcap.find_all_devices())
        .unwrap_or_default();
    with_other_sources(others)
}

/// The list with those of the devices `others` of the system's libpcap that
/// its other modules made.
fn with_other_sources(others: Vec<Device>) -> Result<Vec<Device>, String> {
    let mut list = Vec::new();
    // pcap-linux.c, pcapint_platform_finddevs.
    for (name, flags) in interfaces()? {
        find_or_add_if(&mut list, &name, flags)?;
    }
    add_dev(
        &mut list,
        b"any",
        PCAP_IF_UP | PCAP_IF_RUNNING | PCAP_IF_NO_INJECT | PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE,
        Some(b"Pseudo-device that captures on all interfaces"),
    );
    let (before_usb, after_netfilter) = other_sources(&list, others);
    for dev in before_usb {
        add_dev(&mut list, &dev.name, dev.flags, dev.description.as_deref());
    }
    crate::pcap_usb_linux::usb_findalldevs(&mut list);
    crate::pcap_netfilter_linux::netfilter_findalldevs(&mut list)?;
    for dev in after_netfilter {
        add_dev(&mut list, &dev.name, dev.flags, dev.description.as_deref());
    }
    Ok(list)
}

/// The devices of `others` that other modules of libpcap made and `list`
/// lacks, those before the USB devices and those after netfilter in the order
/// of capture_source_types.
fn other_sources(list: &[Device], others: Vec<Device>) -> (Vec<Device>, Vec<Device>) {
    others
        .into_iter()
        .filter(|dev| {
            crate::capture::other_source_of_libpcap(&dev.name)
                && !list.iter().any(|seen| seen.name == dev.name)
        })
        .partition(|dev| {
            dev.name.starts_with(b"dag")
                || crate::capture::is_myricom_board(&dev.name)
                || dev.name.starts_with(b"bluetooth")
        })
}

/// The names and the flags of the entries of getifaddrs, in its order, with
/// the label of an alias such as `eth0:1` taken off as in
/// pcapint_findalldevs_interfaces of fad-getad.c.
fn interfaces() -> Result<Vec<(Vec<u8>, c_uint)>, String> {
    let mut list: *mut Ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs writes a list that freeifaddrs frees below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(errmsg(errno(), "getifaddrs"));
    }
    let mut entries = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: the entries of getifaddrs are valid until freeifaddrs,
        // and their names end with a NUL.
        let ifa = unsafe { &*entry };
        if !ifa.name.is_null() {
            // SAFETY: as above.
            let name = unsafe { CStr::from_ptr(ifa.name) }.to_bytes();
            entries.push((without_alias(name).to_vec(), ifa.flags));
        }
        entry = ifa.next;
    }
    // SAFETY: the list came from getifaddrs and is freed once.
    unsafe { freeifaddrs(list) };
    Ok(entries)
}

/// The name without a `:` and digits at its end.
fn without_alias(name: &[u8]) -> &[u8] {
    match name.iter().position(|&b| b == b':') {
        Some(at) if name.iter().skip(at + 1).all(u8::is_ascii_digit) => {
            name.get(..at).unwrap_or(name)
        }
        _ => name,
    }
}

/// pcap.c, pcapint_find_or_add_if and pcapint_find_or_add_dev. An interface
/// seen before keeps its flags. A new one gets those of get_if_flags. Linux
/// has no SIOCGIFDESCR, so it has no description.
fn find_or_add_if(list: &mut Vec<Device>, name: &[u8], if_flags: c_uint) -> Result<(), String> {
    if list.iter().any(|dev| dev.name == name) {
        return Ok(());
    }
    let mut flags = 0;
    if if_flags & IFF_LOOPBACK != 0 {
        flags |= PCAP_IF_LOOPBACK;
    }
    if if_flags & IFF_UP != 0 {
        flags |= PCAP_IF_UP;
    }
    if if_flags & IFF_RUNNING != 0 {
        flags |= PCAP_IF_RUNNING;
    }
    let flags = get_if_flags(name, flags)?;
    add_dev(list, name, flags, None);
    Ok(())
}

/// pcap.c, get_figure_of_merit. The list puts the lower values first.
fn get_figure_of_merit(dev: &Device) -> u32 {
    let mut n = 0;
    if dev.flags & PCAP_IF_RUNNING == 0 {
        n |= 0x8000_0000;
    }
    if dev.flags & PCAP_IF_UP == 0 {
        n |= 0x4000_0000;
    }
    if dev.flags & PCAP_IF_WIRELESS == 0
        && dev.flags & PCAP_IF_CONNECTION_STATUS == PCAP_IF_CONNECTION_STATUS_DISCONNECTED
    {
        n |= 0x2000_0000;
    }
    if dev.flags & PCAP_IF_LOOPBACK != 0 {
        n |= 0x1000_0000;
    }
    if dev.name == b"any" {
        n |= 0x0800_0000;
    }
    n
}

/// pcap.c, pcapint_add_dev. The device goes after the last one whose figure
/// of merit is not higher.
pub(crate) fn add_dev(list: &mut Vec<Device>, name: &[u8], flags: u32, description: Option<&[u8]>) {
    let dev = Device {
        name: name.to_vec(),
        description: description.map(<[u8]>::to_vec),
        flags,
    };
    let merit = get_figure_of_merit(&dev);
    let at = list
        .iter()
        .position(|next| merit < get_figure_of_merit(next))
        .unwrap_or(list.len());
    list.insert(at, dev);
}

/// pcap-linux.c, get_if_flags, whether the interface is wireless and whether
/// it is connected.
fn get_if_flags(name: &[u8], mut flags: u32) -> Result<u32, String> {
    let device = String::from_utf8_lossy(name);
    if flags & PCAP_IF_LOOPBACK != 0 {
        return Ok(flags | PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE);
    }
    let sock = get_if_ioctl_socket().map_err(|e| {
        errmsg(
            e,
            &format!("Can't create socket to get ethtool information for {device}"),
        )
    })?;
    // is_wifi. The type of Wi-Fi in /sys is Ethernet unless the interface
    // is in monitor mode.
    if std::fs::metadata(sysfs(name, "wireless")).is_ok() {
        flags |= PCAP_IF_WIRELESS;
    } else if let Ok(text) = std::fs::read_to_string(sysfs(name, "type")) {
        match scan_unsigned(text.as_bytes()) {
            Some(arptype) if arptype == u32::from(ARPHRD_LOOPBACK) => return Ok(flags),
            Some(
                ARPHRD_IRDA
                | ARPHRD_IEEE80211
                | ARPHRD_IEEE80211_PRISM
                | ARPHRD_IEEE80211_RADIOTAP
                | ARPHRD_IEEE802154
                | ARPHRD_IEEE802154_MONITOR
                | ARPHRD_6LOWPAN,
            ) => flags |= PCAP_IF_WIRELESS,
            _ => {}
        }
    }
    match crate::ring::ethtool(sock.as_raw_fd(), name, crate::ring::EthtoolGet::GLINK) {
        Ok(0) => Ok(flags | PCAP_IF_CONNECTION_STATUS_DISCONNECTED),
        Ok(_) => Ok(flags | PCAP_IF_CONNECTION_STATUS_CONNECTED),
        Err(EOPNOTSUPP | EINVAL) => Ok(flags | PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE),
        // No such device any more, or no rights to ask: the status stays
        // unknown.
        Err(ENODEV | EPERM) => Ok(flags),
        Err(e) => Err(errmsg(
            e,
            &format!("{device}: SIOCETHTOOL(ETHTOOL_GLINK) ioctl failed"),
        )),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The layout of struct ifaddrs for the C compiler.
    pub(crate) fn layout_asserts() -> String {
        let mut asserts = String::from("#include <ifaddrs.h>\n");
        for (name, at) in [
            ("ifa_next", std::mem::offset_of!(Ifaddrs, next)),
            ("ifa_name", std::mem::offset_of!(Ifaddrs, name)),
            ("ifa_flags", std::mem::offset_of!(Ifaddrs, flags)),
            ("ifa_data", std::mem::offset_of!(Ifaddrs, data)),
        ] {
            asserts +=
                &format!("_Static_assert(offsetof(struct ifaddrs, {name}) == {at}, \"{name}\");\n");
        }
        asserts
    }

    fn names(list: &[Device]) -> Vec<&str> {
        list.iter()
            .map(|dev| std::str::from_utf8(&dev.name).unwrap())
            .collect()
    }

    #[test]
    fn devices_are_in_the_order_of_their_merit() {
        let mut list = Vec::new();
        let up = PCAP_IF_UP | PCAP_IF_RUNNING;
        add_dev(&mut list, b"lo", up | PCAP_IF_LOOPBACK, None);
        add_dev(&mut list, b"down", 0, None);
        add_dev(
            &mut list,
            b"eth0",
            up | PCAP_IF_CONNECTION_STATUS_CONNECTED,
            None,
        );
        add_dev(
            &mut list,
            b"cable",
            up | PCAP_IF_CONNECTION_STATUS_DISCONNECTED,
            None,
        );
        let wifi = up | PCAP_IF_WIRELESS | PCAP_IF_CONNECTION_STATUS_DISCONNECTED;
        add_dev(&mut list, b"wlan0", wifi, None);
        add_dev(&mut list, b"any", up, None);
        add_dev(&mut list, b"eth1", up, None);
        add_dev(&mut list, b"nflog", PCAP_IF_NO_INJECT, None);
        assert_eq!(
            names(&list),
            [
                "eth0", "wlan0", "eth1", "any", "lo", "cable", "down", "nflog"
            ]
        );
    }

    #[test]
    fn an_alias_has_the_name_of_its_interface() {
        assert_eq!(without_alias(b"eth0:1"), b"eth0");
        assert_eq!(without_alias(b"eth0:"), b"eth0");
        assert_eq!(without_alias(b"eth0:a"), b"eth0:a");
        assert_eq!(without_alias(b"eth0"), b"eth0");
    }

    #[test]
    fn the_devices_of_other_modules_are_around_usb_and_netfilter() {
        let dev = |name: &[u8]| Device {
            name: name.to_vec(),
            description: None,
            flags: 0,
        };
        let others = vec![
            dev(b"dbus-system"),
            dev(b"snf0"),
            dev(b"bluetooth-monitor"),
            // The port has these itself.
            dev(b"lo"),
            dev(b"nflog"),
            dev(b"usbmon0"),
            dev(b"eth-of-another-namespace"),
            // An interface of the kernel with the name of another source.
            dev(b"dbus-session"),
        ];
        let list = [dev(b"lo"), dev(b"dbus-session")];
        let (before_usb, after_netfilter) = other_sources(&list, others);
        assert_eq!(names(&before_usb), ["snf0", "bluetooth-monitor"]);
        assert_eq!(names(&after_netfilter), ["dbus-system"]);
    }

    #[test]
    fn the_list_has_the_interfaces_of_the_kernel_and_any() {
        let list = find_all_devices().unwrap();
        assert!(names(&list).contains(&"any"));
        let lo = list.iter().find(|dev| dev.name == b"lo").unwrap();
        assert_eq!(lo.flags & PCAP_IF_LOOPBACK, PCAP_IF_LOOPBACK);
        assert_eq!(lo.description, None);
    }
}
