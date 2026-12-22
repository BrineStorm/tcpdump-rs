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

//! The list of interfaces on Linux without libpcap, pcap_findalldevs of
//! libpcap 1.11.1 built like the original of the tests. That build has the
//! interfaces of the kernel from pcap-linux.c and fad-getad.c, `any`, the
//! USB buses of pcap-usb-linux.c and the netfilter queues of
//! pcap-netfilter-linux.c, and lacks D-Bus, Bluetooth and RDMA.

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::os::fd::AsRawFd;
use std::ptr;

use crate::pcap_linux::{
    AF_NETLINK, ARPHRD_LOOPBACK, EAFNOSUPPORT, EINVAL, ENODEV, EOPNOTSUPP, EPERM, SOCK_RAW, errmsg,
    errno, get_if_ioctl_socket, socket_of, sysfs,
};
use crate::{
    Device, PCAP_IF_CONNECTION_STATUS, PCAP_IF_CONNECTION_STATUS_CONNECTED,
    PCAP_IF_CONNECTION_STATUS_DISCONNECTED, PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE,
    PCAP_IF_LOOPBACK, PCAP_IF_NO_INJECT, PCAP_IF_RUNNING, PCAP_IF_UP, PCAP_IF_WIRELESS,
};

// linux/netlink.h.
const NETLINK_NETFILTER: c_int = 12;

// linux/if.h, the flags of an interface.
const IFF_UP: c_uint = 0x1;
const IFF_LOOPBACK: c_uint = 0x8;
const IFF_RUNNING: c_uint = 0x40;

// linux/ethtool.h.
const ETHTOOL_GLINK: u32 = 0xa;

// asm-generic/errno.h.
const EPROTONOSUPPORT: i32 = 93;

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

/// pcap.c, pcap_findalldevs, with the sources of the build of the original.
pub(crate) fn find_all_devices() -> Result<Vec<Device>, String> {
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
    usb_findalldevs(&mut list);
    netfilter_findalldevs(&mut list)?;
    Ok(list)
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
fn add_dev(list: &mut Vec<Device>, name: &[u8], flags: u32, description: Option<&[u8]>) {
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
        match scan_unsigned(&text) {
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
    match crate::ring::ethtool(sock.as_raw_fd(), name, ETHTOOL_GLINK) {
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

/// The number of fscanf with `%u`: blanks, a sign and digits, which wrap
/// like strtoul. None without a digit.
fn scan_unsigned(text: &str) -> Option<u32> {
    let text = text.trim_start();
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, text.get(1..)?),
        Some(b'+') => (false, text.get(1..)?),
        _ => (false, text),
    };
    let end = digits.bytes().take_while(u8::is_ascii_digit).count();
    let digits = digits.get(..end).filter(|d| !d.is_empty())?;
    let value = digits
        .parse::<u64>()
        .map_or(u32::MAX, |n| u32::try_from(n).unwrap_or(u32::MAX));
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// The number of sscanf with `%d`: blanks, a sign and digits, which strtol
/// stops at the limits of a long and the int keeps the low bits of. None
/// without a digit.
fn scan_int(text: &[u8]) -> Option<i32> {
    let start = text.iter().take_while(|b| b.is_ascii_whitespace()).count();
    let text = text.get(start..)?;
    let (negative, digits) = match text.first() {
        Some(b'-') => (true, text.get(1..)?),
        Some(b'+') => (false, text.get(1..)?),
        _ => (false, text),
    };
    let end = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    let digits = digits.get(..end).filter(|d| !d.is_empty())?;
    let mut value: i64 = 0;
    for &digit in digits {
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(digit - b'0'));
    }
    let value = if negative {
        value.saturating_neg()
    } else {
        value
    };
    // The conversion of a long to an int keeps the low bits on Linux.
    let [a, b, c, d, ..] = value.to_le_bytes();
    Some(i32::from_le_bytes([a, b, c, d]))
}

/// pcap-usb-linux.c, usb_findalldevs and usb_dev_add, a device for each
/// `/dev/usbmonN`. The names and descriptions are cut to the buffers of
/// snprintf, 10 and 30 bytes with the NUL.
fn usb_findalldevs(list: &mut Vec<Device>) {
    let Ok(dir) = std::fs::read_dir("/dev") else {
        return;
    };
    for entry in dir.flatten() {
        use std::os::unix::ffi::OsStrExt;
        let file = entry.file_name();
        let Some(n) = file.as_bytes().strip_prefix(b"usbmon").and_then(scan_int) else {
            continue;
        };
        let mut name = format!("usbmon{n}").into_bytes();
        name.truncate(9);
        if n == 0 {
            add_dev(
                list,
                &name,
                PCAP_IF_NO_INJECT | PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE,
                Some(b"Raw USB traffic, all USB buses"),
            );
        } else {
            let mut description = format!("Raw USB traffic, bus number {n}").into_bytes();
            description.truncate(29);
            add_dev(list, &name, PCAP_IF_NO_INJECT, Some(&description));
        }
    }
}

/// pcap-netfilter-linux.c, netfilter_findalldevs, the log and the queue of
/// netfilter when the kernel has netlink sockets for it.
fn netfilter_findalldevs(list: &mut Vec<Device>) -> Result<(), String> {
    match socket_of(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) {
        Ok(_) => {}
        Err(EAFNOSUPPORT | EPROTONOSUPPORT) => return Ok(()),
        Err(e) => return Err(errmsg(e, "Can't open netlink socket")),
    }
    let flags = PCAP_IF_NO_INJECT | PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE;
    add_dev(
        list,
        b"nflog",
        flags,
        Some(b"Linux netfilter log (NFLOG) interface"),
    );
    add_dev(
        list,
        b"nfqueue",
        flags,
        Some(b"Linux netfilter queue (NFQUEUE) interface"),
    );
    Ok(())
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
    fn numbers_are_read_like_scanf() {
        assert_eq!(scan_unsigned("772\n"), Some(772));
        assert_eq!(scan_unsigned(" +1"), Some(1));
        assert_eq!(scan_unsigned("-1"), Some(u32::MAX));
        assert_eq!(scan_unsigned("x"), None);
        assert_eq!(scan_int(b"3"), Some(3));
        assert_eq!(scan_int(b"-2x"), Some(-2));
        assert_eq!(scan_int(b"4294967297"), Some(1));
        assert_eq!(scan_int(b"99999999999999999999"), Some(-1));
        assert_eq!(scan_int(b""), None);
        assert_eq!(scan_int(b"x1"), None);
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
