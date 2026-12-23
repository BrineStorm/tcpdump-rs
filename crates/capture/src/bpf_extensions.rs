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
 */

//! The Linux extensions of BPF that a packet socket has. Any Linux build
//! checks them, also where the capture goes through libpcap, so the filter
//! compiler sees the same socket as gencode.c of libpcap on Linux.

use std::ffi::{c_int, c_void};
use std::os::fd::RawFd;

unsafe extern "C" {
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
}

const AF_PACKET: c_int = 17;
// The values of asm-generic/socket.h. Alpha, MIPS, PA-RISC and SPARC have
// others, and there the flags stay 0.
const SOL_SOCKET: c_int = 1;
const SO_DOMAIN: c_int = 39;
const SO_BPF_EXTENSIONS: c_int = 48;
/// linux/filter.h, the first extension of the kernel that gives the tag
/// it took out of a packet.
const SKF_AD_VLAN_TAG_PRESENT: u32 = 48;
/// pcap-int.h.
const BPF_SPECIAL_VLAN_HANDLING: u32 = 0x1;
const BPF_SPECIAL_BASIC_HANDLING: u32 = 0x2;

/// An int option of the socket level.
fn get_int(fd: RawFd, name: c_int) -> Option<c_int> {
    let mut value: c_int = 0;
    let mut len = size_of::<c_int>() as u32;
    // SAFETY: the value is an int and the kernel writes at most `len` bytes.
    let status = unsafe { getsockopt(fd, SOL_SOCKET, name, (&raw mut value).cast(), &mut len) };
    (status == 0).then_some(value)
}

/// The flags of pcap-int.h that pcap-linux.c, activate_pf_packet, sets:
/// the basic ones for any packet socket and the VLAN ones when the kernel
/// has SKF_AD_VLAN_TAG_PRESENT.
pub(crate) fn bpf_codegen_flags(fd: RawFd) -> u32 {
    let generic = cfg!(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    ));
    if !generic || fd < 0 || get_int(fd, SO_DOMAIN) != Some(AF_PACKET) {
        return 0;
    }
    let vlan = get_int(fd, SO_BPF_EXTENSIONS)
        .is_some_and(|n| u32::try_from(n).is_ok_and(|n| n >= SKF_AD_VLAN_TAG_PRESENT));
    BPF_SPECIAL_BASIC_HANDLING | if vlan { BPF_SPECIAL_VLAN_HANDLING } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_packet_socket_has_the_extensions() {
        assert_eq!(bpf_codegen_flags(-1), 0);
        // The standard input of a test is a pipe, a file or a terminal.
        assert_eq!(bpf_codegen_flags(0), 0);
    }
}
