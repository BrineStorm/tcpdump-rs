//! Port of tcpdump to Rust.
//!
//! The output follows the original byte for byte. The test suite of the
//! original decides what is correct.

#![forbid(unsafe_code)]

mod addrtoname;
mod aes;
mod af;
mod aria;
mod blowfish;
mod camellia;
mod cast5;
mod chacha20;
mod chdlc;
mod checksum;
mod des;
mod ethertype;
mod evp;
mod evp_names;
mod extract;
mod getopt;
mod getservent;
mod gmpls;
mod in_cksum;
mod ipproto;
mod l2vpn;
mod llc;
mod md5;
mod mib;
mod modes;
mod mpls;
mod netdissect;
mod nfs;
mod nlpid;
mod ntp;
mod ospf;
mod oui;
mod parsenfsfh;
pub mod pcap;
mod ppp;
mod print;
mod print_802_11;
mod print_802_15_4;
mod print_ah;
mod print_ahcp;
mod print_aodv;
mod print_aoe;
mod print_ap1394;
mod print_arcnet;
mod print_arista;
mod print_arp;
mod print_ascii;
mod print_atalk;
mod print_atm;
mod print_babel;
mod print_bcm_li;
mod print_beep;
mod print_bfd;
mod print_bgp;
mod print_bootp;
mod print_brcmtag;
mod print_bt;
mod print_calm_fast;
mod print_carp;
mod print_cdp;
mod print_cfm;
mod print_chdlc;
mod print_cip;
mod print_cnfp;
mod print_dccp;
mod print_decnet;
mod print_dhcp6;
mod print_domain;
mod print_dsa;
mod print_dtp;
mod print_dvmrp;
mod print_eap;
mod print_egp;
mod print_eigrp;
mod print_enc;
mod print_esp;
mod print_ether;
mod print_fddi;
mod print_forces;
mod print_fr;
mod print_frag6;
mod print_ftp;
mod print_geneve;
mod print_geonet;
mod print_gre;
mod print_hncp;
mod print_hsrp;
mod print_http;
mod print_icmp;
mod print_icmp6;
mod print_igmp;
mod print_igrp;
mod print_ip;
mod print_ip6;
mod print_ip6opts;
mod print_ip_demux;
mod print_ipcomp;
mod print_ipfc;
mod print_ipnet;
mod print_ipoib;
mod print_ipx;
mod print_isakmp;
mod print_isoclns;
mod print_juniper;
mod print_krb;
mod print_l2tp;
mod print_lane;
mod print_ldp;
mod print_lisp;
mod print_llc;
mod print_lldp;
mod print_lmp;
mod print_loopback;
mod print_lspping;
mod print_lwapp;
mod print_lwres;
mod print_m3ua;
mod print_macsec;
mod print_mobile;
mod print_mobility;
mod print_mpcp;
mod print_mpls;
mod print_mptcp;
mod print_msdp;
mod print_msnlb;
mod print_nflog;
mod print_nfs;
mod print_nsh;
mod print_ntp;
mod print_null;
mod print_olsr;
mod print_openflow;
mod print_openflow_1_0;
mod print_openflow_1_3;
mod print_ospf;
mod print_ospf6;
mod print_pflog;
mod print_pgm;
mod print_pim;
mod print_pktap;
mod print_ppi;
mod print_ppp;
mod print_pppoe;
mod print_pptp;
mod print_ptp;
mod print_radius;
mod print_raw;
mod print_realtek;
mod print_resp;
mod print_rip;
mod print_ripng;
mod print_rpki_rtr;
mod print_rsvp;
mod print_rt6;
mod print_rtsp;
mod print_rx;
mod print_sctp;
mod print_sflow;
mod print_sip;
mod print_sl;
mod print_sll;
mod print_slow;
#[cfg(feature = "smb")]
mod print_smb;
mod print_smtp;
mod print_snmp;
mod print_someip;
mod print_ssh;
mod print_stp;
mod print_sunatm;
mod print_sunrpc;
mod print_symantec;
mod print_syslog;
mod print_tcp;
mod print_telnet;
mod print_tftp;
mod print_timed;
mod print_tipc;
mod print_token;
mod print_udld;
mod print_udp;
mod print_unsupported;
mod print_usb;
mod print_vqp;
mod print_vrrp;
mod print_vsock;
mod print_vtp;
mod print_vxlan;
mod print_vxlan_gpe;
mod print_wb;
mod print_whois;
mod print_zep;
mod print_zephyr;
mod print_zeromq;
mod rc2;
mod rc4;
mod rpc_msg;
mod sboxes;
mod seed;
mod sha1;
mod signature;
mod sm4;
#[cfg(feature = "smb")]
mod smbutil;
mod tcp;
mod tcpdump;
mod udp;
mod util_print;

#[cfg(test)]
mod upstream_test;

use std::ffi::OsString;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// Exit statuses of the original, `status_exit_codes_t` in status-exit-codes.h.
pub const S_SUCCESS: u8 = 0;
pub const S_ERR_HOST_PROGRAM: u8 = 1;
pub const S_ERR_ND_MEM_ALLOC: u8 = 12;
pub const S_ERR_ND_OPEN_FILE: u8 = 13;
pub const S_ERR_ND_WRITE_FILE: u8 = 14;
pub const S_ERR_ND_ESP_SECRET: u8 = 15;

/// Runs the program with the given command line, `args[0]` being the program
/// name, and returns its exit status.
///
/// Whatever the port cannot do yet is reported with a `** Not implemented`
/// line on the standard output. The original never prints such a line, so a
/// test that depends on a missing part fails in the comparison.
pub fn run(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    tcpdump::main(args, out, err)
}

/// Whether the standard output has turned binary. sf-pcap.c,
/// pcap_setup_dump, does that with SET_BINMODE on Windows before it writes
/// a dump file to the standard output.
static STDOUT_BINARY: AtomicBool = AtomicBool::new(false);

/// Turns the standard output binary from here on, SET_BINMODE(stdout).
pub(crate) fn set_stdout_binmode() {
    STDOUT_BINARY.store(true, Ordering::Relaxed);
}

/// A stream in the text mode of the C runtime of Windows, where the
/// original writes every line feed as CR LF. The standard output leaves the
/// text mode once a dump file goes there.
#[derive(Debug)]
pub struct TextMode<W> {
    inner: W,
    stdout: bool,
}

impl<W: Write> TextMode<W> {
    /// The standard output, which a dump file turns binary.
    pub fn stdout(inner: W) -> TextMode<W> {
        TextMode {
            inner,
            stdout: true,
        }
    }

    /// The standard error, which stays in the text mode.
    pub fn stderr(inner: W) -> TextMode<W> {
        TextMode {
            inner,
            stdout: false,
        }
    }
}

impl<W: Write> Write for TextMode<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.stdout && STDOUT_BINARY.load(Ordering::Relaxed) {
            return self.inner.write(buf);
        }
        let mut text = Vec::with_capacity(buf.len() + buf.len() / 32);
        for &byte in buf {
            if byte == b'\n' {
                text.push(b'\r');
            }
            text.push(byte);
        }
        self.inner.write_all(&text)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_mode_writes_line_feeds_as_cr_lf() {
        let mut err = TextMode::stderr(Vec::new());
        write!(err, "a\nb\r\n\nGot 3\r").expect("a write to memory");
        assert_eq!(err.inner, b"a\r\nb\r\r\n\r\nGot 3\r");
    }
}
