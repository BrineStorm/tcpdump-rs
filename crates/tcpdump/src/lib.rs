//! Port of tcpdump to Rust.
//!
//! The output follows the original byte for byte. The test suite of the
//! original decides what is correct.

#![forbid(unsafe_code)]

pub mod addrtoname;
pub mod aes;
pub mod af;
pub mod aria;
pub mod blowfish;
pub mod camellia;
pub mod cast5;
pub mod chacha20;
pub mod chdlc;
pub mod checksum;
pub mod des;
pub mod ethertype;
pub mod evp;
pub mod evp_names;
pub mod extract;
pub mod getopt;
pub mod getservent;
pub mod gmpls;
pub mod in_cksum;
pub mod ipproto;
pub mod l2vpn;
pub mod llc;
pub mod md5;
pub mod mib;
pub mod modes;
pub mod mpls;
pub mod netdissect;
pub mod nfs;
pub mod nlpid;
pub mod ntp;
pub mod ospf;
pub mod oui;
pub mod parsenfsfh;
pub mod pcap;
pub mod ppp;
pub mod print;
pub mod print_802_11;
pub mod print_802_15_4;
pub mod print_ah;
pub mod print_ahcp;
pub mod print_aodv;
pub mod print_aoe;
pub mod print_ap1394;
pub mod print_arcnet;
pub mod print_arista;
pub mod print_arp;
pub mod print_ascii;
pub mod print_atalk;
pub mod print_atm;
pub mod print_babel;
pub mod print_bcm_li;
pub mod print_beep;
pub mod print_bfd;
pub mod print_bgp;
pub mod print_bootp;
pub mod print_brcmtag;
pub mod print_bt;
pub mod print_calm_fast;
pub mod print_carp;
pub mod print_cdp;
pub mod print_cfm;
pub mod print_chdlc;
pub mod print_cip;
pub mod print_cnfp;
pub mod print_dccp;
pub mod print_decnet;
pub mod print_dhcp6;
pub mod print_domain;
pub mod print_dsa;
pub mod print_dtp;
pub mod print_dvmrp;
pub mod print_eap;
pub mod print_egp;
pub mod print_eigrp;
pub mod print_enc;
pub mod print_esp;
pub mod print_ether;
pub mod print_fddi;
pub mod print_forces;
pub mod print_fr;
pub mod print_frag6;
pub mod print_ftp;
pub mod print_geneve;
pub mod print_geonet;
pub mod print_gre;
pub mod print_hncp;
pub mod print_hsrp;
pub mod print_http;
pub mod print_icmp;
pub mod print_icmp6;
pub mod print_igmp;
pub mod print_igrp;
pub mod print_ip;
pub mod print_ip6;
pub mod print_ip6opts;
pub mod print_ip_demux;
pub mod print_ipcomp;
pub mod print_ipfc;
pub mod print_ipnet;
pub mod print_ipoib;
pub mod print_ipx;
pub mod print_isakmp;
pub mod print_isoclns;
pub mod print_juniper;
pub mod print_krb;
pub mod print_l2tp;
pub mod print_lane;
pub mod print_ldp;
pub mod print_lisp;
pub mod print_llc;
pub mod print_lldp;
pub mod print_lmp;
pub mod print_loopback;
pub mod print_lspping;
pub mod print_lwapp;
pub mod print_lwres;
pub mod print_m3ua;
pub mod print_macsec;
pub mod print_mobile;
pub mod print_mobility;
pub mod print_mpcp;
pub mod print_mpls;
pub mod print_mptcp;
pub mod print_msdp;
pub mod print_msnlb;
pub mod print_nflog;
pub mod print_nfs;
pub mod print_nsh;
pub mod print_ntp;
pub mod print_null;
pub mod print_olsr;
pub mod print_openflow;
pub mod print_openflow_1_0;
pub mod print_openflow_1_3;
pub mod print_ospf;
pub mod print_ospf6;
pub mod print_pflog;
pub mod print_pgm;
pub mod print_pim;
pub mod print_pktap;
pub mod print_ppi;
pub mod print_ppp;
pub mod print_pppoe;
pub mod print_pptp;
pub mod print_ptp;
pub mod print_radius;
pub mod print_raw;
pub mod print_realtek;
pub mod print_resp;
pub mod print_rip;
pub mod print_ripng;
pub mod print_rpki_rtr;
pub mod print_rsvp;
pub mod print_rt6;
pub mod print_rtsp;
pub mod print_rx;
pub mod print_sctp;
pub mod print_sflow;
pub mod print_sip;
pub mod print_sl;
pub mod print_sll;
pub mod print_slow;
#[cfg(feature = "smb")]
pub mod print_smb;
pub mod print_smtp;
pub mod print_snmp;
pub mod print_someip;
pub mod print_ssh;
pub mod print_stp;
pub mod print_sunatm;
pub mod print_sunrpc;
pub mod print_symantec;
pub mod print_syslog;
pub mod print_tcp;
pub mod print_telnet;
pub mod print_tftp;
pub mod print_timed;
pub mod print_tipc;
pub mod print_token;
pub mod print_udld;
pub mod print_udp;
pub mod print_unsupported;
pub mod print_usb;
pub mod print_vqp;
pub mod print_vrrp;
pub mod print_vsock;
pub mod print_vtp;
pub mod print_vxlan;
pub mod print_vxlan_gpe;
pub mod print_wb;
pub mod print_whois;
pub mod print_zep;
pub mod print_zephyr;
pub mod print_zeromq;
pub mod rc2;
pub mod rc4;
pub mod rpc_msg;
pub mod sboxes;
pub mod seed;
pub mod sha1;
pub mod signature;
pub mod sm4;
#[cfg(feature = "smb")]
pub mod smbutil;
pub mod tcp;
pub mod tcpdump;
pub mod udp;
pub mod util_print;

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
