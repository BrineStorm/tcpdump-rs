// Copyright (c) 1982, 1986, 1993
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//	This product includes software developed by the University of
//	California, Berkeley and its contributors.
// 4. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
//	@(#)tcp.h	8.1 (Berkeley) 6/10/93
//
// TCP header.
// Per RFC 793, September, 1981.

//! The TCP header, its flags, options and well-known ports, after tcp.h.

/// The length of the TCP header without options, `sizeof(struct tcphdr)`.
pub const TCP_HDRLEN: usize = 20;
/// The offsets of the header fields.
pub const TH_SPORT: usize = 0;
pub const TH_DPORT: usize = 2;
pub const TH_SEQ: usize = 4;
pub const TH_ACK_FIELD: usize = 8;
pub const TH_OFFX2: usize = 12;
pub const TH_FLAGS: usize = 13;
pub const TH_WIN: usize = 14;
pub const TH_SUM: usize = 16;
pub const TH_URP: usize = 18;

// The values below are the numeric defines of tcp.h, a test compares them.
pub const TH_FIN: u16 = 0x01;
pub const TH_SYN: u16 = 0x02;
pub const TH_RST: u16 = 0x04;
pub const TH_PUSH: u16 = 0x08;
pub const TH_ACK: u16 = 0x10;
pub const TH_URG: u16 = 0x20;
pub const TH_ECNECHO: u16 = 0x40;
pub const TH_CWR: u16 = 0x80;
pub const TH_AE: u16 = 0x100;

pub const TCPOPT_EOL: u8 = 0;
pub const TCPOPT_NOP: u8 = 1;
pub const TCPOPT_MAXSEG: u8 = 2;
pub const TCPOLEN_MAXSEG: u8 = 4;
pub const TCPOPT_WSCALE: u8 = 3;
pub const TCPOPT_SACKOK: u8 = 4;
pub const TCPOPT_SACK: u8 = 5;
pub const TCPOPT_ECHO: u8 = 6;
pub const TCPOPT_ECHOREPLY: u8 = 7;
pub const TCPOPT_TIMESTAMP: u8 = 8;
pub const TCPOLEN_TIMESTAMP: u8 = 10;
pub const TCPOPT_CC: u8 = 11;
pub const TCPOPT_CCNEW: u8 = 12;
pub const TCPOPT_CCECHO: u8 = 13;
pub const TCPOPT_SIGNATURE: u8 = 19;
pub const TCPOLEN_SIGNATURE: u8 = 18;
pub const TCP_SIGLEN: usize = 16;
pub const TCPOPT_SCPS: u8 = 20;
pub const TCPOPT_UTO: u8 = 28;
pub const TCPOLEN_UTO: u8 = 4;
pub const TCPOPT_TCPAO: u8 = 29;
pub const TCPOPT_MPTCP: u8 = 30;
pub const TCPOPT_FASTOPEN: u8 = 34;
pub const TCPOPT_EXPERIMENT2: u8 = 254;

pub const FTP_PORT: u16 = 21;
pub const SSH_PORT: u16 = 22;
pub const TELNET_PORT: u16 = 23;
pub const SMTP_PORT: u16 = 25;
pub const WHOIS_PORT: u16 = 43;
pub const NAMESERVER_PORT: u16 = 53;
pub const HTTP_PORT: u16 = 80;
pub const NETBIOS_SSN_PORT: u16 = 139;
pub const BGP_PORT: u16 = 179;
pub const RPKI_RTR_PORT: u16 = 323;
pub const SMB_PORT: u16 = 445;
pub const RTSP_PORT: u16 = 554;
pub const MSDP_PORT: u16 = 639;
pub const LDP_PORT: u16 = 646;
pub const PPTP_PORT: u16 = 1723;
pub const NFS_PORT: u16 = 2049;
pub const REDIS_PORT: u16 = 6379;
pub const OPENFLOW_PORT_OLD: u16 = 6633;
pub const OPENFLOW_PORT_IANA: u16 = 6653;
pub const HTTP_PORT_ALT: u16 = 8080;
pub const RTSP_PORT_ALT: u16 = 8554;
pub const BEEP_PORT: u16 = 10288;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    /// A decimal or hexadecimal number of C.
    fn number(text: &str) -> Option<u32> {
        match text.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => text.parse().ok(),
        }
    }

    /// The `pub const NAME: TYPE = VALUE;` lines of this file after the
    /// marker of the defines.
    fn rust_constants(source: &str) -> BTreeMap<&str, u32> {
        source
            .lines()
            .skip_while(|line| !line.contains("the numeric defines of tcp.h"))
            .filter_map(|line| {
                let (name, rest) = line.strip_prefix("pub const ")?.split_once(": ")?;
                let value = rest.split_once(" = ")?.1.strip_suffix(';')?;
                Some((name, number(value).expect("a number")))
            })
            .collect()
    }

    /// The `#define NAME NUMBER` lines of tcp.h.
    fn c_constants(header: &str) -> BTreeMap<&str, u32> {
        header
            .lines()
            .filter_map(|line| {
                let mut words = line
                    .trim_start()
                    .strip_prefix("#define")?
                    .split_whitespace();
                let name = words.next()?;
                Some((name, number(words.next()?)?))
            })
            .collect()
    }

    #[test]
    fn constants_match_the_header_of_the_original() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tcp.h");
        let header = fs::read_to_string(path).expect("tcp.h");
        let expected = c_constants(&header);
        assert_eq!(expected.len(), 55);
        assert_eq!(rust_constants(include_str!("tcp.rs")), expected);
    }
}
