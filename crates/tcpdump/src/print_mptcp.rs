// Copyright (c) 2012
//
// Gregory Detal <gregory.detal@uclouvain.be>
// Christoph Paasch <christoph.paasch@uclouvain.be>
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the University nor of the Laboratory may be used
//    to endorse or promote products derived from this software without
//    specific prior written permission.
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

//! Multipath TCP options, RFC 6824 and RFC 8684. print-mptcp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u16, get_be_u32, get_be_u64, get_u8};
use crate::netdissect::{Netdissect, Stop, nd_print};
use crate::tcp::{TH_ACK, TH_SYN};
use crate::util_print::{bittok2str_nosep, tok2str};

const MPTCP_SUB_TCPRST: u8 = 0x8;

const MP_CAPABLE_A: u8 = 0x80;

const MP_CAPABLE_FLAGS: &[(u8, &str)] = &[
    (MP_CAPABLE_A, "A"),
    (0x40, "B"),
    (0x20, "C"),
    (0x10, "D"),
    (0x08, "E"),
    (0x04, "F"),
    (0x02, "G"),
    (0x01, "H"),
];

const MP_JOIN_B: u8 = 0x01;

const MP_DSS_F: u8 = 0x10;
#[allow(non_upper_case_globals)]
const MP_DSS_m: u8 = 0x08;
const MP_DSS_M: u8 = 0x04;
#[allow(non_upper_case_globals)]
const MP_DSS_a: u8 = 0x02;
const MP_DSS_A: u8 = 0x01;

const MPTCP_ADDR_SUBECHO_BITS: &[(u8, &str)] = &[
    (0x6, "v0-ip6"),
    (0x4, "v0-ip4"),
    (0x1, "v1-echo"),
    (0x0, "v1"),
];

const MP_PRIO_B: u8 = 0x01;

const MP_TCPRST_FLAGS: &[(u8, &str)] = &[(0x08, "U"), (0x04, "V"), (0x02, "W"), (0x01, "T")];

const MP_TCPRST_REASONS: &[(u8, &str)] = &[
    (0x06, "Middlebox interference"),
    (0x05, "Unacceptable performance"),
    (0x04, "Too much outstanding data"),
    (0x03, "Administratively prohibited"),
    (0x02, "Lack of resources"),
    (0x01, "MPTCP-specific error"),
    (0x00, "Unspecified error"),
];

/// A printer of one subtype. It gets the whole option, its length and the
/// flags of the TCP header, and returns false for a damaged option.
type SubtypePrint = fn(&mut Netdissect, &[u8], u32, u16) -> Result<bool, Stop>;

/// The subtypes in the order of their numbers, then the one for all
/// higher numbers. print-mptcp.c, mptcp_options.
const MPTCP_OPTIONS: [(&str, SubtypePrint); 10] = [
    ("capable", mp_capable_print),
    ("join", mp_join_print),
    ("dss", mp_dss_print),
    ("add-addr", add_addr_print),
    ("rem-addr", remove_addr_print),
    ("prio", mp_prio_print),
    ("fail", mp_fail_print),
    ("fast-close", mp_fast_close_print),
    ("tcprst", mp_tcprst_print),
    ("unknown", dummy_print),
];

/// Prints the MPTCP option `opt` of `len` bytes, from its kind byte on, in
/// a segment with the TCP flags `flags`. Returns false for a damaged
/// option. print-mptcp.c, mptcp_print.
pub fn mptcp_print(ndo: &mut Netdissect, opt: &[u8], len: u32, flags: u16) -> Result<bool, Stop> {
    ndo.protocol = "mptcp";
    if len < 3 {
        return Ok(false);
    }
    let subtype = (get_u8(opt, 2)? >> 4).min(MPTCP_SUB_TCPRST + 1);
    let (name, print) = MPTCP_OPTIONS
        .get(usize::from(subtype))
        .copied()
        .unwrap_or(("unknown", dummy_print));
    nd_print!(ndo, " {len} {name}")?;
    print(ndo, opt, len, flags)
}

/// print-mptcp.c, dummy_print.
fn dummy_print(_: &mut Netdissect, _: &[u8], _: u32, _: u16) -> Result<bool, Stop> {
    Ok(true)
}

/// print-mptcp.c, mp_capable_print.
fn mp_capable_print(
    ndo: &mut Netdissect,
    opt: &[u8],
    opt_len: u32,
    flags: u16,
) -> Result<bool, Stop> {
    let syn = (opt_len == 12 || opt_len == 4) && flags & TH_SYN != 0;
    let ack = matches!(opt_len, 20 | 22 | 24) && flags & (TH_SYN | TH_ACK) == TH_ACK;
    if !syn && !ack {
        return Ok(false);
    }
    let version = get_u8(opt, 2)? & 0xf;
    if version > 1 {
        nd_print!(ndo, " Unknown Version ({version})")?;
        return Ok(true);
    }
    nd_print!(ndo, " v{version}")?;
    let mpc_flags = get_u8(opt, 3)?;
    let names = bittok2str_nosep(MP_CAPABLE_FLAGS, u32::from(mpc_flags));
    nd_print!(ndo, " flags [{}]", names.as_deref().unwrap_or("none"))?;
    let csum_enabled = mpc_flags & MP_CAPABLE_A != 0;
    if csum_enabled {
        nd_print!(ndo, " csum")?;
    }
    if opt_len == 12 || opt_len >= 20 {
        nd_print!(ndo, " {{0x{:x}", get_be_u64(opt, 4)?)?;
        if opt_len >= 20 {
            nd_print!(ndo, ",0x{:x}", get_be_u64(opt, 12)?)?;
        }
        // RFC 8684, section 3.1.
        if (opt_len == 22 && !csum_enabled) || opt_len == 24 {
            nd_print!(ndo, ",data_len={}", get_be_u16(opt, 20)?)?;
        }
        nd_print!(ndo, "}}")?;
    }
    Ok(true)
}

/// print-mptcp.c, mp_join_print.
fn mp_join_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, flags: u16) -> Result<bool, Stop> {
    let syn = opt_len == 12 && flags & TH_SYN != 0;
    let syn_ack = opt_len == 16 && flags & (TH_SYN | TH_ACK) == TH_SYN | TH_ACK;
    let ack = opt_len == 24 && flags & TH_ACK != 0;
    if !syn && !syn_ack && !ack {
        return Ok(false);
    }
    if opt_len != 24 {
        if get_u8(opt, 2)? & MP_JOIN_B != 0 {
            nd_print!(ndo, " backup")?;
        }
        nd_print!(ndo, " id {}", get_u8(opt, 3)?)?;
    }
    match opt_len {
        12 => nd_print!(
            ndo,
            " token 0x{:x} nonce 0x{:x}",
            get_be_u32(opt, 4)?,
            get_be_u32(opt, 8)?
        )?,
        16 => nd_print!(
            ndo,
            " hmac 0x{:x} nonce 0x{:x}",
            get_be_u64(opt, 4)?,
            get_be_u32(opt, 12)?
        )?,
        _ => {
            nd_print!(ndo, " hmac 0x")?;
            for i in 4..24 {
                nd_print!(ndo, "{:02x}", get_u8(opt, i)?)?;
            }
        }
    }
    Ok(true)
}

/// print-mptcp.c, mp_dss_print.
fn mp_dss_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, flags: u16) -> Result<bool, Stop> {
    // The flags are needed at least.
    if opt_len < 4 || flags & TH_SYN != 0 {
        return Ok(false);
    }
    let mdss_flags = get_u8(opt, 3)?;
    if mdss_flags & MP_DSS_F != 0 {
        nd_print!(ndo, " fin")?;
    }
    let mut dss = Dss {
        opt,
        at: 4,
        left: opt_len - 4,
    };
    if mdss_flags & MP_DSS_A != 0 {
        nd_print!(ndo, " ack ")?;
        // The flag a tells an ack of eight bytes from one of four.
        if !dss.number_print(ndo, mdss_flags & MP_DSS_a != 0)? {
            return Ok(false);
        }
    }
    if mdss_flags & MP_DSS_M != 0 {
        // The data sequence number, the subflow sequence number, the
        // data-level length and maybe a checksum.
        nd_print!(ndo, " seq ")?;
        if !dss.number_print(ndo, mdss_flags & MP_DSS_m != 0)? {
            return Ok(false);
        }
        if dss.left < 4 {
            return Ok(false);
        }
        nd_print!(ndo, " subseq {}", get_be_u32(opt, dss.at)?)?;
        dss.at += 4;
        dss.left -= 4;
        if dss.left < 2 {
            return Ok(false);
        }
        nd_print!(ndo, " len {}", get_be_u16(opt, dss.at)?)?;
        dss.at += 2;
        dss.left -= 2;
        // The checksum is there only when it was negotiated, the original
        // takes any two bytes left for it.
        if dss.left >= 2 {
            nd_print!(ndo, " csum 0x{:x}", get_be_u16(opt, dss.at)?)?;
            dss.left -= 2;
        }
    }
    Ok(dss.left == 0)
}

/// The rest of a DSS option after `at`, with `left` bytes of its length.
struct Dss<'a> {
    opt: &'a [u8],
    at: usize,
    left: u32,
}

impl Dss<'_> {
    /// Prints a number of eight bytes when `long`, of four otherwise.
    /// Returns false when the option is too short for it.
    fn number_print(&mut self, ndo: &mut Netdissect, long: bool) -> Result<bool, Stop> {
        if long {
            if self.left < 8 {
                return Ok(false);
            }
            nd_print!(ndo, "{}", get_be_u64(self.opt, self.at)?)?;
            self.at += 8;
            self.left -= 8;
        } else {
            if self.left < 4 {
                return Ok(false);
            }
            nd_print!(ndo, "{}", get_be_u32(self.opt, self.at)?)?;
            self.at += 4;
            self.left -= 4;
        }
        Ok(true)
    }
}

/// print-mptcp.c, add_addr_print.
fn add_addr_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, _: u16) -> Result<bool, Stop> {
    if !matches!(opt_len, 8 | 10 | 16 | 18 | 20 | 22 | 28 | 30) {
        return Ok(false);
    }
    let sub_echo = get_u8(opt, 2)? & 0xf;
    nd_print!(
        ndo,
        " {}",
        tok2str(MPTCP_ADDR_SUBECHO_BITS, sub_echo).unwrap_or("[bad version/echo]")
    )?;
    nd_print!(ndo, " id {}", get_u8(opt, 3)?)?;
    // The address is followed by an optional port and then an optional
    // HMAC, the length tells which of them are there.
    let (addr, end) = if opt_len <= 18 {
        (get_ipaddr_string(ndo, opt, 4)?, 8)
    } else {
        (get_ip6addr_string(ndo, opt, 4)?, 20)
    };
    nd_print!(ndo, " {addr}")?;
    let with_port = matches!(opt_len, 10 | 18 | 22 | 30);
    if with_port {
        nd_print!(ndo, ":{}", get_be_u16(opt, end)?)?;
    }
    if matches!(opt_len, 16 | 18 | 28 | 30) {
        let mac = if with_port { end + 2 } else { end };
        nd_print!(ndo, " hmac 0x{:x}", get_be_u64(opt, mac)?)?;
    }
    Ok(true)
}

/// print-mptcp.c, remove_addr_print.
fn remove_addr_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, _: u16) -> Result<bool, Stop> {
    if opt_len < 4 {
        return Ok(false);
    }
    nd_print!(ndo, " id")?;
    for i in 3..opt_len {
        nd_print!(
            ndo,
            " {}",
            get_u8(opt, usize::try_from(i).unwrap_or(usize::MAX))?
        )?;
    }
    Ok(true)
}

/// print-mptcp.c, mp_prio_print.
fn mp_prio_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, _: u16) -> Result<bool, Stop> {
    if opt_len != 3 && opt_len != 4 {
        return Ok(false);
    }
    if get_u8(opt, 2)? & MP_PRIO_B != 0 {
        nd_print!(ndo, " backup")?;
    } else {
        nd_print!(ndo, " non-backup")?;
    }
    if opt_len == 4 {
        nd_print!(ndo, " id {}", get_u8(opt, 3)?)?;
    }
    Ok(true)
}

/// print-mptcp.c, mp_fail_print.
fn mp_fail_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, _: u16) -> Result<bool, Stop> {
    if opt_len != 12 {
        return Ok(false);
    }
    nd_print!(ndo, " seq {}", get_be_u64(opt, 4)?)?;
    Ok(true)
}

/// print-mptcp.c, mp_fast_close_print.
fn mp_fast_close_print(
    ndo: &mut Netdissect,
    opt: &[u8],
    opt_len: u32,
    _: u16,
) -> Result<bool, Stop> {
    if opt_len != 12 {
        return Ok(false);
    }
    nd_print!(ndo, " key 0x{:x}", get_be_u64(opt, 4)?)?;
    Ok(true)
}

/// print-mptcp.c, mp_tcprst_print.
fn mp_tcprst_print(ndo: &mut Netdissect, opt: &[u8], opt_len: u32, _: u16) -> Result<bool, Stop> {
    if opt_len != 4 {
        return Ok(false);
    }
    // The subtype bits match no row of the table.
    let names = bittok2str_nosep(MP_TCPRST_FLAGS, u32::from(get_u8(opt, 2)?));
    nd_print!(ndo, " flags [{}]", names.as_deref().unwrap_or("none"))?;
    let reason = get_u8(opt, 3)?;
    match tok2str(MP_TCPRST_REASONS, reason) {
        Some(name) => nd_print!(ndo, " reason {name}")?,
        None => nd_print!(ndo, " reason unknown (0x{reason:02x})")?,
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-mptcp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_mptcp.rs"));
        assert_eq!(constants.len(), 9);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(MP_CAPABLE_FLAGS), "mp_capable_flags"),
            (values(MPTCP_ADDR_SUBECHO_BITS), "mptcp_addr_subecho_bits"),
            (values(MP_TCPRST_FLAGS), "mp_tcprst_flags"),
            (values(MP_TCPRST_REASONS), "mp_tcprst_reasons"),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
        // The names of the subtypes in the order of the original.
        let start = source.find("} mptcp_options[] = {").expect("table");
        let end = start + source[start..].find("};").expect("end");
        let names: Vec<&str> = source[start..end].split('"').skip(1).step_by(2).collect();
        let ours: Vec<&str> = MPTCP_OPTIONS.iter().map(|&(name, _)| name).collect();
        assert_eq!(ours, names);
    }

    /// The output for the option `opt` in a segment with the flags
    /// `flags`, and whether the original takes it as valid.
    fn print(opt: &[u8], flags: u16) -> (String, bool) {
        let mut out = Vec::new();
        let valid;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            let len = u32::try_from(opt.len()).expect("small");
            valid = mptcp_print(&mut ndo, opt, len, flags).expect("printed");
            assert_eq!(ndo.protocol, "mptcp");
        }
        (String::from_utf8(out).expect("text"), valid)
    }

    fn valid(opt: &[u8], flags: u16) -> String {
        let (text, valid) = print(opt, flags);
        assert!(valid, "{text}");
        text
    }

    fn damaged(opt: &[u8], flags: u16) -> String {
        let (text, valid) = print(opt, flags);
        assert!(!valid, "{text}");
        text
    }

    /// An option with the subtype and the bits `sub_etc` and the rest
    /// `data`.
    fn opt(sub_etc: u8, data: &[u8]) -> Vec<u8> {
        let len = u8::try_from(data.len() + 3).expect("small");
        [&[30, len, sub_etc][..], data].concat()
    }

    const KEY_A: [u8; 8] = [0x9c, 0x9e, 0xab, 0xd1, 0xe4, 0x6a, 0x33, 0xb2];
    const KEY_B: [u8; 8] = [0, 0, 0, 0, 0, 0, 0x12, 0x34];

    #[test]
    fn capable() {
        let syn = opt(0x00, &[0x81, 0, 0, 0, 0, 0, 0, 0, 0][..1]);
        assert_eq!(valid(&syn, TH_SYN), " 4 capable v0 flags [AH] csum");
        let syn = opt(0x01, &[&[0x81][..], &KEY_A].concat());
        assert_eq!(
            valid(&syn, TH_SYN),
            " 12 capable v1 flags [AH] csum {0x9c9eabd1e46a33b2}"
        );
        let ack = opt(0x00, &[&[0][..], &KEY_A, &KEY_B].concat());
        assert_eq!(
            valid(&ack, TH_ACK),
            " 20 capable v0 flags [none] {0x9c9eabd1e46a33b2,0x1234}"
        );
        let with_len = opt(0x01, &[&[0x01][..], &KEY_A, &KEY_B, &[0, 9]].concat());
        assert_eq!(
            valid(&with_len, TH_ACK),
            " 22 capable v1 flags [H] {0x9c9eabd1e46a33b2,0x1234,data_len=9}"
        );
        // With a checksum the data length takes two bytes more.
        let mut csum = with_len.clone();
        csum[3] = 0x80;
        assert_eq!(
            valid(&csum, TH_ACK),
            " 22 capable v1 flags [A] csum {0x9c9eabd1e46a33b2,0x1234}"
        );
        let with_csum = opt(
            0x01,
            &[&[0x80][..], &KEY_A, &KEY_B, &[0, 9, 0xab, 0xcd]].concat(),
        );
        assert!(valid(&with_csum, TH_ACK).ends_with(",0x1234,data_len=9}"));
        let unknown = opt(0x02, &[0xff]);
        assert_eq!(valid(&unknown, TH_SYN), " 4 capable Unknown Version (2)");
        assert_eq!(damaged(&syn, TH_ACK), " 12 capable");
        assert_eq!(damaged(&ack, TH_SYN | TH_ACK), " 20 capable");
        assert_eq!(damaged(&ack[..16], TH_ACK), " 16 capable");
    }

    #[test]
    fn join() {
        let syn = opt(0x11, &[2, 0xe4, 0x7f, 1, 0x42, 0x1b, 0x66, 0x5a, 0x18]);
        assert_eq!(
            valid(&syn, TH_SYN),
            " 12 join backup id 2 token 0xe47f0142 nonce 0x1b665a18"
        );
        let syn_ack = opt(
            0x10,
            &[1, 0, 0, 0, 0, 0, 0, 0, 0xab, 0x33, 0xab, 0xe9, 0xd5],
        );
        assert_eq!(
            valid(&syn_ack, TH_SYN | TH_ACK),
            " 16 join id 1 hmac 0xab nonce 0x33abe9d5"
        );
        let mut mac = vec![0];
        mac.extend(1..=20);
        let ack = opt(0x11, &mac);
        assert_eq!(
            valid(&ack, TH_ACK),
            " 24 join hmac 0x0102030405060708090a0b0c0d0e0f1011121314"
        );
        assert_eq!(damaged(&syn, TH_ACK), " 12 join");
        assert_eq!(damaged(&syn_ack, TH_SYN), " 16 join");
        assert_eq!(damaged(&ack, TH_SYN), " 24 join");
        assert_eq!(damaged(&ack[..20], TH_ACK), " 20 join");
    }

    #[test]
    fn dss() {
        assert_eq!(valid(&opt(0x20, &[0x10]), TH_ACK), " 4 dss fin");
        let ack4 = opt(0x20, &[0x01, 0xd5, 0x2a, 0x6c, 0xca]);
        assert_eq!(valid(&ack4, TH_ACK), " 8 dss ack 3576327370");
        let ack8 = opt(0x20, &[0x03, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(valid(&ack8, TH_ACK), " 12 dss ack 4294967296");
        let mapping = [0, 0, 0, 7, 0, 0, 0, 1, 0, 0x29];
        let seq4 = opt(0x20, &[&[0x05, 0, 0, 0, 9][..], &mapping].concat());
        assert_eq!(valid(&seq4, TH_ACK), " 18 dss ack 9 seq 7 subseq 1 len 41");
        let seq8 = opt(
            0x20,
            &[&[0x0c, 0, 0, 0, 2][..], &mapping, &[0x08, 0x2f]].concat(),
        );
        assert_eq!(
            valid(&seq8, TH_ACK),
            " 20 dss seq 8589934599 subseq 1 len 41 csum 0x82f"
        );
        let csum = opt(0x20, &[&[0x14][..], &mapping, &[0x08, 0x2f]].concat());
        assert_eq!(
            valid(&csum, TH_ACK),
            " 16 dss fin seq 7 subseq 1 len 41 csum 0x82f"
        );
        assert_eq!(damaged(&opt(0x20, &[]), TH_ACK), " 3 dss");
        assert_eq!(damaged(&ack4, TH_SYN | TH_ACK), " 8 dss");
        assert_eq!(damaged(&ack4[..6], TH_ACK), " 6 dss ack ");
        assert_eq!(damaged(&ack8[..10], TH_ACK), " 10 dss ack ");
        assert_eq!(damaged(&seq4[..8], TH_ACK), " 8 dss ack 9 seq ");
        assert_eq!(damaged(&seq8[..10], TH_ACK), " 10 dss seq ");
        assert_eq!(damaged(&seq4[..12], TH_ACK), " 12 dss ack 9 seq 7");
        assert_eq!(damaged(&seq4[..17], TH_ACK), " 17 dss ack 9 seq 7 subseq 1");
        // Bytes after the mapping that are no checksum, or bytes without
        // any mapping.
        let extra = [&csum[..], &[0]].concat();
        assert_eq!(
            damaged(&extra, TH_ACK),
            " 17 dss fin seq 7 subseq 1 len 41 csum 0x82f"
        );
        assert_eq!(damaged(&opt(0x20, &[0, 1]), TH_ACK), " 5 dss");
    }

    #[test]
    fn addresses() {
        let ip4 = [10, 1, 2, 2];
        let port = [0x1f, 0x90];
        let mac = [0, 0, 0, 0, 0, 0, 0xab, 0xcd];
        assert_eq!(
            valid(&opt(0x34, &[&[1][..], &ip4].concat()), 0),
            " 8 add-addr v0-ip4 id 1 10.1.2.2"
        );
        assert_eq!(
            valid(&opt(0x30, &[&[1][..], &ip4, &port].concat()), 0),
            " 10 add-addr v1 id 1 10.1.2.2:8080"
        );
        assert_eq!(
            valid(&opt(0x31, &[&[1][..], &ip4, &mac].concat()), 0),
            " 16 add-addr v1-echo id 1 10.1.2.2 hmac 0xabcd"
        );
        assert_eq!(
            valid(&opt(0x30, &[&[1][..], &ip4, &port, &mac].concat()), 0),
            " 18 add-addr v1 id 1 10.1.2.2:8080 hmac 0xabcd"
        );
        let mut ip6 = [0; 16];
        ip6[0] = 0xfe;
        ip6[1] = 0x80;
        ip6[15] = 1;
        assert_eq!(
            valid(&opt(0x36, &[&[2][..], &ip6].concat()), 0),
            " 20 add-addr v0-ip6 id 2 fe80::1"
        );
        assert_eq!(
            valid(&opt(0x30, &[&[2][..], &ip6, &port].concat()), 0),
            " 22 add-addr v1 id 2 fe80::1:8080"
        );
        assert_eq!(
            valid(&opt(0x30, &[&[2][..], &ip6, &mac].concat()), 0),
            " 28 add-addr v1 id 2 fe80::1 hmac 0xabcd"
        );
        assert_eq!(
            valid(&opt(0x3f, &[&[2][..], &ip6, &port, &mac].concat()), 0),
            " 30 add-addr [bad version/echo] id 2 fe80::1:8080 hmac 0xabcd"
        );
        assert_eq!(damaged(&opt(0x30, &[1, 2, 3, 4, 5, 6]), 0), " 9 add-addr");
        assert_eq!(valid(&opt(0x40, &[1]), 0), " 4 rem-addr id 1");
        assert_eq!(valid(&opt(0x40, &[1, 2, 3]), 0), " 6 rem-addr id 1 2 3");
        assert_eq!(damaged(&opt(0x40, &[]), 0), " 3 rem-addr");
    }

    #[test]
    fn other_subtypes() {
        assert_eq!(valid(&opt(0x51, &[]), 0), " 3 prio backup");
        assert_eq!(valid(&opt(0x50, &[4]), 0), " 4 prio non-backup id 4");
        assert_eq!(damaged(&opt(0x50, &[4, 5]), 0), " 5 prio");
        let number = [0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0];
        assert_eq!(valid(&opt(0x60, &number[1..]), 0), " 12 fail seq 4096");
        assert_eq!(damaged(&opt(0x60, &number), 0), " 13 fail");
        assert_eq!(
            valid(&opt(0x70, &[&[0][..], &KEY_A].concat()), 0),
            " 12 fast-close key 0x9c9eabd1e46a33b2"
        );
        assert_eq!(damaged(&opt(0x70, &KEY_A), 0), " 11 fast-close");
        assert_eq!(
            valid(&opt(0x8f, &[6]), 0),
            " 4 tcprst flags [UVWT] reason Middlebox interference"
        );
        assert_eq!(
            valid(&opt(0x84, &[0x10]), 0),
            " 4 tcprst flags [V] reason unknown (0x10)"
        );
        assert_eq!(damaged(&opt(0x80, &[0, 0]), 0), " 5 tcprst");
        assert_eq!(valid(&opt(0x90, &[]), 0), " 3 unknown");
        assert_eq!(valid(&opt(0xf0, &[1, 2]), 0), " 5 unknown");
        assert_eq!(damaged(&[30, 2], 0), "");
    }

    #[test]
    fn damaged_options_do_not_panic() {
        for sub_etc in (0..=0xff).step_by(3) {
            for len in 0..40 {
                let data: Vec<u8> = (0..len).map(|i: u8| i.wrapping_mul(37)).collect();
                let option = opt(sub_etc, &data);
                for flags in [0, TH_SYN, TH_ACK, TH_SYN | TH_ACK] {
                    for cut in 0..=option.len() {
                        let mut out = Vec::new();
                        let mut ndo = Netdissect::new(&mut out);
                        let len = u32::try_from(option.len()).expect("small");
                        let _ = mptcp_print(&mut ndo, &option[..cut], len, flags);
                        let _ = mptcp_print(&mut ndo, &option, u32::MAX, flags);
                    }
                }
            }
        }
    }
}
