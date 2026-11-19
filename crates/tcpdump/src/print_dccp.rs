// Copyright (C) Arnaldo Carvalho de Melo 2004
// Copyright (C) Ian McDonald 2005
// Copyright (C) Yoshifumi Nishida 2005
//
// This software may be distributed either under the terms of the
// BSD-style license that accompanies tcpdump or the GNU GPL version 2

//! The Datagram Congestion Control Protocol, RFC 4340. print-dccp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_be_u48, get_u8, tcheck_len};
use crate::in_cksum::in_cksum_shouldbe;
use crate::ipproto::IPPROTO_DCCP;
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::print_ip::{IP_DST, IP_SRC, nextproto4_cksum};
use crate::print_ip6::{IP6_DST, IP6_SRC, nextproto6_cksum};
use crate::util_print::{nd_print_protocol_caps, nd_print_trunc, tok2str, tok2str_or_else};

// The fields of struct dccp_hdr and struct dccp_hdr_ext in print-dccp.c.
const DCCPH_SPORT: usize = 0;
const DCCPH_DPORT: usize = 2;
const DCCPH_DOFF: usize = 4;
const DCCPH_CCVAL_CSCOV: usize = 5;
const DCCPH_CHECKSUM: usize = 6;
const DCCPH_XTR: usize = 8;
/// The sequence number of 3 bytes of the short header.
const DCCPH_SEQ: usize = 9;
/// The sequence number of 6 bytes of the extended header.
const DCCPH_SEQ_EXT: usize = 10;
/// `sizeof(struct dccp_hdr)`.
const DCCP_HDR_LEN: u32 = 12;
/// `sizeof(struct dccp_hdr_ext)`.
const DCCP_HDR_EXT_LEN: u32 = 16;

/// The service code after the generic header of a request and after the
/// acknowledgement of a response. struct dccp_hdr_request and struct
/// dccp_hdr_response.
const DCCPH_RESP_SERVICE: usize = 8;
/// The reset code after the acknowledgement. struct dccp_hdr_reset.
const DCCPH_RESET_CODE: usize = 8;

// The packet types, `enum dccp_pkt_type`.
const DCCP_PKT_REQUEST: u8 = 0;
const DCCP_PKT_RESPONSE: u8 = 1;
const DCCP_PKT_DATA: u8 = 2;
const DCCP_PKT_ACK: u8 = 3;
const DCCP_PKT_DATAACK: u8 = 4;
const DCCP_PKT_CLOSEREQ: u8 = 5;
const DCCP_PKT_CLOSE: u8 = 6;
const DCCP_PKT_RESET: u8 = 7;
const DCCP_PKT_SYNC: u8 = 8;
const DCCP_PKT_SYNCACK: u8 = 9;

/// print-dccp.c, dccp_pkt_type_str.
const DCCP_PKT_TYPE_STR: &[(u8, &str)] = &[
    (DCCP_PKT_REQUEST, "DCCP-Request"),
    (DCCP_PKT_RESPONSE, "DCCP-Response"),
    (DCCP_PKT_DATA, "DCCP-Data"),
    (DCCP_PKT_ACK, "DCCP-Ack"),
    (DCCP_PKT_DATAACK, "DCCP-DataAck"),
    (DCCP_PKT_CLOSEREQ, "DCCP-CloseReq"),
    (DCCP_PKT_CLOSE, "DCCP-Close"),
    (DCCP_PKT_RESET, "DCCP-Reset"),
    (DCCP_PKT_SYNC, "DCCP-Sync"),
    (DCCP_PKT_SYNCACK, "DCCP-SyncAck"),
];

/// The reset codes up to `__DCCP_RESET_CODE_LAST`. print-dccp.c,
/// dccp_reset_codes.
const DCCP_RESET_CODES: [&str; 12] = [
    "unspecified",
    "closed",
    "aborted",
    "no_connection",
    "packet_error",
    "option_error",
    "mandatory_error",
    "connection_refused",
    "bad_service_code",
    "too_busy",
    "bad_init_cookie",
    "aggression_penalty",
];

/// The features of the options that change and confirm them.
/// print-dccp.c, dccp_feature_nums.
const DCCP_FEATURE_NUMS: [&str; 10] = [
    "reserved",
    "ccid",
    "allow_short_seqno",
    "sequence_window",
    "ecn_incapable",
    "ack_ratio",
    "send_ack_vector",
    "send_ndp_count",
    "minimum checksum coverage",
    "check data checksum",
];

/// print-dccp.c, dccp_option_values.
const DCCP_OPTION_VALUES: &[(u8, &str)] = &[
    (0, "nop"),
    (1, "mandatory"),
    (2, "slowreceiver"),
    (32, "change_l"),
    (33, "confirm_l"),
    (34, "change_r"),
    (35, "confirm_r"),
    (36, "initcookie"),
    (37, "ndp_count"),
    (38, "ack_vector0"),
    (39, "ack_vector1"),
    (40, "data_dropped"),
    (41, "timestamp"),
    (42, "timestamp_echo"),
    (43, "elapsed_time"),
    (44, "data_checksum"),
];

/// `DCCPH_X`, set when the header has a sequence number of 6 bytes.
fn dccph_x(bp: &[u8]) -> Result<bool, Stop> {
    Ok(get_u8(bp, DCCPH_XTR)? & 1 != 0)
}

/// `DCCPH_TYPE`.
fn dccph_type(bp: &[u8]) -> Result<u8, Stop> {
    Ok((get_u8(bp, DCCPH_XTR)? >> 1) & 0xf)
}

/// `DCCPH_CSCOV`.
fn dccph_cscov(bp: &[u8]) -> Result<u8, Stop> {
    Ok(get_u8(bp, DCCPH_CCVAL_CSCOV)? & 0xf)
}

/// The bytes of a packet of `len` bytes that the checksum covers.
/// print-dccp.c, dccp_csum_coverage.
fn dccp_csum_coverage(bp: &[u8], len: u32) -> Result<u32, Stop> {
    let cscov = u32::from(dccph_cscov(bp)?);
    if cscov == 0 {
        return Ok(len);
    }
    let cov = (u32::from(get_u8(bp, DCCPH_DOFF)?) + cscov - 1) * 4;
    Ok(cov.min(len))
}

/// The name of a reset code. print-dccp.c, dccp_reset_code.
fn dccp_reset_code(code: u8) -> &'static str {
    DCCP_RESET_CODES
        .get(usize::from(code))
        .copied()
        .unwrap_or("invalid")
}

/// print-dccp.c, dccp_seqno.
fn dccp_seqno(bp: &[u8]) -> Result<u64, Stop> {
    if dccph_x(bp)? {
        Ok(get_be_u48(bp, DCCPH_SEQ_EXT)?)
    } else {
        Ok(u64::from(get_be_u24(bp, DCCPH_SEQ)?))
    }
}

/// print-dccp.c, dccp_basic_hdr_len.
fn dccp_basic_hdr_len(bp: &[u8]) -> Result<u32, Stop> {
    Ok(if dccph_x(bp)? {
        DCCP_HDR_EXT_LEN
    } else {
        DCCP_HDR_LEN
    })
}

/// Prints the acknowledgement number after the generic header, with its 2
/// or 1 reserved bytes first. print-dccp.c, dccp_print_ack_no.
fn dccp_print_ack_no(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    let ackp = dccp_basic_hdr_len(bp)? as usize;
    let ackno = if dccph_x(bp)? {
        get_be_u48(bp, ackp + 2)?
    } else {
        u64::from(get_be_u24(bp, ackp + 1)?)
    };
    nd_print!(ndo, "(ack={ackno}) ")
}

/// Prints a DCCP packet `bp` of `len` bytes after the IPv4 or IPv6 header
/// `iph`. print-dccp.c, dccp_print.
pub fn dccp_print(ndo: &mut Netdissect, bp: &[u8], iph: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "dccp";
    let ip6 = get_u8(iph, 0)? >> 4 == 6;

    // The X bit needs the short header.
    if tcheck_len(bp, 0, DCCP_HDR_LEN as usize).is_err() {
        return nd_print_trunc(ndo);
    }
    if len < DCCP_HDR_LEN {
        return nd_print!(
            ndo,
            "truncated-dccp - {} bytes missing!",
            DCCP_HDR_LEN - len
        );
    }

    let mut fixed_hdrlen = dccp_basic_hdr_len(bp)?;
    if len < fixed_hdrlen {
        return nd_print!(
            ndo,
            "truncated-dccp - {} bytes missing!",
            fixed_hdrlen - len
        );
    }
    if tcheck_len(bp, 0, fixed_hdrlen as usize).is_err() {
        return nd_print_trunc(ndo);
    }

    let sport = get_be_u16(bp, DCCPH_SPORT)?;
    let dport = get_be_u16(bp, DCCPH_DPORT)?;
    let mut hlen = u32::from(get_u8(bp, DCCPH_DOFF)?) * 4;

    if ip6 {
        let src = get_ip6addr_string(ndo, iph, IP6_SRC)?;
        let dst = get_ip6addr_string(ndo, iph, IP6_DST)?;
        nd_print!(ndo, "{src}.{sport} > {dst}.{dport}: ")?;
    } else {
        let src = get_ipaddr_string(ndo, iph, IP_SRC)?;
        let dst = get_ipaddr_string(ndo, iph, IP_DST)?;
        nd_print!(ndo, "{src}.{sport} > {dst}.{dport}: ")?;
    }

    nd_print_protocol_caps(ndo)?;

    if ndo.qflag != 0 {
        // The original subtracts without a check.
        nd_print!(ndo, " {}", len.wrapping_sub(hlen))?;
        if hlen > len {
            nd_print!(ndo, " [bad hdr length {hlen} - too long, > {len}]")?;
        }
        return Ok(());
    }

    if ndo.vflag != 0 {
        let ccval_cscov = get_u8(bp, DCCPH_CCVAL_CSCOV)?;
        nd_print!(
            ndo,
            " (CCVal {}, CsCov {}",
            ccval_cscov >> 4,
            ccval_cscov & 0xf
        )?;
    }

    if ndo.vflag != 0 && tcheck_len(bp, 0, len as usize).is_ok() {
        let dccp_sum = get_be_u16(bp, DCCPH_CHECKSUM)?;
        nd_print!(ndo, ", cksum 0x{dccp_sum:04x} ")?;
        let cov = dccp_csum_coverage(bp, len)? as usize;
        let sum = match get_u8(iph, 0)? >> 4 {
            4 => nextproto4_cksum(iph, bp, len, cov, IPPROTO_DCCP)?,
            6 => nextproto6_cksum(iph, bp, len, cov, IPPROTO_DCCP)?,
            _ => 0,
        };
        if sum != 0 {
            let shouldbe = in_cksum_shouldbe(dccp_sum, sum);
            nd_print!(ndo, "(incorrect -> 0x{shouldbe:04x})")?;
        } else {
            nd_print!(ndo, "(correct)")?;
        }
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, ")")?;
    }
    nd_print!(ndo, " ")?;

    let pkt_type = dccph_type(bp)?;
    let name = tok2str(DCCP_PKT_TYPE_STR, pkt_type).unwrap_or("");
    // The size of the fields of each type after the generic header.
    let extra = match pkt_type {
        DCCP_PKT_REQUEST => Some(4),
        DCCP_PKT_RESPONSE | DCCP_PKT_RESET => Some(12),
        DCCP_PKT_ACK | DCCP_PKT_DATAACK | DCCP_PKT_CLOSEREQ | DCCP_PKT_CLOSE | DCCP_PKT_SYNC
        | DCCP_PKT_SYNCACK => Some(8),
        _ => None,
    };
    if let Some(extra) = extra {
        let fields = fixed_hdrlen as usize;
        fixed_hdrlen += extra;
        if len < fixed_hdrlen {
            return nd_print!(
                ndo,
                "truncated-{name} - {} bytes missing!",
                fixed_hdrlen - len
            );
        }
        let sub = after(bp, fields);
        // The types with fields check them first.
        let has_fields = matches!(
            pkt_type,
            DCCP_PKT_REQUEST | DCCP_PKT_RESPONSE | DCCP_PKT_RESET
        );
        if has_fields && tcheck_len(sub, 0, extra as usize).is_err() {
            return nd_print_trunc(ndo);
        }
        match pkt_type {
            DCCP_PKT_REQUEST => {
                nd_print!(ndo, "{name} (service={}) ", get_be_u32(sub, 0)?)?;
            }
            DCCP_PKT_RESPONSE => {
                let service = get_be_u32(sub, DCCPH_RESP_SERVICE)?;
                nd_print!(ndo, "{name} (service={service}) ")?;
            }
            DCCP_PKT_RESET => {
                let code = dccp_reset_code(get_u8(sub, DCCPH_RESET_CODE)?);
                nd_print!(ndo, "{name} (code={code}) ")?;
            }
            _ => nd_print!(ndo, "{name} ")?,
        }
    } else if pkt_type == DCCP_PKT_DATA {
        nd_print!(ndo, "{name} ")?;
    } else {
        let name = tok2str_or_else(DCCP_PKT_TYPE_STR, pkt_type, |t| format!("unknown-type-{t}"));
        nd_print!(ndo, "{name} ")?;
    }

    if pkt_type != DCCP_PKT_DATA && pkt_type != DCCP_PKT_REQUEST {
        dccp_print_ack_no(ndo, bp)?;
    }

    if ndo.vflag < 2 {
        return Ok(());
    }

    nd_print!(ndo, "seq {}", dccp_seqno(bp)?)?;

    if hlen > fixed_hdrlen {
        let mut cp = fixed_hdrlen as usize;
        nd_print!(ndo, " <")?;
        hlen -= fixed_hdrlen;
        loop {
            let optlen = dccp_print_option(ndo, after(bp, cp), hlen)?;
            if optlen == 0 || hlen <= optlen {
                break;
            }
            hlen -= optlen;
            cp += optlen as usize;
            nd_print!(ndo, ", ")?;
        }
        nd_print!(ndo, ">")?;
    }
    Ok(())
}

/// The name of an option below 128, the options of the congestion control
/// that start there have none.
fn option_name(option: u8) -> String {
    tok2str_or_else(DCCP_OPTION_VALUES, option, |o| format!("Option {o}"))
}

/// Prints the bytes from `from` to the end of an option in hex.
fn print_hex(ndo: &mut Netdissect, option: &[u8], from: usize, optlen: usize) -> PrintResult {
    for i in from..optlen {
        nd_print!(ndo, "{:02x}", get_u8(option, i)?)?;
    }
    Ok(())
}

/// Prints the option at the start of `option` with `hlen` bytes left in the
/// header. Returns its length, or 0 where the options end. A cut option
/// prints the mark and ends the options, the list still gets closed.
/// print-dccp.c, dccp_print_option.
fn dccp_print_option(ndo: &mut Netdissect, option: &[u8], hlen: u32) -> Result<u32, Stop> {
    let kind = get_u8(option, 0)?;
    let optlen = if kind >= 32 {
        let optlen = get_u8(option, 1)?;
        if optlen < 2 {
            if kind >= 128 {
                nd_print!(ndo, "CCID option {kind} optlen too short")?;
            } else {
                nd_print!(ndo, "{} optlen too short", option_name(kind))?;
            }
            return Ok(0);
        }
        optlen
    } else {
        1
    };

    if hlen < u32::from(optlen) {
        if kind >= 128 {
            nd_print!(ndo, "CCID option {kind} optlen goes past header length")?;
        } else {
            nd_print!(ndo, "{} optlen goes past header length", option_name(kind))?;
        }
        return Ok(0);
    }
    let len = usize::from(optlen);
    if tcheck_len(option, 0, len).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(0);
    }

    if kind >= 128 {
        nd_print!(ndo, "CCID option {kind}")?;
        match optlen {
            4 => nd_print!(ndo, " {}", get_be_u16(option, 2)?)?,
            6 => nd_print!(ndo, " {}", get_be_u32(option, 2)?)?,
            _ => {}
        }
        return Ok(u32::from(optlen));
    }

    nd_print!(ndo, "{}", option_name(kind))?;
    match kind {
        32..=35 => {
            if optlen < 3 {
                nd_print!(ndo, " optlen too short")?;
                return Ok(u32::from(optlen));
            }
            let feature = get_u8(option, 2)?;
            if let Some(name) = DCCP_FEATURE_NUMS.get(usize::from(feature)) {
                nd_print!(ndo, " {name}")?;
                for i in 3..len {
                    nd_print!(ndo, " {}", get_u8(option, i)?)?;
                }
            }
        }
        37 => {
            for i in 2..len {
                nd_print!(ndo, " {}", get_u8(option, i)?)?;
            }
        }
        36 | 38 | 39 | 40 => {
            if optlen > 2 {
                nd_print!(ndo, " 0x")?;
                print_hex(ndo, option, 2, len)?;
            }
        }
        41 => {
            if optlen == 6 {
                nd_print!(ndo, " {}", get_be_u32(option, 2)?)?;
            } else {
                nd_print!(ndo, " [optlen != 6]")?;
            }
        }
        42 => match optlen {
            6 => nd_print!(ndo, " {}", get_be_u32(option, 2)?)?,
            8 => {
                nd_print!(ndo, " {}", get_be_u32(option, 2)?)?;
                nd_print!(ndo, " (elapsed time {})", get_be_u16(option, 6)?)?;
            }
            10 => {
                nd_print!(ndo, " {}", get_be_u32(option, 2)?)?;
                nd_print!(ndo, " (elapsed time {})", get_be_u32(option, 6)?)?;
            }
            _ => nd_print!(ndo, " [optlen != 6 or 8 or 10]")?,
        },
        43 => match optlen {
            6 => nd_print!(ndo, " {}", get_be_u32(option, 2)?)?,
            4 => nd_print!(ndo, " {}", get_be_u16(option, 2)?)?,
            _ => nd_print!(ndo, " [optlen != 4 or 6]")?,
        },
        44 if optlen > 2 => {
            nd_print!(ndo, " ")?;
            print_hex(ndo, option, 2, len)?;
        }
        _ => {}
    }
    Ok(u32::from(optlen))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_table, read};

    /// An IPv4 header from 10.0.0.1 to 10.0.0.2.
    const IP: [u8; 20] = [
        0x45, 0, 0, 0, 0, 0, 0, 0, 64, 33, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];

    /// Prints `data` as a DCCP packet of `len` bytes at verbosity `vflag`,
    /// with the truncation mark that the caller of the original adds.
    fn run(data: &[u8], len: u32, vflag: u32, qflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        ndo.qflag = qflag;
        if let Err(Stop::Truncated) = dccp_print(&mut ndo, data, &IP, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    /// Prints one option with `hlen` bytes left in the header and returns
    /// the text with the returned length.
    fn option(data: &[u8], hlen: u32) -> (String, u32) {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let optlen = dccp_print_option(&mut ndo, data, hlen).expect("option");
        (String::from_utf8(out).expect("text"), optlen)
    }

    /// A request from port 4660 to 5001 with a header of `doff` words, the
    /// sequence number 258, the service 7 and `options`.
    fn request(doff: u8, options: &[u8]) -> Vec<u8> {
        let mut data = vec![0x12, 0x34, 0x13, 0x89, doff, 0, 0, 0, 0, 0, 1, 2];
        data.extend_from_slice(&[0, 0, 0, 7]);
        data.extend_from_slice(options);
        data
    }

    const PREFIX: &str = "10.0.0.1.4660 > 10.0.0.2.5001: DCCP";

    #[test]
    fn tables_match_the_original() {
        let source = read("print-dccp.c");
        let types: Vec<&str> = c_table(&source, "dccp_pkt_type_str")
            .iter()
            .map(|&(_, name)| name)
            .collect();
        let ours: Vec<&str> = DCCP_PKT_TYPE_STR.iter().map(|&(_, name)| name).collect();
        assert_eq!(types, ours);
        // The values follow the order of the enum.
        for (at, &(value, _)) in DCCP_PKT_TYPE_STR.iter().enumerate() {
            assert_eq!(usize::from(value), at);
        }
        let options: Vec<(u64, &str)> = c_table(&source, "dccp_option_values")
            .iter()
            .map(|&(value, name)| (value.parse().expect("number"), name))
            .collect();
        let ours: Vec<(u64, &str)> = DCCP_OPTION_VALUES
            .iter()
            .map(|&(value, name)| (u64::from(value), name))
            .collect();
        assert_eq!(options, ours);
        assert_eq!(strings(&source, "dccp_reset_codes"), DCCP_RESET_CODES);
        assert_eq!(strings(&source, "dccp_feature_nums"), DCCP_FEATURE_NUMS);
        // The reset codes end before __DCCP_RESET_CODE_LAST.
        let start = source
            .find("DCCP_RESET_CODE_UNSPECIFIED = 0")
            .expect("enum");
        let body = &source[start..start + source[start..].find("};").expect("end")];
        let last = body
            .lines()
            .position(|line| line.contains("__DCCP_RESET_CODE_LAST"));
        assert_eq!(last, Some(DCCP_RESET_CODES.len()));
    }

    /// The strings of a `const char *` array of the original up to `};`.
    fn strings<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        let start = source.find(&format!("*{name}[] = {{")).expect(name);
        let body = &source[start..start + source[start..].find("};").expect("end")];
        body.split('"').skip(1).step_by(2).collect()
    }

    #[test]
    fn the_checksum_covers_the_header_and_the_words_of_cscov() {
        // A coverage of 0 covers the whole packet.
        assert_eq!(dccp_csum_coverage(&request(5, &[]), 100).ok(), Some(100));
        // The header of 5 words and 1 more word of data.
        let mut data = request(5, &[]);
        data[DCCPH_CCVAL_CSCOV] = 2;
        assert_eq!(dccp_csum_coverage(&data, 100).ok(), Some(24));
        assert_eq!(dccp_csum_coverage(&data, 22).ok(), Some(22));
    }

    #[test]
    fn requests_print_the_service_and_the_options_from_vv() {
        let data = request(6, &[0, 32, 4, 5, 2, 0, 0, 0]);
        // Without the payload the checksum is left out.
        assert_eq!(
            run(&data, 34, 2, 0),
            format!(
                "{PREFIX} (CCVal 0, CsCov 0) DCCP-Request (service=7) seq 258 \
                 <nop, change_l ack_ratio 2, nop, nop, nop>"
            )
        );
        assert_eq!(
            run(&data, 34, 0, 0),
            format!("{PREFIX} DCCP-Request (service=7) ")
        );
    }

    #[test]
    fn a_cut_option_closes_the_list_after_the_mark() {
        let data = request(6, &[0, 32, 4, 5, 2, 0, 0, 0]);
        // The length of the option is there, the option is cut.
        assert_eq!(
            run(&data[..19], 34, 2, 0),
            format!("{PREFIX} (CCVal 0, CsCov 0) DCCP-Request (service=7) seq 258 <nop,  [|dccp]>")
        );
        // The length itself is cut.
        assert_eq!(
            run(&data[..18], 34, 2, 0),
            format!("{PREFIX} (CCVal 0, CsCov 0) DCCP-Request (service=7) seq 258 <nop,  [|dccp]")
        );
    }

    #[test]
    fn short_packets_print_the_missing_bytes() {
        let data = request(6, &[]);
        assert_eq!(run(&data, 10, 0, 0), "truncated-dccp - 2 bytes missing!");
        assert_eq!(
            run(&data, 14, 0, 0),
            format!("{PREFIX} truncated-DCCP-Request - 2 bytes missing!")
        );
        assert_eq!(run(&data[..11], 34, 0, 0), " [|dccp]");
        // The fields of the request are cut.
        assert_eq!(run(&data[..14], 34, 0, 0), format!("{PREFIX}  [|dccp]"));
        // The extended header needs 16 bytes.
        let mut ext = data.clone();
        ext[DCCPH_XTR] = 1;
        assert_eq!(run(&ext, 14, 0, 0), "truncated-dccp - 2 bytes missing!");
        assert_eq!(run(&ext[..14], 34, 0, 0), " [|dccp]");
    }

    #[test]
    fn q_prints_the_payload_length() {
        let data = request(10, &[]);
        assert_eq!(
            run(&data, 24, 0, 1),
            format!("{PREFIX} 4294967280 [bad hdr length 40 - too long, > 24]")
        );
        assert_eq!(run(&data, 50, 0, 1), format!("{PREFIX} 10"));
    }

    #[test]
    fn the_extended_header_has_numbers_of_6_bytes() {
        // An ack with the sequence number 2^40 and the ack number 5.
        let mut data = vec![0x12, 0x34, 0x13, 0x89, 6, 0, 0, 0, 7, 0, 1, 0, 0, 0, 0, 0];
        data.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(
            run(&data, 40, 2, 0),
            format!("{PREFIX} (CCVal 0, CsCov 0) DCCP-Ack (ack=5) seq 1099511627776")
        );
    }

    #[test]
    fn resets_and_unknown_types_print_the_ack() {
        // A reset with the code 12, past the known codes, and the ack 3.
        let mut data = vec![0x12, 0x34, 0x13, 0x89, 6, 0, 0, 0, 7 << 1, 0, 0, 1];
        data.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 0, 12, 0, 0, 0]);
        assert_eq!(
            run(&data, 24, 0, 0),
            format!("{PREFIX} DCCP-Reset (code=invalid) (ack=3) ")
        );
        data[20] = 9;
        assert_eq!(
            run(&data, 24, 0, 0),
            format!("{PREFIX} DCCP-Reset (code=too_busy) (ack=3) ")
        );
        assert_eq!(
            run(&data, 20, 0, 0),
            format!("{PREFIX} truncated-DCCP-Reset - 4 bytes missing!")
        );
        data[DCCPH_XTR] = 10 << 1;
        assert_eq!(
            run(&data, 24, 0, 0),
            format!("{PREFIX} unknown-type-10 (ack=3) ")
        );
        // Data has no ack.
        data[DCCPH_XTR] = 2 << 1;
        assert_eq!(run(&data, 24, 0, 0), format!("{PREFIX} DCCP-Data "));
    }

    #[test]
    fn options_print_their_values() {
        assert_eq!(option(&[3], 1), ("Option 3".into(), 1));
        assert_eq!(option(&[32, 1], 4), ("change_l optlen too short".into(), 0));
        assert_eq!(
            option(&[130, 0], 4),
            ("CCID option 130 optlen too short".into(), 0)
        );
        assert_eq!(
            option(&[41, 6, 0, 0, 0, 1], 4),
            ("timestamp optlen goes past header length".into(), 0)
        );
        assert_eq!(
            option(&[129, 6, 0, 0, 0, 1], 4),
            ("CCID option 129 optlen goes past header length".into(), 0)
        );
        assert_eq!(
            option(&[130, 4, 1, 2], 4),
            ("CCID option 130 258".into(), 4)
        );
        assert_eq!(
            option(&[130, 6, 0, 0, 1, 2], 6),
            ("CCID option 130 258".into(), 6)
        );
        assert_eq!(option(&[130, 3, 1], 3), ("CCID option 130".into(), 3));
        assert_eq!(
            option(&[33, 2], 2),
            ("confirm_l optlen too short".into(), 2)
        );
        assert_eq!(option(&[34, 4, 10, 1], 4), ("change_r".into(), 4));
        assert_eq!(
            option(&[35, 5, 1, 2, 3], 5),
            ("confirm_r ccid 2 3".into(), 5)
        );
        assert_eq!(
            option(&[36, 4, 0xab, 0x0c], 4),
            ("initcookie 0xab0c".into(), 4)
        );
        assert_eq!(option(&[36, 2], 2), ("initcookie".into(), 2));
        assert_eq!(option(&[37, 4, 1, 2], 4), ("ndp_count 1 2".into(), 4));
        assert_eq!(
            option(&[41, 5, 0, 0, 0], 5),
            ("timestamp [optlen != 6]".into(), 5)
        );
        assert_eq!(option(&[41, 6, 0, 0, 1, 0], 6), ("timestamp 256".into(), 6));
        assert_eq!(
            option(&[42, 8, 0, 0, 0, 9, 0, 3], 8),
            ("timestamp_echo 9 (elapsed time 3)".into(), 8)
        );
        assert_eq!(
            option(&[42, 10, 0, 0, 0, 9, 0, 0, 0, 3], 10),
            ("timestamp_echo 9 (elapsed time 3)".into(), 10)
        );
        assert_eq!(
            option(&[42, 7, 0, 0, 0, 9, 0], 7),
            ("timestamp_echo [optlen != 6 or 8 or 10]".into(), 7)
        );
        assert_eq!(option(&[43, 4, 1, 0], 4), ("elapsed_time 256".into(), 4));
        assert_eq!(
            option(&[43, 3, 1], 3),
            ("elapsed_time [optlen != 4 or 6]".into(), 3)
        );
        assert_eq!(
            option(&[44, 4, 0xde, 0xad], 4),
            ("data_checksum dead".into(), 4)
        );
    }
}
