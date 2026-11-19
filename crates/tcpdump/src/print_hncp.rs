// Copyright (c) 2016 Antonin Décimo, Jean-Raphaël Gaglione
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the project nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.

//! Home Networking Control Protocol. print-hncp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_be_u64, get_bytes, get_u8, tcheck_len};
use crate::netdissect::{Invalid, Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::print_bgp::{Decoded, decode_prefix6, prefix_bytes};
use crate::print_domain::fqdn_print;
use crate::util_print::{nd_print_invalid, nd_print_trunc, nd_printjnp, tok2str};

// The TLV types of DNCP, RFC 7787.
const DNCP_REQUEST_NETWORK_STATE: u32 = 1;
const DNCP_REQUEST_NODE_STATE: u32 = 2;
const DNCP_NODE_ENDPOINT: u32 = 3;
const DNCP_NETWORK_STATE: u32 = 4;
const DNCP_NODE_STATE: u32 = 5;
const DNCP_PEER: u32 = 8;
const DNCP_KEEP_ALIVE_INTERVAL: u32 = 9;
const DNCP_TRUST_VERDICT: u32 = 10;

// The TLV types of HNCP, RFC 7788.
const HNCP_HNCP_VERSION: u32 = 32;
const HNCP_EXTERNAL_CONNECTION: u32 = 33;
const HNCP_DELEGATED_PREFIX: u32 = 34;
const HNCP_PREFIX_POLICY: u32 = 43;
/// RFC 7788 Errata ID 5113 has the right value.
const HNCP_DHCPV4_DATA: u32 = 37;
const HNCP_DHCPV6_DATA: u32 = 38;
const HNCP_ASSIGNED_PREFIX: u32 = 35;
const HNCP_NODE_ADDRESS: u32 = 36;
const HNCP_DNS_DELEGATED_ZONE: u32 = 39;
const HNCP_DOMAIN_NAME: u32 = 40;
const HNCP_NODE_NAME: u32 = 41;
const HNCP_MANAGED_PSK: u32 = 42;

// The ranges of the other types, above every 16-bit type.
const RANGE_DNCP_RESERVED: u32 = 0x10000;
const RANGE_HNCP_UNASSIGNED: u32 = 0x10001;
const RANGE_DNCP_PRIVATE_USE: u32 = 0x10002;
const RANGE_DNCP_FUTURE_USE: u32 = 0x10003;

/// print-hncp.c, type_values.
const TYPE_VALUES: &[(u32, &str)] = &[
    (DNCP_REQUEST_NETWORK_STATE, "Request network state"),
    (DNCP_REQUEST_NODE_STATE, "Request node state"),
    (DNCP_NODE_ENDPOINT, "Node endpoint"),
    (DNCP_NETWORK_STATE, "Network state"),
    (DNCP_NODE_STATE, "Node state"),
    (DNCP_PEER, "Peer"),
    (DNCP_KEEP_ALIVE_INTERVAL, "Keep-alive interval"),
    (DNCP_TRUST_VERDICT, "Trust-Verdict"),
    (HNCP_HNCP_VERSION, "HNCP-Version"),
    (HNCP_EXTERNAL_CONNECTION, "External-Connection"),
    (HNCP_DELEGATED_PREFIX, "Delegated-Prefix"),
    (HNCP_PREFIX_POLICY, "Prefix-Policy"),
    (HNCP_DHCPV4_DATA, "DHCPv4-Data"),
    (HNCP_DHCPV6_DATA, "DHCPv6-Data"),
    (HNCP_ASSIGNED_PREFIX, "Assigned-Prefix"),
    (HNCP_NODE_ADDRESS, "Node-Address"),
    (HNCP_DNS_DELEGATED_ZONE, "DNS-Delegated-Zone"),
    (HNCP_DOMAIN_NAME, "Domain-Name"),
    (HNCP_NODE_NAME, "Node-Name"),
    (HNCP_MANAGED_PSK, "Managed-PSK"),
    (RANGE_DNCP_RESERVED, "Reserved"),
    (RANGE_HNCP_UNASSIGNED, "Unassigned"),
    (RANGE_DNCP_PRIVATE_USE, "Private use"),
    (RANGE_DNCP_FUTURE_USE, "Future use"),
];

// DHCPv4 options, RFC 2132 and RFC 3397.
const DH4OPT_DNS_SERVERS: u8 = 6;
const DH4OPT_NTP_SERVERS: u8 = 42;
const DH4OPT_DOMAIN_SEARCH: u8 = 119;

/// print-hncp.c, dh4opt_str.
const DH4OPT_STR: &[(u8, &str)] = &[
    (DH4OPT_DNS_SERVERS, "DNS-server"),
    (DH4OPT_NTP_SERVERS, "NTP-server"),
    (DH4OPT_DOMAIN_SEARCH, "DNS-search"),
];

// DHCPv6 options, RFC 3646 and RFC 4075.
const DH6OPT_DNS_SERVERS: u16 = 23;
const DH6OPT_DOMAIN_LIST: u16 = 24;
const DH6OPT_SNTP_SERVERS: u16 = 31;

/// print-hncp.c, dh6opt_str.
const DH6OPT_STR: &[(u16, &str)] = &[
    (DH6OPT_DNS_SERVERS, "DNS-server"),
    (DH6OPT_DOMAIN_LIST, "DNS-search-list"),
    (DH6OPT_SNTP_SERVERS, "SNTP-servers"),
];

/// The bytes in front of the IPv4 address of an IPv4-mapped IPv6 address.
const IPV4_MAPPED_HEADING_LEN: u32 = 12;
const IPV4_MAPPED_HEADING: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// The printer for HNCP. print-hncp.c, hncp_print.
pub fn hncp_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "hncp";
    nd_print!(ndo, "hncp ({length})")?;
    hncp_print_rec(ndo, cp, 0, length, 1)
}

/// Whether the 12 bytes at `addr` start an IPv4-mapped address. The
/// callers have checked that the bytes are in the TLV. print-hncp.c,
/// is_ipv4_mapped_address.
fn is_ipv4_mapped_address(data: &[u8], addr: usize) -> Result<bool, Truncated> {
    Ok(get_bytes(data, addr, IPV4_MAPPED_HEADING_LEN as usize)? == IPV4_MAPPED_HEADING)
}

/// A node identifier. print-hncp.c, format_nid.
fn format_nid(data: &[u8], at: usize) -> Result<String, Truncated> {
    let [a, b, c, d] = get_be_u32(data, at)?.to_be_bytes();
    Ok(format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}"))
}

/// 256 bits in hexadecimal. print-hncp.c, format_256.
fn format_256(data: &[u8], at: usize) -> Result<String, Truncated> {
    let mut text = String::new();
    for part in 0..4 {
        text += &format!("{:016x}", get_be_u64(data, at + 8 * part)?);
    }
    Ok(text)
}

/// Milliseconds as seconds. print-hncp.c, format_interval.
fn format_interval(n: u32) -> String {
    format!("{}.{:03}s", n / 1000, n % 1000)
}

/// An IPv6 address, or the IPv4 address of an IPv4-mapped one.
/// print-hncp.c, format_ip6addr.
fn format_ip6addr(ndo: &Netdissect, data: &[u8], cp: usize) -> Result<String, Truncated> {
    if is_ipv4_mapped_address(data, cp)? {
        get_ipaddr_string(ndo, data, cp + IPV4_MAPPED_HEADING_LEN as usize)
    } else {
        get_ip6addr_string(ndo, data, cp)
    }
}

/// What print_prefix of the original returns, the bytes of the prefix or
/// a negative number.
#[derive(Debug, PartialEq)]
enum Prefix {
    Len(u32),
    /// -1, a prefix length out of range.
    Illegal,
    /// -2 or -3, the prefix goes past the TLV.
    Short,
}

/// Prints an IPv6 prefix, or an IPv4 prefix in the form of an IPv4-mapped
/// one, of at most `max_length` bytes. print-hncp.c, print_prefix.
fn print_prefix(
    ndo: &mut Netdissect,
    data: &[u8],
    prefix: usize,
    max_length: u32,
) -> Result<Prefix, Stop> {
    let first = get_u8(data, prefix)?;
    let (text, plenbytes) = if first >= 96
        && max_length > IPV4_MAPPED_HEADING_LEN
        && is_ipv4_mapped_address(data, prefix + 1)?
    {
        let plen = u32::from(first) - 96;
        if plen > 32 {
            return Ok(Prefix::Illegal);
        }
        let plenbytes = plen.div_ceil(8);
        if max_length - 1 < plenbytes + IPV4_MAPPED_HEADING_LEN {
            return Ok(Prefix::Short);
        }
        let start = prefix + 1 + IPV4_MAPPED_HEADING_LEN as usize;
        let addr = prefix_bytes::<4>(data, start, plen)?;
        let text = format!("{}/{plen}", get_ipaddr_string(ndo, &addr, 0)?);
        (text, plenbytes + 1 + IPV4_MAPPED_HEADING_LEN)
    } else {
        match decode_prefix6(ndo, after(data, prefix), max_length)? {
            Decoded::Prefix(text, len) => (text, len as u32),
            Decoded::Illegal => return Ok(Prefix::Illegal),
            Decoded::Short => return Ok(Prefix::Short),
        }
    };
    nd_print!(ndo, "{text}")?;
    Ok(Prefix::Len(plenbytes))
}

/// Prints the DNS name of length-prefixed labels at `cp`, of at most
/// `max_length` bytes. Returns its length with the final empty label, or
/// `None` when it runs to the end. print-hncp.c, print_dns_label, which
/// every caller asks to print.
fn print_dns_label(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    max_length: u32,
) -> Result<Option<u32>, Stop> {
    let mut length: u32 = 0;
    while length < max_length {
        let lab_length = u32::from(get_u8(data, cp + length as usize)?);
        length += 1;
        if lab_length == 0 {
            return Ok(Some(length));
        }
        if length > 1 {
            nd_print!(ndo, ".")?;
        }
        if length + lab_length > max_length {
            nd_printjnp(ndo, data, cp + length as usize, max_length - length)?;
            break;
        }
        nd_printjnp(ndo, data, cp + length as usize, lab_length)?;
        length += lab_length;
    }
    nd_print!(ndo, "[|DNS]")?;
    Ok(None)
}

/// A new line indented by `indent` tabs.
fn newline(ndo: &mut Netdissect, indent: u32) -> PrintResult {
    nd_print!(ndo, "\n")?;
    for _ in 0..indent {
        nd_print!(ndo, "\t")?;
    }
    Ok(())
}

/// Prints the DHCPv4 options at `cp`. Returns false when they are bad.
/// print-hncp.c, dhcpv4_print.
fn dhcpv4_print(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    length: u32,
    indent: u32,
) -> Result<bool, Stop> {
    let mut i: u32 = 0;
    while i < length {
        if i + 2 > length {
            return Ok(false);
        }
        let tlv = cp + i as usize;
        let opt_type = get_u8(data, tlv)?;
        let optlen = get_u8(data, tlv + 1)?;
        let value = tlv + 2;
        newline(ndo, indent)?;
        let name = tok2str(DH4OPT_STR, opt_type).unwrap_or("Unknown");
        nd_print!(ndo, "{name} ({})", u32::from(optlen) + 2)?;
        if i + 2 + u32::from(optlen) > length {
            return Ok(false);
        }
        #[allow(clippy::collapsible_match)]
        match opt_type {
            DH4OPT_DNS_SERVERS | DH4OPT_NTP_SERVERS => {
                if optlen < 4 || optlen % 4 != 0 {
                    return Ok(false);
                }
                for t in (0..usize::from(optlen)).step_by(4) {
                    let addr = get_ipaddr_string(ndo, data, value + t)?;
                    nd_print!(ndo, " {addr}")?;
                }
            }
            DH4OPT_DOMAIN_SEARCH => {
                if !domain_list_print(ndo, data, value, usize::from(optlen))? {
                    return Ok(false);
                }
            }
            _ => (),
        }
        i += 2 + u32::from(optlen);
    }
    Ok(true)
}

/// Prints the DHCPv6 options at `cp`. Returns false when they are bad.
/// print-hncp.c, dhcpv6_print.
fn dhcpv6_print(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    length: u32,
    indent: u32,
) -> Result<bool, Stop> {
    let mut i: u32 = 0;
    while i < length {
        if i + 4 > length {
            return Ok(false);
        }
        let tlv = cp + i as usize;
        let opt_type = get_be_u16(data, tlv)?;
        let optlen = get_be_u16(data, tlv + 2)?;
        let value = tlv + 4;
        newline(ndo, indent)?;
        let name = tok2str(DH6OPT_STR, opt_type).unwrap_or("Unknown");
        nd_print!(ndo, "{name} ({})", u32::from(optlen) + 4)?;
        if i + 4 + u32::from(optlen) > length {
            return Ok(false);
        }
        #[allow(clippy::collapsible_match)]
        match opt_type {
            DH6OPT_DNS_SERVERS | DH6OPT_SNTP_SERVERS => {
                if optlen % 16 != 0 {
                    nd_print_invalid(ndo)?;
                    return Ok(false);
                }
                for t in (0..usize::from(optlen)).step_by(16) {
                    let addr = get_ip6addr_string(ndo, data, value + t)?;
                    nd_print!(ndo, " {addr}")?;
                }
            }
            DH6OPT_DOMAIN_LIST => {
                if !domain_list_print(ndo, data, value, usize::from(optlen))? {
                    return Ok(false);
                }
            }
            _ => (),
        }
        i += 4 + u32::from(optlen);
    }
    Ok(true)
}

/// Prints the domain names in the `len` bytes at `value`. Returns false
/// when one is bad. Part of print-hncp.c, dhcpv4_print and dhcpv6_print.
fn domain_list_print(
    ndo: &mut Netdissect,
    data: &[u8],
    value: usize,
    len: usize,
) -> Result<bool, Stop> {
    let end = value + len;
    let mut tp = value;
    while tp < end {
        nd_print!(ndo, " ")?;
        // The original gives the end of the option as the start of the
        // message for compression pointers.
        match fqdn_print(ndo, data, tp, end)? {
            Some(next) => tp = next,
            None => return Ok(false),
        }
    }
    Ok(true)
}

/// Whether the TLVs at `indent` are listed on one line by type.
/// print-hncp.c, is_in_line.
fn is_in_line(ndo: &Netdissect, indent: u32) -> bool {
    // indent - 1 >= vflag of the original, with indent at least 1.
    indent > ndo.vflag && ndo.vflag < 3
}

/// Prints a type of the one-line list with the count of its TLVs.
/// print-hncp.c, print_type_in_line.
fn print_type_in_line(
    ndo: &mut Netdissect,
    type_mask: u32,
    count: i32,
    indent: u32,
    first_one: &mut bool,
) -> PrintResult {
    if count <= 0 {
        return Ok(());
    }
    if *first_one {
        *first_one = false;
        if indent > 1 {
            newline(ndo, indent)?;
        } else {
            nd_print!(ndo, " ")?;
        }
    } else {
        nd_print!(ndo, ", ")?;
    }
    let name = tok2str(TYPE_VALUES, type_mask).unwrap_or("Easter Egg");
    nd_print!(ndo, "{name}")?;
    if count > 1 {
        nd_print!(ndo, " (x{count})")?;
    }
    Ok(())
}

/// `value` rounded up to a multiple of 4. netdissect.h, roundup2.
fn roundup4(value: u32) -> u32 {
    value.wrapping_add(3) & !3
}

/// `len` with the padding to a multiple of 4, as `len += -len & 3` of the
/// original.
fn pad4(len: u32) -> u32 {
    len + (len.wrapping_neg() & 3)
}

/// Prints the TLVs in `length` bytes at `cp`. print-hncp.c,
/// hncp_print_rec.
fn hncp_print_rec(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    length: u32,
    indent: u32,
) -> PrintResult {
    match tlvs_print(ndo, data, cp, length, indent) {
        Ok(()) => Ok(()),
        Err(Invalid::Jump) => nd_print_invalid(ndo),
        Err(Invalid::Stop(stop)) => Err(stop),
    }
}

/// hncp_print_rec up to its label `invalid`.
fn tlvs_print(
    ndo: &mut Netdissect,
    data: &[u8],
    cp: usize,
    length: u32,
    indent: u32,
) -> Result<(), Invalid> {
    let in_line = is_in_line(ndo, indent);
    let mut first_one = true;
    let mut last_type_mask = u32::MAX;
    let mut last_type_count: i32 = -1;
    let mut i: u32 = 0;
    while i < length {
        let tlv = cp + i as usize;
        if !in_line {
            newline(ndo, indent)?;
        }
        // A TLV cut by the capture ends this level of TLVs only.
        if tcheck_len(data, tlv, 4).is_err() {
            nd_print_trunc(ndo)?;
            return Ok(());
        }
        if i.wrapping_add(4) > length {
            return Err(Invalid::Jump);
        }
        let tlv_type = get_be_u16(data, tlv)?;
        let bodylen = u32::from(get_be_u16(data, tlv + 2)?);
        let value = tlv + 4;
        if tcheck_len(data, value, bodylen as usize).is_err() {
            nd_print_trunc(ndo)?;
            return Ok(());
        }
        if i.wrapping_add(bodylen).wrapping_add(4) > length {
            return Err(Invalid::Jump);
        }

        let mut type_mask = match tlv_type {
            0 => RANGE_DNCP_RESERVED,
            44..=511 => RANGE_HNCP_UNASSIGNED,
            768..=1023 => RANGE_DNCP_PRIVATE_USE,
            _ => RANGE_DNCP_FUTURE_USE,
        };
        if tlv_type == 6 || tlv_type == 7 {
            type_mask = RANGE_DNCP_FUTURE_USE;
        }
        // The defined types come before the ranges in the table.
        if TYPE_VALUES
            .iter()
            .take_while(|&&(key, _)| key <= 0xffff)
            .any(|&(key, _)| key == u32::from(tlv_type))
        {
            type_mask = u32::from(tlv_type);
        }

        if in_line {
            if last_type_mask == type_mask {
                last_type_count += 1;
            } else {
                print_type_in_line(ndo, last_type_mask, last_type_count, indent, &mut first_one)?;
                last_type_mask = type_mask;
                last_type_count = 1;
            }
        } else {
            let name = tok2str(TYPE_VALUES, type_mask).unwrap_or("Easter Egg (42)");
            nd_print!(ndo, "{name}")?;
            if type_mask > 0xffff {
                nd_print!(ndo, ": type={tlv_type}")?;
            }
            nd_print!(ndo, " ({})", bodylen + 4)?;
            tlv_print(ndo, data, value, type_mask, bodylen, indent)?;
        }
        i = i.wrapping_add(4 + roundup4(bodylen));
    }
    print_type_in_line(ndo, last_type_mask, last_type_count, indent, &mut first_one)?;
    Ok(())
}

/// Prints the body of a TLV. Part of print-hncp.c, hncp_print_rec.
fn tlv_print(
    ndo: &mut Netdissect,
    data: &[u8],
    value: usize,
    type_mask: u32,
    bodylen: u32,
    indent: u32,
) -> Result<(), Invalid> {
    let nested = indent + 1;
    match type_mask {
        DNCP_REQUEST_NETWORK_STATE => {
            if bodylen != 0 {
                nd_print_invalid(ndo)?;
            }
        }
        DNCP_REQUEST_NODE_STATE => {
            if bodylen != 4 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let nid = format_nid(data, value)?;
            nd_print!(ndo, " NID: {nid}")?;
        }
        DNCP_NODE_ENDPOINT => {
            if bodylen != 8 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let nid = format_nid(data, value)?;
            let epid = get_be_u32(data, value + 4)?;
            nd_print!(ndo, " NID: {nid} EPID: {epid:08x}")?;
        }
        DNCP_NETWORK_STATE => {
            if bodylen != 8 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let hash = get_be_u64(data, value)?;
            nd_print!(ndo, " hash: {hash:016x}")?;
        }
        DNCP_NODE_STATE => {
            if bodylen < 20 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let nid = format_nid(data, value)?;
            let seqno = get_be_u32(data, value + 4)?;
            let interval = format_interval(get_be_u32(data, value + 8)?);
            let hash = get_be_u64(data, value + 12)?;
            nd_print!(
                ndo,
                " NID: {nid} seqno: {seqno} {interval} hash: {hash:016x}"
            )?;
            hncp_print_rec(ndo, data, value + 20, bodylen - 20, nested)?;
        }
        DNCP_PEER => {
            if bodylen != 12 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let nid = format_nid(data, value)?;
            let peer_epid = get_be_u32(data, value + 4)?;
            let epid = get_be_u32(data, value + 8)?;
            nd_print!(
                ndo,
                " Peer-NID: {nid} Peer-EPID: {peer_epid:08x} Local-EPID: {epid:08x}"
            )?;
        }
        DNCP_KEEP_ALIVE_INTERVAL => {
            if bodylen < 8 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let epid = get_be_u32(data, value)?;
            let interval = format_interval(get_be_u32(data, value + 4)?);
            nd_print!(ndo, " EPID: {epid:08x} Interval: {interval}")?;
        }
        DNCP_TRUST_VERDICT => {
            if bodylen <= 36 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let verdict = get_u8(data, value)?;
            let fingerprint = format_256(data, value + 4)?;
            nd_print!(
                ndo,
                " Verdict: {verdict} Fingerprint: {fingerprint} Common Name: "
            )?;
            nd_printjnp(ndo, data, value + 36, bodylen - 36)?;
        }
        HNCP_HNCP_VERSION => {
            if bodylen < 5 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let capabilities = get_be_u16(data, value + 2)?;
            let m = (capabilities >> 12) & 0xf;
            let p = (capabilities >> 8) & 0xf;
            let h = (capabilities >> 4) & 0xf;
            let l = capabilities & 0xf;
            nd_print!(ndo, " M: {m} P: {p} H: {h} L: {l} User-agent: ")?;
            nd_printjnp(ndo, data, value + 4, bodylen - 4)?;
        }
        // A container.
        HNCP_EXTERNAL_CONNECTION => hncp_print_rec(ndo, data, value, bodylen, nested)?,
        HNCP_DELEGATED_PREFIX => {
            if bodylen < 9 || bodylen < 9 + u32::from(get_u8(data, value + 8)?).div_ceil(8) {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let vlso = format_interval(get_be_u32(data, value)?);
            let plso = format_interval(get_be_u32(data, value + 4)?);
            nd_print!(ndo, " VLSO: {vlso} PLSO: {plso} Prefix: ")?;
            match print_prefix(ndo, data, value + 8, bodylen - 8)? {
                Prefix::Illegal => nd_print!(ndo, "(length is invalid)")?,
                Prefix::Short => nd_print_invalid(ndo)?,
                Prefix::Len(len) => {
                    // The padding is counted from the prefix alone.
                    let len = len + 8 + (len.wrapping_neg() & 3);
                    if bodylen >= len {
                        hncp_print_rec(ndo, data, value + len as usize, bodylen - len, nested)?;
                    }
                }
            }
        }
        HNCP_PREFIX_POLICY => {
            if bodylen < 1 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let policy = get_u8(data, value)?;
            nd_print!(ndo, " type: ")?;
            match policy {
                0 if bodylen != 1 => nd_print_invalid(ndo)?,
                0 => nd_print!(ndo, "Internet connectivity")?,
                1..=128 => {
                    nd_print!(ndo, "Dest-Prefix: ")?;
                    match print_prefix(ndo, data, value, bodylen)? {
                        Prefix::Illegal => nd_print!(ndo, "(length is invalid)")?,
                        Prefix::Short => nd_print_invalid(ndo)?,
                        Prefix::Len(_) => {}
                    }
                }
                129 => {
                    nd_print!(ndo, "DNS domain: ")?;
                    print_dns_label(ndo, data, value + 1, bodylen - 1)?;
                }
                130 => {
                    nd_print!(ndo, "Opaque UTF-8: ")?;
                    nd_printjnp(ndo, data, value + 1, bodylen - 1)?;
                }
                131 if bodylen != 1 => nd_print_invalid(ndo)?,
                131 => nd_print!(ndo, "Restrictive assignment")?,
                // Reserved for future additions.
                _ => nd_print!(ndo, "Unknown ({policy})")?,
            }
        }
        HNCP_DHCPV4_DATA => {
            if bodylen == 0 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            // Bad options end the whole level of TLVs.
            if !dhcpv4_print(ndo, data, value, bodylen, nested)? {
                return Err(Invalid::Jump);
            }
        }
        HNCP_DHCPV6_DATA => {
            if bodylen == 0 || !dhcpv6_print(ndo, data, value, bodylen, nested)? {
                nd_print_invalid(ndo)?;
            }
        }
        HNCP_ASSIGNED_PREFIX => {
            if bodylen < 6 || bodylen < 6 + u32::from(get_u8(data, value + 5)?).div_ceil(8) {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let prty = get_u8(data, value + 4)? & 0xf;
            let epid = get_be_u32(data, value)?;
            nd_print!(ndo, " EPID: {epid:08x} Prty: {prty} Prefix: ")?;
            let Prefix::Len(len) = print_prefix(ndo, data, value + 5, bodylen - 5)? else {
                nd_print_invalid(ndo)?;
                return Ok(());
            };
            let len = pad4(len + 5);
            if bodylen >= len {
                hncp_print_rec(ndo, data, value + len as usize, bodylen - len, nested)?;
            }
        }
        HNCP_NODE_ADDRESS => {
            if bodylen < 20 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let epid = get_be_u32(data, value)?;
            let address = format_ip6addr(ndo, data, value + 4)?;
            nd_print!(ndo, " EPID: {epid:08x} IP Address: {address}")?;
            hncp_print_rec(ndo, data, value + 20, bodylen - 20, nested)?;
        }
        HNCP_DNS_DELEGATED_ZONE => {
            if bodylen < 17 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let address = format_ip6addr(ndo, data, value)?;
            let flags = get_u8(data, value + 16)?;
            let flag = |bit: u8, c: char| if flags & bit != 0 { c } else { '-' };
            let (l, b, s) = (flag(4, 'l'), flag(2, 'b'), flag(1, 's'));
            nd_print!(ndo, " IP-Address: {address} {l}{b}{s} ")?;
            let Some(len) = print_dns_label(ndo, data, value + 17, bodylen - 17)? else {
                nd_print_invalid(ndo)?;
                return Ok(());
            };
            let len = pad4(len + 17);
            if bodylen >= len {
                hncp_print_rec(ndo, data, value + len as usize, bodylen - len, nested)?;
            }
        }
        HNCP_DOMAIN_NAME => {
            if bodylen == 0 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            nd_print!(ndo, " Domain: ")?;
            print_dns_label(ndo, data, value, bodylen)?;
        }
        HNCP_NODE_NAME => {
            if bodylen < 17 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let name_len = u32::from(get_u8(data, value + 16)?);
            if bodylen < 17 + name_len {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let address = format_ip6addr(ndo, data, value)?;
            nd_print!(ndo, " IP-Address: {address} Name: ")?;
            if name_len < 64 {
                nd_print!(ndo, "\"")?;
                nd_printjnp(ndo, data, value + 17, name_len)?;
                nd_print!(ndo, "\"")?;
            } else {
                nd_print_invalid(ndo)?;
            }
            let len = roundup4(name_len + 17);
            if bodylen >= len {
                hncp_print_rec(ndo, data, value + len as usize, bodylen - len, nested)?;
            }
        }
        HNCP_MANAGED_PSK => {
            if bodylen < 32 {
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let psk = format_256(data, value)?;
            nd_print!(ndo, " PSK: {psk}")?;
            hncp_print_rec(ndo, data, value + 32, bodylen - 32, nested)?;
        }
        // RANGE_DNCP_RESERVED, RANGE_HNCP_UNASSIGNED, RANGE_DNCP_PRIVATE_USE
        // and RANGE_DNCP_FUTURE_USE print nothing more.
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    fn print(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let _ = hncp_print(&mut ndo, data, len);
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-hncp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_hncp.rs"));
        for (name, value) in &constants {
            assert_eq!(defines.get(name), Some(value), "{name}");
        }
        assert_eq!(constants.len(), 31);
        assert_eq!(
            values(TYPE_VALUES),
            c_table_values(&source, "type_values", &defines)
        );
        assert_eq!(
            values(DH4OPT_STR),
            c_table_values(&source, "dh4opt_str", &defines)
        );
        assert_eq!(
            values(DH6OPT_STR),
            c_table_values(&source, "dh6opt_str", &defines)
        );
    }

    #[test]
    fn a_cut_tlv_header_ends_the_level() {
        assert_eq!(print(&[0, 1], 6, 0), "hncp (6) [|hncp]");
    }

    #[test]
    fn short_output_counts_the_tlvs_of_a_type() {
        let data = [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            print(&data, 12, 0),
            "hncp (12) Request network state (x2), Reserved"
        );
    }

    #[test]
    fn verbose_output_prints_each_tlv() {
        let data = [0, 3, 0, 8, 1, 2, 3, 4, 0, 0, 0, 5, 2, 0x58, 0, 0];
        assert_eq!(
            print(&data, 16, 1),
            "hncp (16)\n\tNode endpoint (12) NID: 01:02:03:04 EPID: 00000005\
             \n\tFuture use: type=600 (4)"
        );
    }

    #[test]
    fn bad_dhcpv4_options_end_the_level_as_invalid() {
        let data = [0, 37, 0, 5, 6, 3, 1, 2, 3, 0, 0, 0];
        assert_eq!(
            print(&data, 12, 1),
            "hncp (12)\n\tDHCPv4-Data (9)\n\t\tDNS-server (5) (invalid)"
        );
    }

    #[test]
    fn an_ipv4_mapped_prefix_is_printed_as_ipv4() {
        let mut data = vec![0, 34, 0, 24, 0, 0, 3, 0xe8, 0, 0, 1, 0xf4, 120];
        data.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2]);
        assert_eq!(
            print(&data, 28, 1),
            "hncp (28)\n\tDelegated-Prefix (28) VLSO: 1.000s PLSO: 0.500s Prefix: 192.0.2.0/24"
        );
    }

    #[test]
    fn dns_labels_stop_at_the_end_of_the_tlv() {
        let data = [
            0, 40, 0, 9, 3, b'f', b'o', b'o', 3, b'b', b'a', b'r', 0, 0, 0, 0,
        ];
        assert_eq!(
            print(&data, 16, 1),
            "hncp (16)\n\tDomain-Name (13) Domain: foo.bar"
        );
        let data = [0, 40, 0, 3, 5, b'a', b'b', 0];
        assert_eq!(
            print(&data, 8, 1),
            "hncp (8)\n\tDomain-Name (7) Domain: ab[|DNS]"
        );
    }
}
