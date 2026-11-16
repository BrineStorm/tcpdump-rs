// Copyright (C) 1998 and 1999 WIDE Project.
// All rights reserved.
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
//
// RFC3315: DHCPv6
// supported DHCPv6 options:
//  RFC3319: Session Initiation Protocol (SIP) Servers options,
//  RFC3633: IPv6 Prefix options,
//  RFC3646: DNS Configuration options,
//  RFC3898: Network Information Service (NIS) Configuration options,
//  RFC4075: Simple Network Time Protocol (SNTP) Configuration option,
//  RFC4242: Information Refresh Time option,
//  RFC4280: Broadcast and Multicast Control Servers options,
//  RFC5908: Network Time Protocol (NTP) Server Option for DHCPv6
//  RFC6334: Dual-Stack Lite option,

//! DHCPv6 printer, after print-dhcp6.c.
//!
//! The options are bounded by the end of the message or of the captured
//! data, whichever comes first. A cut option prints the marker and ends
//! the list of options, while a read past the captured data inside an
//! option stops the packet, like the GET macros of the original.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ip6addr_string;
use crate::extract::{get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, tcheck, trunc_here};
use crate::print_domain::fqdn_print;
use crate::util_print::{nd_print_trunc, nd_printjn, nd_printjnp, tok2str};

const DH6_RENEW: u8 = 5;
const DH6_INFORM_REQ: u8 = 11;
const DH6_RELAY_FORW: u8 = 12;
const DH6_RELAY_REPLY: u8 = 13;

const DH6_MSGTYPE_STR: &[(u8, &str)] = &[
    (1, "solicit"),
    (2, "advertise"),
    (3, "request"),
    (4, "confirm"),
    (DH6_RENEW, "renew"),
    (6, "rebind"),
    (7, "reply"),
    (8, "release"),
    (9, "decline"),
    (10, "reconfigure"),
    (DH6_INFORM_REQ, "inf-req"),
    (DH6_RELAY_FORW, "relay-fwd"),
    (DH6_RELAY_REPLY, "relay-reply"),
    (14, "leasequery"),
    (15, "leasequery-reply"),
];

/// The transaction ID in the low three bytes of the first word.
const DH6_XIDMASK: u32 = 0x00ff_ffff;

/// The length of the header of a relay message, with its hop count and
/// two IPv6 addresses.
const DH6_RELAY_HEADER_LEN: usize = 34;

/// The length of the type and length of an option.
const DH6OPT_HEADER_LEN: usize = 4;

const DH6OPT_CLIENTID: u16 = 1;
const DH6OPT_SERVERID: u16 = 2;
const DUID_LLT: u16 = 1;
const DUID_EN: u16 = 2;
const DUID_LL: u16 = 3;
const DUID_UUID: u16 = 4;
const DH6OPT_IA_NA: u16 = 3;
const DH6OPT_IA_TA: u16 = 4;
const DH6OPT_IA_ADDR: u16 = 5;
const DH6OPT_ORO: u16 = 6;
const DH6OPT_PREFERENCE: u16 = 7;
const DH6OPT_ELAPSED_TIME: u16 = 8;
const DH6OPT_RELAY_MSG: u16 = 9;
const DH6OPT_AUTH: u16 = 11;
const DH6OPT_AUTHPROTO_DELAYED: u8 = 2;
const DH6OPT_AUTHPROTO_RECONFIG: u8 = 3;
const DH6OPT_AUTHALG_HMACMD5: u8 = 1;
const DH6OPT_AUTHRDM_MONOCOUNTER: u8 = 0;
const DH6OPT_AUTHRECONFIG_KEY: u8 = 1;
const DH6OPT_AUTHRECONFIG_HMACMD5: u8 = 2;
const DH6OPT_UNICAST: u16 = 12;
const DH6OPT_STATUS_CODE: u16 = 13;
const DH6OPT_RAPID_COMMIT: u16 = 14;
const DH6OPT_USER_CLASS: u16 = 15;
const DH6OPT_VENDOR_CLASS: u16 = 16;
const DH6OPT_VENDOR_OPTS: u16 = 17;
const DH6OPT_INTERFACE_ID: u16 = 18;
const DH6OPT_RECONF_MSG: u16 = 19;
const DH6OPT_RECONF_ACCEPT: u16 = 20;
const DH6OPT_SIP_SERVER_D: u16 = 21;
const DH6OPT_SIP_SERVER_A: u16 = 22;
const DH6OPT_DNS_SERVERS: u16 = 23;
const DH6OPT_DOMAIN_LIST: u16 = 24;
const DH6OPT_IA_PD: u16 = 25;
const DH6OPT_IA_PD_PREFIX: u16 = 26;
const DH6OPT_NIS_SERVERS: u16 = 27;
const DH6OPT_NISP_SERVERS: u16 = 28;
const DH6OPT_NIS_NAME: u16 = 29;
const DH6OPT_NISP_NAME: u16 = 30;
const DH6OPT_SNTP_SERVERS: u16 = 31;
const DH6OPT_LIFETIME: u16 = 32;
const DH6OPT_BCMCS_SERVER_D: u16 = 33;
const DH6OPT_BCMCS_SERVER_A: u16 = 34;
const DH6OPT_GEOCONF_CIVIC: u16 = 36;
const DH6OPT_REMOTE_ID: u16 = 37;
const DH6OPT_SUBSCRIBER_ID: u16 = 38;
const DH6OPT_CLIENT_FQDN: u16 = 39;
const DH6OPT_PANA_AGENT: u16 = 40;
const DH6OPT_NEW_POSIX_TIMEZONE: u16 = 41;
const DH6OPT_NEW_TZDB_TIMEZONE: u16 = 42;
const DH6OPT_ERO: u16 = 43;
const DH6OPT_LQ_QUERY: u16 = 44;
const DH6OPT_CLIENT_DATA: u16 = 45;
const DH6OPT_CLT_TIME: u16 = 46;
const DH6OPT_LQ_RELAY_DATA: u16 = 47;
const DH6OPT_LQ_CLIENT_LINK: u16 = 48;
const DH6OPT_NTP_SERVER: u16 = 56;
const DH6OPT_NTP_SUBOPTION_SRV_ADDR: u16 = 1;
const DH6OPT_NTP_SUBOPTION_MC_ADDR: u16 = 2;
const DH6OPT_NTP_SUBOPTION_SRV_FQDN: u16 = 3;
const DH6OPT_BOOTFILE_URL: u16 = 59;
const DH6OPT_AFTR_NAME: u16 = 64;
const DH6OPT_MUDURL: u16 = 112;
const DH6OPT_SZTP_REDIRECT: u16 = 136;

const DH6OPT_STR: &[(u16, &str)] = &[
    (DH6OPT_CLIENTID, "client-ID"),
    (DH6OPT_SERVERID, "server-ID"),
    (DH6OPT_IA_NA, "IA_NA"),
    (DH6OPT_IA_TA, "IA_TA"),
    (DH6OPT_IA_ADDR, "IA_ADDR"),
    (DH6OPT_ORO, "option-request"),
    (DH6OPT_PREFERENCE, "preference"),
    (DH6OPT_ELAPSED_TIME, "elapsed-time"),
    (DH6OPT_RELAY_MSG, "relay-message"),
    (DH6OPT_AUTH, "authentication"),
    (DH6OPT_UNICAST, "server-unicast"),
    (DH6OPT_STATUS_CODE, "status-code"),
    (DH6OPT_RAPID_COMMIT, "rapid-commit"),
    (DH6OPT_USER_CLASS, "user-class"),
    (DH6OPT_VENDOR_CLASS, "vendor-class"),
    (DH6OPT_VENDOR_OPTS, "vendor-specific-info"),
    (DH6OPT_INTERFACE_ID, "interface-ID"),
    (DH6OPT_RECONF_MSG, "reconfigure-message"),
    (DH6OPT_RECONF_ACCEPT, "reconfigure-accept"),
    (DH6OPT_SIP_SERVER_D, "SIP-servers-domain"),
    (DH6OPT_SIP_SERVER_A, "SIP-servers-address"),
    (DH6OPT_DNS_SERVERS, "DNS-server"),
    (DH6OPT_DOMAIN_LIST, "DNS-search-list"),
    (DH6OPT_IA_PD, "IA_PD"),
    (DH6OPT_IA_PD_PREFIX, "IA_PD-prefix"),
    (DH6OPT_SNTP_SERVERS, "SNTP-servers"),
    (DH6OPT_LIFETIME, "lifetime"),
    (DH6OPT_NIS_SERVERS, "NIS-server"),
    (DH6OPT_NISP_SERVERS, "NIS+-server"),
    (DH6OPT_NIS_NAME, "NIS-domain-name"),
    (DH6OPT_NISP_NAME, "NIS+-domain-name"),
    (DH6OPT_BCMCS_SERVER_D, "BCMCS-domain-name"),
    (DH6OPT_BCMCS_SERVER_A, "BCMCS-server"),
    (DH6OPT_GEOCONF_CIVIC, "Geoconf-Civic"),
    (DH6OPT_REMOTE_ID, "Remote-ID"),
    (DH6OPT_SUBSCRIBER_ID, "Subscriber-ID"),
    (DH6OPT_CLIENT_FQDN, "Client-FQDN"),
    (DH6OPT_PANA_AGENT, "PANA-agent"),
    (DH6OPT_NEW_POSIX_TIMEZONE, "POSIX-timezone"),
    (DH6OPT_NEW_TZDB_TIMEZONE, "POSIX-tz-database"),
    (DH6OPT_ERO, "Echo-request-option"),
    (DH6OPT_LQ_QUERY, "Lease-query"),
    (DH6OPT_CLIENT_DATA, "LQ-client-data"),
    (DH6OPT_CLT_TIME, "Clt-time"),
    (DH6OPT_LQ_RELAY_DATA, "LQ-relay-data"),
    (DH6OPT_LQ_CLIENT_LINK, "LQ-client-link"),
    (DH6OPT_NTP_SERVER, "NTP-server"),
    (DH6OPT_BOOTFILE_URL, "Bootfile-URL"),
    (DH6OPT_AFTR_NAME, "AFTR-Name"),
    (DH6OPT_MUDURL, "MUD-URL"),
    (DH6OPT_SZTP_REDIRECT, "SZTP-redirect"),
];

const DH6OPT_STCODE_STR: &[(u16, &str)] = &[
    (0, "Success"),
    (1, "UnspecFail"),
    (2, "NoAddrsAvail"),
    (3, "NoBinding"),
    (4, "NotOnLink"),
    (5, "UseMulticast"),
    (6, "NoPrefixAvail"),
    (7, "UnknownQueryType"),
    (8, "MalformedQuery"),
    (9, "NotConfigured"),
    (10, "NotAllowed"),
];

/// The name of an option, or `opt_` and its number.
fn opt_name(opttype: u16) -> String {
    tok2str(DH6OPT_STR, opttype).map_or_else(|| format!("opt_{opttype}"), str::to_string)
}

/// The name of a status code. print-dhcp6.c, dhcp6stcode.
fn dhcp6stcode(code: u16) -> String {
    if code > 255 {
        return "INVALID code".to_string();
    }
    tok2str(DH6OPT_STCODE_STR, code).map_or_else(|| format!("code{code}"), str::to_string)
}

/// Prints the bytes from `from` up to `to` in hexadecimal without spaces.
fn hex_bytes(ndo: &mut Netdissect, data: &[u8], from: usize, to: usize) -> PrintResult {
    for at in from..to {
        nd_print!(ndo, "{:02x}", get_u8(data, at)?)?;
    }
    Ok(())
}

/// Prints the options from `cp` up to `ep` in `data`. A cut option prints
/// the marker and ends the list. print-dhcp6.c, dhcp6opt_print.
fn dhcp6opt_print(ndo: &mut Netdissect, data: &[u8], cp: usize, ep: usize) -> PrintResult {
    trunc_here(ndo, |ndo| {
        let mut cp = cp;
        while cp < ep {
            if ep < cp + DH6OPT_HEADER_LEN {
                return Err(Goto::Trunc);
            }
            tcheck(data, cp, DH6OPT_HEADER_LEN)?;
            let optlen = get_be_u16(data, cp + 2)?;
            let tp = cp + DH6OPT_HEADER_LEN;
            let end = tp + usize::from(optlen);
            if ep < end {
                return Err(Goto::Trunc);
            }
            let opttype = get_be_u16(data, cp)?;
            nd_print!(ndo, " ({}", opt_name(opttype))?;
            tcheck(data, tp, usize::from(optlen))?;
            option_print(ndo, data, opttype, tp, optlen)?;
            cp = end;
        }
        Ok(())
    })
}

/// Prints the value of one option of `optlen` bytes at `tp`, which is in
/// the captured data, and its closing parenthesis.
fn option_print(
    ndo: &mut Netdissect,
    data: &[u8],
    opttype: u16,
    tp: usize,
    optlen: u16,
) -> Result<(), Goto> {
    let len = usize::from(optlen);
    let end = tp + len;
    match opttype {
        DH6OPT_CLIENTID | DH6OPT_SERVERID => {
            if optlen < 2 {
                nd_print!(ndo, " ?)")?;
            } else {
                duid_print(ndo, data, tp, len)?;
            }
        }
        DH6OPT_IA_ADDR => {
            if optlen < 24 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(ndo, " {}", get_ip6addr_string(ndo, data, tp)?)?;
            nd_print!(
                ndo,
                " pltime:{} vltime:{}",
                get_be_u32(data, tp + 16)?,
                get_be_u32(data, tp + 20)?
            )?;
            if optlen > 24 {
                dhcp6opt_print(ndo, data, tp + 24, end)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_ORO | DH6OPT_ERO => {
            if !optlen.is_multiple_of(2) {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            for at in (tp..end).step_by(2) {
                nd_print!(ndo, " {}", opt_name(get_be_u16(data, at)?))?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_PREFERENCE => {
            if optlen != 1 {
                nd_print!(ndo, " ?)")?;
            } else {
                nd_print!(ndo, " {})", get_u8(data, tp)?)?;
            }
        }
        DH6OPT_ELAPSED_TIME => {
            if optlen != 2 {
                nd_print!(ndo, " ?)")?;
            } else {
                nd_print!(ndo, " {})", get_be_u16(data, tp)?)?;
            }
        }
        DH6OPT_RELAY_MSG => {
            nd_print!(ndo, " (")?;
            // The original moves the end of the captured data to the end
            // of the option for the nested message, since other options
            // may follow it.
            let nested = data.get(tp..end).unwrap_or_default();
            dhcp6_print(ndo, nested, u32::from(optlen))?;
            nd_print!(ndo, ")")?;
        }
        DH6OPT_AUTH => {
            if optlen < 11 {
                nd_print!(ndo, " ?)")?;
            } else {
                auth_print(ndo, data, tp, len)?;
            }
        }
        DH6OPT_RAPID_COMMIT | DH6OPT_RECONF_ACCEPT => nd_print!(ndo, ")")?,
        DH6OPT_INTERFACE_ID | DH6OPT_SUBSCRIBER_ID => {
            // The encoding is unknown, so at most 10 bytes are dumped.
            nd_print!(ndo, " ")?;
            hex_bytes(ndo, data, tp, tp + len.min(10))?;
            nd_print!(ndo, "...)")?;
        }
        DH6OPT_RECONF_MSG => {
            if optlen != 1 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            match get_u8(data, tp)? {
                DH6_RENEW => nd_print!(ndo, " for renew)")?,
                DH6_INFORM_REQ => nd_print!(ndo, " for inf-req)")?,
                other => nd_print!(ndo, " for ???({other:02x}))")?,
            }
        }
        DH6OPT_SIP_SERVER_A
        | DH6OPT_DNS_SERVERS
        | DH6OPT_SNTP_SERVERS
        | DH6OPT_NIS_SERVERS
        | DH6OPT_NISP_SERVERS
        | DH6OPT_BCMCS_SERVER_A
        | DH6OPT_PANA_AGENT
        | DH6OPT_LQ_CLIENT_LINK => {
            if !optlen.is_multiple_of(16) {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            for at in (tp..end).step_by(16) {
                nd_print!(ndo, " {}", get_ip6addr_string(ndo, data, at)?)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_SIP_SERVER_D | DH6OPT_DOMAIN_LIST => {
            let mut at = tp;
            while at < end {
                nd_print!(ndo, " ")?;
                // The original gives the end of the option as the base of
                // compression pointers.
                at = fqdn_print(ndo, data, at, end)?.ok_or(Goto::Trunc)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_STATUS_CODE => {
            if optlen < 2 {
                nd_print!(ndo, " ?)")?;
            } else {
                nd_print!(ndo, " {})", dhcp6stcode(get_be_u16(data, tp)?))?;
            }
        }
        DH6OPT_IA_NA | DH6OPT_IA_PD => {
            if optlen < 12 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(
                ndo,
                " IAID:{} T1:{} T2:{}",
                get_be_u32(data, tp)?,
                get_be_u32(data, tp + 4)?,
                get_be_u32(data, tp + 8)?
            )?;
            if optlen > 12 {
                dhcp6opt_print(ndo, data, tp + 12, end)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_IA_TA => {
            if optlen < 4 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(ndo, " IAID:{}", get_be_u32(data, tp)?)?;
            if optlen > 4 {
                dhcp6opt_print(ndo, data, tp + 4, end)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_IA_PD_PREFIX => {
            if optlen < 25 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(
                ndo,
                " {}/{}",
                get_ip6addr_string(ndo, data, tp + 9)?,
                get_u8(data, tp + 8)?
            )?;
            nd_print!(
                ndo,
                " pltime:{} vltime:{}",
                get_be_u32(data, tp)?,
                get_be_u32(data, tp + 4)?
            )?;
            if optlen > 25 {
                dhcp6opt_print(ndo, data, tp + 25, end)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_LIFETIME | DH6OPT_CLT_TIME => {
            if optlen != 4 {
                nd_print!(ndo, " ?)")?;
            } else {
                nd_print!(ndo, " {})", get_be_u32(data, tp)?)?;
            }
        }
        DH6OPT_REMOTE_ID => {
            if optlen < 4 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(ndo, " {} ", get_be_u32(data, tp)?)?;
            hex_bytes(ndo, data, tp + 4, tp + len.min(14))?;
            nd_print!(ndo, "...)")?;
        }
        DH6OPT_LQ_QUERY => {
            if optlen < 17 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            match get_u8(data, tp)? {
                1 => nd_print!(ndo, " by-address")?,
                2 => nd_print!(ndo, " by-clientID")?,
                other => nd_print!(ndo, " type_{other}")?,
            }
            nd_print!(ndo, " {}", get_ip6addr_string(ndo, data, tp + 1)?)?;
            if optlen > 17 {
                dhcp6opt_print(ndo, data, tp + 17, end)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_CLIENT_DATA => {
            if optlen > 0 {
                dhcp6opt_print(ndo, data, tp, end)?;
            }
            nd_print!(ndo, ")")?;
        }
        DH6OPT_LQ_RELAY_DATA => {
            if optlen < 16 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(ndo, " {} ", get_ip6addr_string(ndo, data, tp)?)?;
            hex_bytes(ndo, data, tp + 16, tp + len.min(26))?;
            nd_print!(ndo, "...)")?;
        }
        DH6OPT_NTP_SERVER => {
            if optlen < 4 {
                nd_print!(ndo, " ?)")?;
            } else {
                ntp_server_print(ndo, data, tp, end)?;
            }
        }
        DH6OPT_AFTR_NAME => {
            if optlen < 3 {
                nd_print!(ndo, " ?)")?;
            } else {
                aftr_name_print(ndo, data, tp, len)?;
            }
        }
        // The three options are encoded alike.
        DH6OPT_NEW_POSIX_TIMEZONE | DH6OPT_NEW_TZDB_TIMEZONE | DH6OPT_MUDURL => {
            if optlen < 5 {
                nd_print!(ndo, " ?)")?;
                return Ok(());
            }
            nd_print!(ndo, " ")?;
            nd_printjnp(ndo, data, tp, u32::from(optlen))?;
            nd_print!(ndo, ")")?;
        }
        DH6OPT_BOOTFILE_URL => {
            nd_print!(ndo, " ")?;
            nd_printjn(ndo, data, tp, u32::from(optlen))?;
            nd_print!(ndo, ")")?;
        }
        DH6OPT_SZTP_REDIRECT | DH6OPT_USER_CLASS => string_list_print(ndo, data, tp, optlen)?,
        _ => nd_print!(ndo, ")")?,
    }
    Ok(())
}

/// Prints a DUID of `len` bytes, two or more, at `tp`, and the closing
/// parenthesis.
fn duid_print(ndo: &mut Netdissect, data: &[u8], tp: usize, len: usize) -> PrintResult {
    let end = tp + len;
    match get_be_u16(data, tp)? {
        DUID_LLT => {
            if len < 2 + 6 {
                return nd_print!(ndo, " ?)");
            }
            nd_print!(
                ndo,
                " hwaddr/time type {} time {} ",
                get_be_u16(data, tp + 2)?,
                get_be_u32(data, tp + 4)?
            )?;
            hex_bytes(ndo, data, tp + 8, end)?;
        }
        DUID_EN => {
            if len < 2 + 4 {
                return nd_print!(ndo, " ?)");
            }
            nd_print!(ndo, " enterprise {} ", get_be_u32(data, tp + 2)?)?;
            hex_bytes(ndo, data, tp + 6, end)?;
        }
        DUID_LL => {
            if len < 2 + 2 {
                return nd_print!(ndo, " ?)");
            }
            nd_print!(ndo, " hwaddr type {} ", get_be_u16(data, tp + 2)?)?;
            hex_bytes(ndo, data, tp + 4, end)?;
        }
        DUID_UUID => {
            nd_print!(ndo, " uuid ")?;
            if len != 2 + 16 {
                return nd_print!(ndo, " ?)");
            }
            hex_bytes(ndo, data, tp + 2, end)?;
        }
        other => return nd_print!(ndo, " type {other})"),
    }
    nd_print!(ndo, ")")
}

/// Prints an authentication option of `len` bytes, 11 or more, at `tp`,
/// and the closing parenthesis.
fn auth_print(ndo: &mut Netdissect, data: &[u8], tp: usize, len: usize) -> PrintResult {
    let proto = get_u8(data, tp)?;
    match proto {
        DH6OPT_AUTHPROTO_DELAYED => nd_print!(ndo, " proto: delayed")?,
        DH6OPT_AUTHPROTO_RECONFIG => nd_print!(ndo, " proto: reconfigure")?,
        other => nd_print!(ndo, " proto: {other}")?,
    }
    // The name of the algorithm may depend on the protocol.
    match get_u8(data, tp + 1)? {
        DH6OPT_AUTHALG_HMACMD5 => nd_print!(ndo, ", alg: HMAC-MD5")?,
        other => nd_print!(ndo, ", alg: {other}")?,
    }
    match get_u8(data, tp + 2)? {
        DH6OPT_AUTHRDM_MONOCOUNTER => nd_print!(ndo, ", RDM: mono")?,
        other => nd_print!(ndo, ", RDM: {other}")?,
    }
    nd_print!(ndo, ", RD:")?;
    for at in (tp + 3..tp + 11).step_by(2) {
        nd_print!(ndo, " {:04x}", get_be_u16(data, at)?)?;
    }
    let mut at = tp + 11;
    let authinfolen = len - 11;
    match proto {
        DH6OPT_AUTHPROTO_DELAYED if authinfolen == 0 => {}
        DH6OPT_AUTHPROTO_DELAYED if authinfolen < 20 => nd_print!(ndo, " ??")?,
        DH6OPT_AUTHPROTO_DELAYED => {
            let realm_len = authinfolen - 20;
            if realm_len > 0 {
                nd_print!(ndo, ", realm: ")?;
            }
            hex_bytes(ndo, data, at, at + realm_len)?;
            at += realm_len;
            nd_print!(ndo, ", key ID: {:08x}", get_be_u32(data, at)?)?;
            nd_print!(ndo, ", HMAC-MD5:")?;
            words_print(ndo, data, at + 4)?;
        }
        DH6OPT_AUTHPROTO_RECONFIG if authinfolen != 17 => nd_print!(ndo, " ??")?,
        DH6OPT_AUTHPROTO_RECONFIG => {
            match get_u8(data, at)? {
                DH6OPT_AUTHRECONFIG_KEY => nd_print!(ndo, " reconfig-key")?,
                DH6OPT_AUTHRECONFIG_HMACMD5 => nd_print!(ndo, " type: HMAC-MD5")?,
                _ => nd_print!(ndo, " type: ??")?,
            }
            nd_print!(ndo, " value:")?;
            words_print(ndo, data, at + 1)?;
        }
        _ => nd_print!(ndo, " ??")?,
    }
    nd_print!(ndo, ")")
}

/// Prints the four words of a digest at `at` like ` %08x`.
fn words_print(ndo: &mut Netdissect, data: &[u8], at: usize) -> PrintResult {
    for word in 0..4 {
        nd_print!(ndo, " {:08x}", get_be_u32(data, at + word * 4)?)?;
    }
    Ok(())
}

/// Prints the suboptions of an NTP server option from `tp` up to `end`,
/// and the closing parenthesis. A suboption past the option ends the list
/// of options.
fn ntp_server_print(ndo: &mut Netdissect, data: &[u8], tp: usize, end: usize) -> Result<(), Goto> {
    let mut tp = tp;
    // The original stops four bytes before the end of the option, so a
    // last suboption without a value is left out.
    while tp < end - 4 {
        let code = get_be_u16(data, tp)?;
        let sub_len = usize::from(get_be_u16(data, tp + 2)?);
        tp += 4;
        if tp + sub_len > end {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, " subopt:{code}")?;
        match code {
            DH6OPT_NTP_SUBOPTION_SRV_ADDR | DH6OPT_NTP_SUBOPTION_MC_ADDR => {
                if sub_len != 16 {
                    nd_print!(ndo, " ?")?;
                } else {
                    nd_print!(ndo, " {}", get_ip6addr_string(ndo, data, tp)?)?;
                }
            }
            DH6OPT_NTP_SUBOPTION_SRV_FQDN => {
                nd_print!(ndo, " ")?;
                fqdn_print(ndo, data, tp, tp + sub_len)?.ok_or(Goto::Trunc)?;
            }
            _ => nd_print!(ndo, " ?")?,
        }
        tp += sub_len;
    }
    nd_print!(ndo, ")")?;
    Ok(())
}

/// Prints the domain name of an AFTR name option of `len` bytes, three or
/// more, at `tp`, and the closing parenthesis. The name is encoded like in
/// section 3.1 of RFC 1035.
fn aftr_name_print(ndo: &mut Netdissect, data: &[u8], tp: usize, len: usize) -> PrintResult {
    let mut tp = tp;
    let mut remain = len;
    nd_print!(ndo, " ")?;
    while remain != 0 && get_u8(data, tp)? != 0 {
        let label_len = get_u8(data, tp)?;
        tp += 1;
        if usize::from(label_len) >= remain - 1 {
            nd_print!(ndo, " ?")?;
            break;
        }
        nd_printjnp(ndo, data, tp, u32::from(label_len))?;
        tp += usize::from(label_len);
        remain -= usize::from(label_len) + 1;
        // The byte after the last label may be past the option.
        if get_u8(data, tp)? != 0 {
            nd_print!(ndo, ".")?;
        }
    }
    nd_print!(ndo, ")")
}

/// Prints the strings of a user class or SZTP redirect option of `optlen`
/// bytes at `tp`, each after its length of two bytes, and the closing
/// parenthesis.
fn string_list_print(ndo: &mut Netdissect, data: &[u8], tp: usize, optlen: u16) -> PrintResult {
    nd_print!(ndo, " ")?;
    let mut tp = tp;
    let mut remainder = optlen;
    let mut first = true;
    while remainder >= 2 {
        if !first {
            nd_print!(ndo, ",")?;
        }
        first = false;
        let sub_len = get_be_u16(data, tp)?;
        if sub_len > remainder - 2 {
            break;
        }
        tp += 2;
        nd_printjn(ndo, data, tp, u32::from(sub_len))?;
        tp += usize::from(sub_len);
        remainder -= sub_len + 2;
    }
    if remainder != 0 {
        nd_print!(ndo, " ?")?;
    }
    nd_print!(ndo, ")")
}

/// Prints a DHCPv6 message of `length` bytes. print-dhcp6.c, dhcp6_print.
pub fn dhcp6_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "dhcp6";
    nd_print!(ndo, "dhcp6")?;
    let ep = bp.len().min(usize::try_from(length).unwrap_or(usize::MAX));
    if tcheck_len(bp, 0, 4).is_err() {
        return nd_print_trunc(ndo);
    }
    let msgtype = get_u8(bp, 0)?;
    let name = tok2str(DH6_MSGTYPE_STR, msgtype)
        .map_or_else(|| format!("msgtype-{msgtype}"), str::to_string);
    if ndo.vflag == 0 {
        return nd_print!(ndo, " {name}");
    }
    nd_print!(ndo, " {name} (")?;
    if msgtype != DH6_RELAY_FORW && msgtype != DH6_RELAY_REPLY {
        nd_print!(ndo, "xid={:x}", get_be_u32(bp, 0)? & DH6_XIDMASK)?;
        dhcp6opt_print(ndo, bp, 4, ep)?;
    } else {
        nd_print!(ndo, "linkaddr={}", get_ip6addr_string(ndo, bp, 2)?)?;
        nd_print!(ndo, " peeraddr={}", get_ip6addr_string(ndo, bp, 18)?)?;
        dhcp6opt_print(ndo, bp, DH6_RELAY_HEADER_LEN, ep)?;
    }
    nd_print!(ndo, ")")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-dhcp6.c");
        let defines = c_defines(&source);
        let options: [(&str, u16); 58] = [
            ("DH6OPT_CLIENTID", DH6OPT_CLIENTID),
            ("DH6OPT_SERVERID", DH6OPT_SERVERID),
            ("DUID_LLT", DUID_LLT),
            ("DUID_EN", DUID_EN),
            ("DUID_LL", DUID_LL),
            ("DUID_UUID", DUID_UUID),
            ("DH6OPT_IA_NA", DH6OPT_IA_NA),
            ("DH6OPT_IA_TA", DH6OPT_IA_TA),
            ("DH6OPT_IA_ADDR", DH6OPT_IA_ADDR),
            ("DH6OPT_ORO", DH6OPT_ORO),
            ("DH6OPT_PREFERENCE", DH6OPT_PREFERENCE),
            ("DH6OPT_ELAPSED_TIME", DH6OPT_ELAPSED_TIME),
            ("DH6OPT_RELAY_MSG", DH6OPT_RELAY_MSG),
            ("DH6OPT_AUTH", DH6OPT_AUTH),
            ("DH6OPT_UNICAST", DH6OPT_UNICAST),
            ("DH6OPT_STATUS_CODE", DH6OPT_STATUS_CODE),
            ("DH6OPT_RAPID_COMMIT", DH6OPT_RAPID_COMMIT),
            ("DH6OPT_USER_CLASS", DH6OPT_USER_CLASS),
            ("DH6OPT_VENDOR_CLASS", DH6OPT_VENDOR_CLASS),
            ("DH6OPT_VENDOR_OPTS", DH6OPT_VENDOR_OPTS),
            ("DH6OPT_INTERFACE_ID", DH6OPT_INTERFACE_ID),
            ("DH6OPT_RECONF_MSG", DH6OPT_RECONF_MSG),
            ("DH6OPT_RECONF_ACCEPT", DH6OPT_RECONF_ACCEPT),
            ("DH6OPT_SIP_SERVER_D", DH6OPT_SIP_SERVER_D),
            ("DH6OPT_SIP_SERVER_A", DH6OPT_SIP_SERVER_A),
            ("DH6OPT_DNS_SERVERS", DH6OPT_DNS_SERVERS),
            ("DH6OPT_DOMAIN_LIST", DH6OPT_DOMAIN_LIST),
            ("DH6OPT_IA_PD", DH6OPT_IA_PD),
            ("DH6OPT_IA_PD_PREFIX", DH6OPT_IA_PD_PREFIX),
            ("DH6OPT_NIS_SERVERS", DH6OPT_NIS_SERVERS),
            ("DH6OPT_NISP_SERVERS", DH6OPT_NISP_SERVERS),
            ("DH6OPT_NIS_NAME", DH6OPT_NIS_NAME),
            ("DH6OPT_NISP_NAME", DH6OPT_NISP_NAME),
            ("DH6OPT_SNTP_SERVERS", DH6OPT_SNTP_SERVERS),
            ("DH6OPT_LIFETIME", DH6OPT_LIFETIME),
            ("DH6OPT_BCMCS_SERVER_D", DH6OPT_BCMCS_SERVER_D),
            ("DH6OPT_BCMCS_SERVER_A", DH6OPT_BCMCS_SERVER_A),
            ("DH6OPT_GEOCONF_CIVIC", DH6OPT_GEOCONF_CIVIC),
            ("DH6OPT_REMOTE_ID", DH6OPT_REMOTE_ID),
            ("DH6OPT_SUBSCRIBER_ID", DH6OPT_SUBSCRIBER_ID),
            ("DH6OPT_CLIENT_FQDN", DH6OPT_CLIENT_FQDN),
            ("DH6OPT_PANA_AGENT", DH6OPT_PANA_AGENT),
            ("DH6OPT_NEW_POSIX_TIMEZONE", DH6OPT_NEW_POSIX_TIMEZONE),
            ("DH6OPT_NEW_TZDB_TIMEZONE", DH6OPT_NEW_TZDB_TIMEZONE),
            ("DH6OPT_ERO", DH6OPT_ERO),
            ("DH6OPT_LQ_QUERY", DH6OPT_LQ_QUERY),
            ("DH6OPT_CLIENT_DATA", DH6OPT_CLIENT_DATA),
            ("DH6OPT_CLT_TIME", DH6OPT_CLT_TIME),
            ("DH6OPT_LQ_RELAY_DATA", DH6OPT_LQ_RELAY_DATA),
            ("DH6OPT_LQ_CLIENT_LINK", DH6OPT_LQ_CLIENT_LINK),
            ("DH6OPT_NTP_SERVER", DH6OPT_NTP_SERVER),
            (
                "DH6OPT_NTP_SUBOPTION_SRV_ADDR",
                DH6OPT_NTP_SUBOPTION_SRV_ADDR,
            ),
            ("DH6OPT_NTP_SUBOPTION_MC_ADDR", DH6OPT_NTP_SUBOPTION_MC_ADDR),
            (
                "DH6OPT_NTP_SUBOPTION_SRV_FQDN",
                DH6OPT_NTP_SUBOPTION_SRV_FQDN,
            ),
            ("DH6OPT_BOOTFILE_URL", DH6OPT_BOOTFILE_URL),
            ("DH6OPT_AFTR_NAME", DH6OPT_AFTR_NAME),
            ("DH6OPT_MUDURL", DH6OPT_MUDURL),
            ("DH6OPT_SZTP_REDIRECT", DH6OPT_SZTP_REDIRECT),
        ];
        for (name, value) in options {
            assert_eq!(defines[name], u64::from(value), "{name}");
        }
        let bytes: [(&str, u8); 10] = [
            ("DH6_RENEW", DH6_RENEW),
            ("DH6_INFORM_REQ", DH6_INFORM_REQ),
            ("DH6_RELAY_FORW", DH6_RELAY_FORW),
            ("DH6_RELAY_REPLY", DH6_RELAY_REPLY),
            ("DH6OPT_AUTHPROTO_DELAYED", DH6OPT_AUTHPROTO_DELAYED),
            ("DH6OPT_AUTHPROTO_RECONFIG", DH6OPT_AUTHPROTO_RECONFIG),
            ("DH6OPT_AUTHALG_HMACMD5", DH6OPT_AUTHALG_HMACMD5),
            ("DH6OPT_AUTHRDM_MONOCOUNTER", DH6OPT_AUTHRDM_MONOCOUNTER),
            ("DH6OPT_AUTHRECONFIG_KEY", DH6OPT_AUTHRECONFIG_KEY),
            ("DH6OPT_AUTHRECONFIG_HMACMD5", DH6OPT_AUTHRECONFIG_HMACMD5),
        ];
        for (name, value) in bytes {
            assert_eq!(defines[name], u64::from(value), "{name}");
        }
        assert_eq!(defines["DH6_XIDMASK"], u64::from(DH6_XIDMASK));
        assert_eq!(
            c_table_values(&source, "dh6_msgtype_str", &defines),
            values(DH6_MSGTYPE_STR)
        );
        assert_eq!(
            c_table_values(&source, "dh6opt_str", &defines),
            values(DH6OPT_STR)
        );
        let stcode = c_table_values(&source, "dh6opt_stcode_str", &defines);
        assert_eq!(stcode, values(DH6OPT_STCODE_STR));
    }

    /// The output of dhcp6_print with `vflag` and `-n` for `data` of `len`
    /// bytes, with the marker of the original for a stopped packet.
    fn print_len(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            if let Err(Stop::Truncated) = dhcp6_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8]) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), 1)
    }

    /// An option of `opttype` with `value`.
    fn opt(opttype: u16, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len()).expect("short");
        [&opttype.to_be_bytes()[..], &len.to_be_bytes(), value].concat()
    }

    /// A solicit message with the transaction ID 1 and `options`.
    fn solicit(options: &[u8]) -> Vec<u8> {
        [&[1, 0, 0, 1][..], options].concat()
    }

    /// The output for a solicit message with `options`, after its
    /// transaction ID and before its closing parenthesis.
    fn options(options: &[u8]) -> String {
        let out = print(&solicit(options));
        let body = out.strip_prefix("dhcp6 solicit (xid=1").expect(&out);
        body.strip_suffix(')').expect(&out).to_string()
    }

    const ADDR: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    #[test]
    fn header() {
        assert_eq!(print_len(&[1, 0, 0, 1], 4, 0), "dhcp6 solicit");
        assert_eq!(print_len(&[99, 0, 0, 1], 4, 0), "dhcp6 msgtype-99");
        assert_eq!(print(&[1, 0, 0]), "dhcp6 [|dhcp6]");
        assert_eq!(print(&[7, 0x12, 0x34, 0x56]), "dhcp6 reply (xid=123456)");
        // The options past the length of the message are left out.
        assert_eq!(
            print_len(&solicit(&opt(14, &[])), 4, 1),
            "dhcp6 solicit (xid=1)"
        );
        assert_eq!(print(&[13, 0, 1, 2]), "dhcp6 relay-reply ( [|dhcp6]");
    }

    #[test]
    fn cut_options() {
        let cut = solicit(&[opt(14, &[]), vec![0, 13, 0, 5, 0]].concat());
        assert_eq!(print(&cut), "dhcp6 solicit (xid=1 (rapid-commit) [|dhcp6])");
        assert_eq!(print(&solicit(&[0, 14])), "dhcp6 solicit (xid=1 [|dhcp6])");
        // A cut option inside another ends only the inner list.
        let ia = opt(3, &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 5, 0, 30]);
        assert_eq!(
            options(&[ia, opt(14, &[])].concat()),
            " (IA_NA IAID:1 T1:2 T2:3 [|dhcp6]) (rapid-commit)"
        );
    }

    #[test]
    fn identifiers() {
        assert_eq!(options(&opt(1, &[0])), " (client-ID ?)");
        assert_eq!(options(&opt(1, &[0, 9, 1])), " (client-ID type 9)");
        assert_eq!(options(&opt(1, &[0, 1, 0, 1])), " (client-ID ?)");
        assert_eq!(options(&opt(2, &[0, 3, 0])), " (server-ID ?)");
        assert_eq!(options(&opt(1, &[0, 4, 1])), " (client-ID uuid  ?)");
        assert_eq!(
            options(&opt(1, &[0, 2, 0, 0, 0, 9, 0xab])),
            " (client-ID enterprise 9 ab)"
        );
        assert_eq!(options(&opt(2, &[0, 2, 0, 0, 0])), " (server-ID ?)");
        assert_eq!(options(&opt(38, b"ab")), " (Subscriber-ID 6162...)");
        let long: Vec<u8> = (1..=12).collect();
        assert_eq!(
            options(&opt(18, &long)),
            " (interface-ID 0102030405060708090a...)"
        );
        assert_eq!(
            options(&opt(37, &[&[0, 0, 0, 9][..], &long].concat())),
            " (Remote-ID 9 0102030405060708090a...)"
        );
        assert_eq!(options(&opt(37, &[0, 0, 9])), " (Remote-ID ?)");
    }

    #[test]
    fn simple_values() {
        assert_eq!(options(&opt(6, &[0])), " (option-request ?)");
        assert_eq!(
            options(&opt(43, &[0, 1, 0, 99])),
            " (Echo-request-option client-ID opt_99)"
        );
        assert_eq!(options(&opt(7, &[1, 2])), " (preference ?)");
        assert_eq!(options(&opt(8, &[1])), " (elapsed-time ?)");
        assert_eq!(
            options(&opt(13, &[0, 2, b'x'])),
            " (status-code NoAddrsAvail)"
        );
        assert_eq!(options(&opt(13, &[0, 50])), " (status-code code50)");
        assert_eq!(options(&opt(13, &[1, 44])), " (status-code INVALID code)");
        assert_eq!(options(&opt(13, &[0])), " (status-code ?)");
        assert_eq!(options(&opt(20, &[])), " (reconfigure-accept)");
        assert_eq!(options(&opt(12, &ADDR)), " (server-unicast)");
        assert_eq!(options(&opt(99, &[1])), " (opt_99)");
        assert_eq!(options(&opt(19, &[5])), " (reconfigure-message for renew)");
        assert_eq!(
            options(&opt(19, &[11])),
            " (reconfigure-message for inf-req)"
        );
        assert_eq!(
            options(&opt(19, &[0xab])),
            " (reconfigure-message for ???(ab))"
        );
        assert_eq!(options(&opt(19, &[5, 5])), " (reconfigure-message ?)");
        assert_eq!(options(&opt(32, &[0, 0, 1, 0])), " (lifetime 256)");
        assert_eq!(options(&opt(46, &[0, 0, 1])), " (Clt-time ?)");
        assert_eq!(options(&opt(23, &ADDR[..15])), " (DNS-server ?)");
        assert_eq!(
            options(&opt(48, &[ADDR, ADDR].concat())),
            " (LQ-client-link 2001:db8::1 2001:db8::1)"
        );
        assert_eq!(options(&opt(5, &[0; 23])), " (IA_ADDR ?)");
        assert_eq!(options(&opt(25, &[0; 11])), " (IA_PD ?)");
        assert_eq!(options(&opt(4, &[0; 3])), " (IA_TA ?)");
        assert_eq!(options(&opt(26, &[0; 24])), " (IA_PD-prefix ?)");
        assert_eq!(options(&opt(41, b"EST5EDT")), " (POSIX-timezone EST5EDT)");
        assert_eq!(options(&opt(42, b"EST\0zz")), " (POSIX-tz-database EST)");
        assert_eq!(options(&opt(112, b"a.b")), " (MUD-URL ?)");
        assert_eq!(options(&opt(64, &[1, b'a'])), " (AFTR-Name ?)");
        assert_eq!(options(&opt(64, &[5, b'a', b'b'])), " (AFTR-Name  ?)");
        assert_eq!(
            options(&opt(64, &[4, b'a', b'f', b't', b'r', 2, b'e', b'x', 0])),
            " (AFTR-Name aftr.ex)"
        );
        assert_eq!(
            options(&opt(15, &[0, 2, b'a', b'b', 0, 1, b'c'])),
            " (user-class ab,c)"
        );
        assert_eq!(options(&opt(15, &[0, 9, b'a'])), " (user-class  ?)");
        assert_eq!(options(&opt(136, &[0, 1, b'a', 7])), " (SZTP-redirect a ?)");
    }

    #[test]
    fn authentication() {
        const RD: [u8; 8] = [0, 1, 0, 2, 0, 3, 0, 4];
        let digest: Vec<u8> = (1..=16).collect();
        let delayed = [&[2, 1, 0][..], &RD, &[0xaa, 0, 0, 0, 5], &digest].concat();
        assert_eq!(
            options(&opt(11, &delayed)),
            " (authentication proto: delayed, alg: HMAC-MD5, RDM: mono, \
             RD: 0001 0002 0003 0004, realm: aa, key ID: 00000005, \
             HMAC-MD5: 01020304 05060708 090a0b0c 0d0e0f10)"
        );
        // Without a realm, and without any information.
        assert!(
            options(&opt(11, &[&delayed[..11], &delayed[12..]].concat()))
                .contains("0004, key ID: 00000005,")
        );
        assert_eq!(
            options(&opt(11, &delayed[..11])),
            " (authentication proto: delayed, alg: HMAC-MD5, RDM: mono, \
             RD: 0001 0002 0003 0004)"
        );
        assert!(options(&opt(11, &delayed[..16])).ends_with("0004 ??)"));
        let reconfig = [&[3, 9, 7][..], &RD, &[2], &digest].concat();
        assert_eq!(
            options(&opt(11, &reconfig)),
            " (authentication proto: reconfigure, alg: 9, RDM: 7, \
             RD: 0001 0002 0003 0004 type: HMAC-MD5 value: \
             01020304 05060708 090a0b0c 0d0e0f10)"
        );
        let mut key = reconfig.clone();
        key[11] = 1;
        assert!(options(&opt(11, &key)).contains("0004 reconfig-key value: 01020304"));
        key[11] = 9;
        assert!(options(&opt(11, &key)).contains("0004 type: ?? value: 01020304"));
        assert!(options(&opt(11, &reconfig[..20])).ends_with("0004 ??)"));
        let mut other = delayed.clone();
        other[0] = 5;
        assert!(options(&opt(11, &other)).starts_with(" (authentication proto: 5,"));
        assert!(options(&opt(11, &other)).ends_with("0004 ??)"));
        assert_eq!(options(&opt(11, &delayed[..10])), " (authentication ?)");
    }

    #[test]
    fn leasequery() {
        let clt = opt(46, &[0, 0, 0, 7]);
        let query = [&[1][..], &ADDR, &clt].concat();
        assert_eq!(
            options(&opt(44, &query)),
            " (Lease-query by-address 2001:db8::1 (Clt-time 7))"
        );
        assert_eq!(
            options(&opt(44, &[&[2][..], &ADDR].concat())),
            " (Lease-query by-clientID 2001:db8::1)"
        );
        assert_eq!(
            options(&opt(44, &[&[9][..], &ADDR].concat())),
            " (Lease-query type_9 2001:db8::1)"
        );
        assert_eq!(options(&opt(44, &ADDR)), " (Lease-query ?)");
        assert_eq!(options(&opt(45, &clt)), " (LQ-client-data (Clt-time 7))");
        assert_eq!(options(&opt(45, &[])), " (LQ-client-data)");
        assert_eq!(
            options(&opt(47, &[&ADDR[..], &[0xde, 0xad]].concat())),
            " (LQ-relay-data 2001:db8::1 dead...)"
        );
        assert_eq!(options(&opt(47, &ADDR[..15])), " (LQ-relay-data ?)");
    }

    #[test]
    fn ntp_server() {
        let sub = |code: u16, value: &[u8]| opt(code, value);
        let both = [sub(1, &ADDR), sub(9, &[1])].concat();
        assert_eq!(
            options(&opt(56, &both)),
            " (NTP-server subopt:1 2001:db8::1 subopt:9 ?)"
        );
        assert_eq!(options(&opt(56, &sub(2, &[1]))), " (NTP-server subopt:2 ?)");
        // A suboption whose header ends the option is left out.
        let tail = [sub(1, &ADDR), vec![0, 1, 0]].concat();
        assert_eq!(
            options(&opt(56, &tail)),
            " (NTP-server subopt:1 2001:db8::1)"
        );
        // A suboption past the option ends the list of options.
        let long = [opt(56, &[0, 1, 0, 20, 0, 0, 0, 0]), opt(14, &[])].concat();
        assert_eq!(options(&long), " (NTP-server [|dhcp6]");
        assert_eq!(options(&opt(56, &[0, 1, 0])), " (NTP-server ?)");
    }

    #[test]
    fn relay_messages() {
        let inner = solicit(&opt(14, &[]));
        let relay = [&[12, 0][..], &ADDR, &ADDR, &opt(9, &inner)].concat();
        assert_eq!(
            print(&relay),
            "dhcp6 relay-fwd (linkaddr=2001:db8::1 peeraddr=2001:db8::1 \
             (relay-message (dhcp6 solicit (xid=1 (rapid-commit))))"
        );
        // The nested message ends with its option, so a name that runs
        // past it is cut although more data follows.
        let cut = solicit(&opt(24, &[3, b'a', b'b']));
        let relay = [&[12, 0][..], &ADDR, &ADDR, &opt(9, &cut), &[b'c', 0]].concat();
        assert_eq!(
            print(&relay),
            "dhcp6 relay-fwd (linkaddr=2001:db8::1 peeraddr=2001:db8::1 \
             (relay-message (dhcp6 solicit (xid=1 (DNS-search-list ab [|dhcp6])) [|dhcp6])"
        );
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let delayed: Vec<u8> = [&[2, 1, 0][..], &[0; 8], &[0xaa], &[1; 20]].concat();
        let body = [
            opt(1, &[0, 1, 0, 1, 0, 0, 0, 0, 1, 2]),
            opt(
                3,
                &[
                    &[0; 12][..],
                    &opt(5, &[&ADDR[..], &[0; 8], &opt(13, &[0, 1])].concat()),
                ]
                .concat(),
            ),
            opt(6, &[0, 1, 0, 2]),
            opt(11, &delayed),
            opt(24, &[3, b'a', b'b', b'c', 0, 0xc0, 0]),
            opt(26, &[&[0; 8][..], &[64], &ADDR, &opt(14, &[])].concat()),
            opt(
                44,
                &[&[1][..], &ADDR, &opt(45, &opt(46, &[0, 0, 0, 1]))].concat(),
            ),
            opt(
                56,
                &[
                    0, 3, 0, 4, 2, b'n', b's', 0, 0, 1, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 1,
                ],
            ),
            opt(64, &[1, b'a', 2, b'b', b'c', 0]),
            opt(15, &[0, 1, b'a', 0, 2, b'b']),
            opt(41, b"UTC0"),
        ]
        .concat();
        let data = [&[12, 3][..], &ADDR, &ADDR, &opt(9, &solicit(&body)), &body].concat();
        for cut in 0..=data.len() {
            for vflag in 0..2 {
                for len in [0, 40, u32::MAX] {
                    print_len(&data[..cut], len, vflag);
                }
            }
            print(&data[..cut]);
        }
        for at in 0..data.len() {
            for value in [0, 1, 0x3f, 0x80, 0xff] {
                let mut data = data.clone();
                data[at] = value;
                print(&data);
            }
        }
    }
}
