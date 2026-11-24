// Copyright (c) 2015 Ritesh Ranjan (r.ranjan789@gmail.com)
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
// 3. The name of the author may not be used to endorse or promote products
//    derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
// INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
// ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! The Locator/Identifier Separation Protocol, RFC 6830. Only Map-Register
//! and Map-Notify messages are decoded. print-lisp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_be_u64, get_u8};
use crate::netdissect::{Goto, Netdissect, PrintResult, nd_print, tcheck, trunc_here};
use crate::print_ascii::hex_print;
use crate::util_print::{bittok2str, nd_print_invalid, tok2str};

const IPV4_AFI: u16 = 1;
const IPV6_AFI: u16 = 2;
const TYPE_INDEX: u8 = 4;
const LISP_MAP_NOTIFY_IBIT_MASK: u8 = 8;
const LISP_MAP_REGISTER_IBIT_MASK: u8 = 2;

const LISP_MAP_REGISTER: u8 = 3;
const LISP_MAP_NOTIFY: u8 = 4;

const LISP_TYPE: &[(u8, &str)] = &[
    (0, "LISP-Reserved"),
    (1, "LISP-Map-Request"),
    (2, "LISP-Map-Reply"),
    (3, "LISP-Map-Register"),
    (4, "LISP-Map-Notify"),
    (8, "LISP-Encapsulated-Control-Message"),
];

const MAP_REGISTER_HDR_FLAG: &[(u32, &str)] = &[
    (0x0800_0000, "P-Proxy-Map-Reply"),
    (0x0400_0000, "S-LISP-SEC-Capable"),
    (0x0200_0000, "I-xTR-ID-Present"),
    (0x0100_0000, "R-Build-For-RTR"),
    (0x0000_0100, "M-Want-Map-Notify"),
];

const MAP_NOTIFY_HDR_FLAG: &[(u32, &str)] = &[
    (0x0800_0000, "I-xTR-ID-Present"),
    (0x0400_0000, "R-Build-For-RTR"),
];

const AUTH_TYPE: &[(u16, &str)] = &[(0, "None"), (1, "SHA1"), (2, "SHA256")];

const LISP_EID_ACTION: &[(u8, &str)] = &[
    (0, "No-Action"),
    (1, "Natively-Forward"),
    (2, "Send-Map-Request"),
    (3, "Drop"),
];

const LISP_LOC_FLAG: &[(u16, &str)] = &[
    (0x0004, "Local-Locator"),
    (0x0002, "RLoc-Probed"),
    (0x0001, "Reachable"),
];

// The sizes of the structs of the original: lisp_map_register_hdr with the
// type, a record count, the nonce, the key ID and the length of the
// authentication data; lisp_map_register_eid with the TTL, counts, flags,
// the map version and the AFI of the prefix; lisp_map_register_loc with
// priorities, weights, flags and the AFI of the locator.
const MAP_REGISTER_HDR_LEN: u16 = 16;
const MAP_REGISTER_EID_LEN: u16 = 12;
const MAP_REGISTER_LOC_LEN: u16 = 8;

/// Prints a LISP control message. print-lisp.c, lisp_print.
pub fn lisp_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    // ND_TCHECK goes to the label, which marks the cut and returns to the
    // caller, so the dump of `-x` leaves out the link-layer header.
    trunc_here(ndo, |ndo| lisp_print_body(ndo, bp, length))
}

fn lisp_print_body(ndo: &mut Netdissect, bp: &[u8], length: u32) -> Result<(), Goto> {
    ndo.protocol = "lisp";
    tcheck(bp, 0, MAP_REGISTER_HDR_LEN.into())?;
    let type_and_flag = get_u8(bp, 0)?;
    let ty = type_and_flag >> TYPE_INDEX;
    lisp_hdr_flag(ndo, bp, ty)?;
    if ty != LISP_MAP_REGISTER && ty != LISP_MAP_NOTIFY {
        return Ok(());
    }
    let xtr_present = if ty == LISP_MAP_REGISTER {
        type_and_flag & LISP_MAP_REGISTER_IBIT_MASK
    } else {
        type_and_flag & LISP_MAP_NOTIFY_IBIT_MASK
    } != 0;

    let auth_data_len = get_be_u16(bp, 14)?;
    // The offset is a uint16_t in the original and wraps around.
    let mut offset = MAP_REGISTER_HDR_LEN;
    let mut record_count = get_u8(bp, 3)?;

    if ndo.vflag != 0 {
        let key_id = get_be_u16(bp, 12)?;
        nd_print!(ndo, "\n    {record_count} record(s), ")?;
        let auth = tok2str(AUTH_TYPE, key_id).unwrap_or("unknown-type");
        nd_print!(ndo, "Authentication {auth},")?;
        hex_print(
            ndo,
            "\n    Authentication-Data: ",
            after(bp, offset.into()),
            auth_data_len.into(),
        )?;
    } else {
        nd_print!(ndo, " {record_count} record(s),")?;
    }
    offset = offset.wrapping_add(auth_data_len);

    if record_count == 0 {
        return Ok(nd_print_invalid(ndo)?);
    }

    while length > u32::from(offset) && record_count != 0 {
        record_count -= 1;
        let eid = after(bp, offset.into());
        tcheck(eid, 0, MAP_REGISTER_EID_LEN.into())?;
        nd_print!(ndo, "\n")?;
        offset = offset.wrapping_add(MAP_REGISTER_EID_LEN);
        let mask_len = get_u8(eid, 5)?;
        let eid_afi = get_be_u16(eid, 10)?;
        let mut loc_count = get_u8(eid, 4)?;

        if ndo.vflag != 0 {
            let ttl = get_be_u32(eid, 0)?;
            nd_print!(ndo, "      Record TTL {ttl},")?;
            action_flag(ndo, get_u8(eid, 6)?)?;
            let map_version = get_be_u16(eid, 8)? & 0x0fff;
            nd_print!(ndo, " Map Version: {map_version},")?;
        }

        match eid_afi {
            IPV4_AFI => {
                let addr = get_ipaddr_string(ndo, bp, offset.into())?;
                nd_print!(ndo, " EID {addr}/{mask_len},")?;
                offset = offset.wrapping_add(4);
            }
            IPV6_AFI => {
                let addr = get_ip6addr_string(ndo, bp, offset.into())?;
                nd_print!(ndo, " EID {addr}/{mask_len},")?;
                offset = offset.wrapping_add(16);
            }
            // No support for LCAF, like in the original.
            _ => return Ok(()),
        }

        nd_print!(ndo, " {loc_count} locator(s)")?;

        while loc_count != 0 {
            loc_count -= 1;
            let loc = after(bp, offset.into());
            tcheck(loc, 0, MAP_REGISTER_LOC_LEN.into())?;
            offset = offset.wrapping_add(MAP_REGISTER_LOC_LEN);
            let loc_afi = get_be_u16(loc, 6)?;

            if ndo.vflag != 0 {
                nd_print!(ndo, "\n       ")?;
            }

            // The address follows the locator header. The original checks
            // it at the offset, which is the same place.
            let addr_at = usize::from(MAP_REGISTER_LOC_LEN);
            match loc_afi {
                IPV4_AFI => {
                    tcheck(loc, addr_at, 4)?;
                    let addr = get_ipaddr_string(ndo, loc, addr_at)?;
                    nd_print!(ndo, " LOC {addr}")?;
                    offset = offset.wrapping_add(4);
                }
                IPV6_AFI => {
                    tcheck(loc, addr_at, 16)?;
                    let addr = get_ip6addr_string(ndo, loc, addr_at)?;
                    nd_print!(ndo, " LOC {addr}")?;
                    offset = offset.wrapping_add(16);
                }
                _ => {}
            }
            if ndo.vflag != 0 {
                let (priority, weight) = (get_u8(loc, 0)?, get_u8(loc, 1)?);
                let (m_priority, m_weight) = (get_u8(loc, 2)?, get_u8(loc, 3)?);
                nd_print!(
                    ndo,
                    "\n          Priority/Weight {priority}/{weight}, \
                     Multicast Priority/Weight {m_priority}/{m_weight},"
                )?;
                let flags = bittok2str(LISP_LOC_FLAG, get_be_u16(loc, 4)?.into());
                nd_print!(ndo, " flags [{}],", flags.as_deref().unwrap_or("none"))?;
            }
        }
    }

    // The xTR-ID and the Site-ID, or else the rest of the captured data.
    let rest = after(bp, offset.into());
    if xtr_present {
        if tcheck(rest, 0, 24).is_err() {
            return Ok(nd_print_invalid(ndo)?);
        }
        hex_print(ndo, "\n    xTR-ID: ", rest, 16)?;
        let site_id = get_be_u64(rest, 16)?;
        nd_print!(ndo, "\n    SITE-ID: {site_id}")?;
    } else if !rest.is_empty() {
        let available = u32::try_from(rest.len()).unwrap_or(u32::MAX);
        hex_print(ndo, "\n    Data: ", rest, available)?;
    }
    Ok(())
}

/// Prints the type of the message, and its flags with `-v`.
/// print-lisp.c, lisp_hdr_flag.
fn lisp_hdr_flag(ndo: &mut Netdissect, bp: &[u8], ty: u8) -> PrintResult {
    match tok2str(LISP_TYPE, ty) {
        Some(name) => nd_print!(ndo, "{name},")?,
        None => nd_print!(ndo, "unknown-type-{ty},")?,
    }
    if ndo.vflag == 0 {
        return Ok(());
    }
    let table = match ty {
        LISP_MAP_REGISTER => MAP_REGISTER_HDR_FLAG,
        LISP_MAP_NOTIFY => MAP_NOTIFY_HDR_FLAG,
        _ => return Ok(()),
    };
    let flags = bittok2str(table, get_be_u32(bp, 0)?);
    nd_print!(ndo, " flags [{}],", flags.as_deref().unwrap_or("none"))
}

/// Prints the authoritative bit and the action of an EID record.
/// print-lisp.c, action_flag.
fn action_flag(ndo: &mut Netdissect, act_auth_inc_res: u8) -> PrintResult {
    if (act_auth_inc_res >> 4) & 1 != 0 {
        nd_print!(ndo, " Authoritative,")?;
    } else {
        nd_print!(ndo, " Non-Authoritative,")?;
    }
    let action = tok2str(LISP_EID_ACTION, act_auth_inc_res >> 5).unwrap_or("unknown");
    nd_print!(ndo, " {action},")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_constants, c_table, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    /// Prints `data` as a LISP message of `len` bytes with `-v` levels
    /// `vflag`, with the truncation marker that the caller of the original
    /// adds.
    fn run(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = lisp_print(&mut ndo, data, len) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        run(data, data.len() as u32, vflag)
    }

    /// A Map-Register header with `flags` in its first word, `records` EID
    /// records, key ID 1 and `auth` bytes of authentication data.
    fn header(flags: u32, records: u8, auth: &[u8]) -> Vec<u8> {
        let mut h = (flags | 0x3000_0000 | u32::from(records))
            .to_be_bytes()
            .to_vec();
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&[0, 1]);
        h.extend_from_slice(&(auth.len() as u16).to_be_bytes());
        h.extend_from_slice(auth);
        h
    }

    /// An EID record of an IPv4 prefix with `locators` locators.
    fn record(locators: u8) -> Vec<u8> {
        let mut r = vec![0, 0, 5, 0xa0, locators, 24, 0x50, 0, 0xf1, 0x23, 0, 1];
        r.extend_from_slice(&[10, 1, 2, 0]);
        r
    }

    /// A locator with an address family and its address.
    fn locator(afi: u16, addr: &[u8]) -> Vec<u8> {
        let mut l = vec![1, 100, 2, 50, 0, 0x05];
        l.extend_from_slice(&afi.to_be_bytes());
        l.extend_from_slice(addr);
        l
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-lisp.c");
        let defines = c_constants(&[&source]);
        for (name, value) in [
            ("IPv4_AFI", u64::from(IPV4_AFI)),
            ("IPv6_AFI", u64::from(IPV6_AFI)),
            ("TYPE_INDEX", u64::from(TYPE_INDEX)),
            (
                "LISP_MAP_NOTIFY_IBIT_MASK",
                u64::from(LISP_MAP_NOTIFY_IBIT_MASK),
            ),
            (
                "LISP_MAP_REGISTER_IBIT_MASK",
                u64::from(LISP_MAP_REGISTER_IBIT_MASK),
            ),
        ] {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(LISP_TYPE),
            c_table_values(&source, "lisp_type", &defines)
        );
        assert_eq!(
            values(MAP_REGISTER_HDR_FLAG),
            c_table_values(&source, "map_register_hdr_flag", &defines)
        );
        assert_eq!(
            values(MAP_NOTIFY_HDR_FLAG),
            c_table_values(&source, "map_notify_hdr_flag", &defines)
        );
        assert_eq!(
            values(LISP_EID_ACTION),
            c_table_values(&source, "lisp_eid_action", &defines)
        );
        assert_eq!(
            values(LISP_LOC_FLAG),
            c_table_values(&source, "lisp_loc_flag", &defines)
        );
        // The keys of auth_type are the members of an enum that counts
        // from 0.
        let enum_start = source.find("LISP_AUTH_NONE,").expect("enum");
        let members: Vec<&str> = source[enum_start..]
            .split('}')
            .next()
            .expect("enum")
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect();
        assert_eq!(
            members,
            ["LISP_AUTH_NONE", "LISP_AUTH_SHA1", "LISP_AUTH_SHA256"]
        );
        let auth: Vec<(u64, &str)> = c_table(&source, "auth_type")
            .into_iter()
            .map(|(key, name)| {
                let index = members.iter().position(|m| *m == key).expect("key");
                (index as u64, name)
            })
            .collect();
        assert_eq!(values(AUTH_TYPE), auth);
        // The type values come from an enum that starts at 1.
        assert!(source.contains(
            "LISP_MAP_REQUEST = 1,\n\tLISP_MAP_REPLY,\n\tLISP_MAP_REGISTER,\n\tLISP_MAP_NOTIFY,"
        ));
    }

    #[test]
    fn a_register_prints_records_and_locators() {
        let mut p = header(0x0000_0100, 1, &[0xab, 0xcd]);
        p.extend(record(2));
        p.extend(locator(1, &[20, 20, 8, 253]));
        p.extend(locator(
            2,
            &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        assert_eq!(
            print(&p, 0),
            "LISP-Map-Register, 1 record(s),\n EID 10.1.2.0/24, 2 locator(s) \
             LOC 20.20.8.253 LOC 2001:db8::1"
        );
        assert_eq!(
            print(&p, 1),
            "LISP-Map-Register, flags [M-Want-Map-Notify],\n    1 record(s), \
             Authentication SHA1,\n    Authentication-Data: 0x0000:  abcd\n      \
             Record TTL 1440, Authoritative, Send-Map-Request, Map Version: 291, \
             EID 10.1.2.0/24, 2 locator(s)\n        LOC 20.20.8.253\n          \
             Priority/Weight 1/100, Multicast Priority/Weight 2/50, \
             flags [Local-Locator, Reachable],\n        LOC 2001:db8::1\n          \
             Priority/Weight 1/100, Multicast Priority/Weight 2/50, \
             flags [Local-Locator, Reachable],"
        );
    }

    #[test]
    fn the_xtr_id_or_the_rest_follows_the_records() {
        let mut p = header(0x0200_0000, 1, &[]);
        p.extend(record(0));
        let mut xtr = p.clone();
        xtr.extend(0..16u8);
        xtr.extend(7u64.to_be_bytes());
        assert_eq!(
            print(&xtr, 0),
            "LISP-Map-Register, 1 record(s),\n EID 10.1.2.0/24, 0 locator(s)\n    \
             xTR-ID: 0x0000:  0001 0203 0405 0607 0809 0a0b 0c0d 0e0f\n    SITE-ID: 7"
        );
        // A short xTR-ID and Site-ID make the message invalid.
        assert_eq!(
            print(&xtr[..xtr.len() - 1], 0),
            "LISP-Map-Register, 1 record(s),\n EID 10.1.2.0/24, 0 locator(s) (invalid)"
        );
        // Without the I bit the rest is dumped.
        let mut data = header(0, 1, &[]);
        data.extend(record(0));
        data.extend([0xde, 0xad, 0xbe]);
        assert_eq!(
            print(&data, 0),
            "LISP-Map-Register, 1 record(s),\n EID 10.1.2.0/24, 0 locator(s)\n    \
             Data: 0x0000:  dead be"
        );
        // The I bit of a Map-Notify is another one.
        let mut notify = data.clone();
        notify[0] = 0x48;
        assert_eq!(
            print(&notify, 1).lines().next(),
            Some("LISP-Map-Notify, flags [I-xTR-ID-Present],")
        );
        assert!(print(&notify, 0).ends_with("0 locator(s) (invalid)"));
    }

    #[test]
    fn other_types_print_only_their_name() {
        let mut p = header(0, 1, &[]);
        p[0] = 0x10;
        assert_eq!(print(&p, 1), "LISP-Map-Request,");
        p[0] = 0x50;
        assert_eq!(print(&p, 0), "unknown-type-5,");
        p[0] = 0x80;
        assert_eq!(print(&p, 1), "LISP-Encapsulated-Control-Message,");
    }

    #[test]
    fn odd_records_follow_the_original() {
        // No records is invalid.
        assert_eq!(
            print(&header(0, 0, &[]), 0),
            "LISP-Map-Register, 0 record(s), (invalid)"
        );
        // An unknown key ID and an EID of another family end the message.
        let mut p = header(0, 2, &[]);
        p[13] = 9;
        let mut r = record(1);
        r[10] = 0x40;
        r[11] = 0x03;
        p.extend(r);
        assert_eq!(
            print(&p, 1),
            "LISP-Map-Register, flags [none],\n    2 record(s), \
             Authentication unknown-type,\n      Record TTL 1440, Authoritative, \
             Send-Map-Request, Map Version: 291,"
        );
        // A locator of another family has no address.
        let mut q = header(0, 1, &[]);
        q.extend(record(1));
        q.extend(locator(7, &[]));
        assert_eq!(
            print(&q, 0),
            "LISP-Map-Register, 1 record(s),\n EID 10.1.2.0/24, 1 locator(s)"
        );
        // Records stop at the length even when more are counted.
        let mut r = header(0, 3, &[]);
        r.extend(record(0));
        r.extend([1, 2]);
        assert_eq!(
            run(&r, 32, 0),
            "LISP-Map-Register, 3 record(s),\n EID 10.1.2.0/24, 0 locator(s)\n    \
             Data: 0x0000:  0102"
        );
    }

    #[test]
    fn the_offset_wraps_like_a_uint16_t() {
        // 16 bytes of header and 0xfff0 bytes of authentication data
        // bring the offset back to 0, so the header is read as a record
        // with the end of the nonce as its address family and the key ID
        // and the length of the authentication data as its EID.
        let mut p = header(0, 1, &[]);
        p[11] = 1;
        p[14] = 0xff;
        p[15] = 0xf0;
        p.extend([10, 1, 2, 0]);
        assert_eq!(
            print(&p, 0),
            "LISP-Map-Register, 1 record(s),\n EID 0.1.255.240/0, 0 locator(s)\n    \
             Data: 0x0000:  0a01 0200"
        );
    }

    #[test]
    fn cut_messages_are_truncated() {
        let mut p = header(0x0200_0000, 1, &[1, 2, 3]);
        p.extend(record(1));
        p.extend(locator(1, &[20, 20, 8, 253]));
        p.extend([0; 24]);
        let full = print(&p, 1);
        assert!(!full.contains("[|lisp]"));
        for cut in 0..p.len() {
            let text = run(&p[..cut], p.len() as u32, 1);
            assert!(
                text.ends_with(" [|lisp]") || text.ends_with(" (invalid)"),
                "{cut}: {text}"
            );
        }
        assert_eq!(run(&p[..15], 60, 0), " [|lisp]");
        assert_eq!(
            run(&p[..18], 60, 1),
            "LISP-Map-Register, flags [I-xTR-ID-Present],\n    1 record(s), \
             Authentication SHA1,\n    Authentication-Data: 0x0000:  0102 [|lisp]"
        );
        // A cut EID address comes before the text of the EID.
        assert_eq!(
            run(&p[..32], 60, 0),
            "LISP-Map-Register, 1 record(s),\n [|lisp]"
        );
    }
}
