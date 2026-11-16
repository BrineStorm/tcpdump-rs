// Copyright (c) 1995, 1996
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by the University of California,
// Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
// the University nor the names of its contributors may be used to endorse
// or promote products derived from this software without specific prior
// written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.

//! Protocol Independent Multicast (PIM) printer, after print-pim.c. It also
//! prints Cisco Auto-RP messages.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, tcheck_len};
use crate::in_cksum::in_cksum;
use crate::ipproto::IPPROTO_PIM;
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck, trunc_here};
use crate::print_ip::ip_print;
use crate::print_ip6::{ip6_print, nextproto6_cksum};
use crate::util_print::{nd_print_invalid, print_unknown_data, tok2str, unsigned_relts_print};

pub const PIMV1_TYPE_QUERY: u8 = 0;
pub const PIMV1_TYPE_REGISTER: u8 = 1;
pub const PIMV1_TYPE_REGISTER_STOP: u8 = 2;
pub const PIMV1_TYPE_JOIN_PRUNE: u8 = 3;
pub const PIMV1_TYPE_RP_REACHABILITY: u8 = 4;
pub const PIMV1_TYPE_ASSERT: u8 = 5;
pub const PIMV1_TYPE_GRAFT: u8 = 6;
pub const PIMV1_TYPE_GRAFT_ACK: u8 = 7;

const PIMV1_TYPE_STR: &[(u8, &str)] = &[
    (PIMV1_TYPE_QUERY, "Query"),
    (PIMV1_TYPE_REGISTER, "Register"),
    (PIMV1_TYPE_REGISTER_STOP, "Register-Stop"),
    (PIMV1_TYPE_JOIN_PRUNE, "Join/Prune"),
    (PIMV1_TYPE_RP_REACHABILITY, "RP-reachable"),
    (PIMV1_TYPE_ASSERT, "Assert"),
    (PIMV1_TYPE_GRAFT, "Graft"),
    (PIMV1_TYPE_GRAFT_ACK, "Graft-ACK"),
];

pub const PIMV2_TYPE_HELLO: u8 = 0;
pub const PIMV2_TYPE_REGISTER: u8 = 1;
pub const PIMV2_TYPE_REGISTER_STOP: u8 = 2;
pub const PIMV2_TYPE_JOIN_PRUNE: u8 = 3;
pub const PIMV2_TYPE_BOOTSTRAP: u8 = 4;
pub const PIMV2_TYPE_ASSERT: u8 = 5;
pub const PIMV2_TYPE_GRAFT: u8 = 6;
pub const PIMV2_TYPE_GRAFT_ACK: u8 = 7;
pub const PIMV2_TYPE_CANDIDATE_RP: u8 = 8;
pub const PIMV2_TYPE_PRUNE_REFRESH: u8 = 9;
pub const PIMV2_TYPE_DF_ELECTION: u8 = 10;
pub const PIMV2_TYPE_ECMP_REDIRECT: u8 = 11;

const PIMV2_TYPE_VALUES: &[(u8, &str)] = &[
    (PIMV2_TYPE_HELLO, "Hello"),
    (PIMV2_TYPE_REGISTER, "Register"),
    (PIMV2_TYPE_REGISTER_STOP, "Register Stop"),
    (PIMV2_TYPE_JOIN_PRUNE, "Join / Prune"),
    (PIMV2_TYPE_BOOTSTRAP, "Bootstrap"),
    (PIMV2_TYPE_ASSERT, "Assert"),
    (PIMV2_TYPE_GRAFT, "Graft"),
    (PIMV2_TYPE_GRAFT_ACK, "Graft Acknowledgement"),
    (PIMV2_TYPE_CANDIDATE_RP, "Candidate RP Advertisement"),
    (PIMV2_TYPE_PRUNE_REFRESH, "Prune Refresh"),
    (PIMV2_TYPE_DF_ELECTION, "DF Election"),
    (PIMV2_TYPE_ECMP_REDIRECT, "ECMP Redirect"),
];

pub const PIMV2_HELLO_OPTION_HOLDTIME: u16 = 1;
pub const PIMV2_HELLO_OPTION_LANPRUNEDELAY: u16 = 2;
pub const PIMV2_HELLO_OPTION_DR_PRIORITY_OLD: u16 = 18;
pub const PIMV2_HELLO_OPTION_DR_PRIORITY: u16 = 19;
pub const PIMV2_HELLO_OPTION_GENID: u16 = 20;
pub const PIMV2_HELLO_OPTION_REFRESH_CAP: u16 = 21;
pub const PIMV2_HELLO_OPTION_BIDIR_CAP: u16 = 22;
pub const PIMV2_HELLO_OPTION_ADDRESS_LIST: u16 = 24;
pub const PIMV2_HELLO_OPTION_ADDRESS_LIST_OLD: u16 = 65001;

const PIMV2_HELLO_OPTION_VALUES: &[(u16, &str)] = &[
    (PIMV2_HELLO_OPTION_HOLDTIME, "Hold Time"),
    (PIMV2_HELLO_OPTION_LANPRUNEDELAY, "LAN Prune Delay"),
    (PIMV2_HELLO_OPTION_DR_PRIORITY_OLD, "DR Priority (Old)"),
    (PIMV2_HELLO_OPTION_DR_PRIORITY, "DR Priority"),
    (PIMV2_HELLO_OPTION_GENID, "Generation ID"),
    (PIMV2_HELLO_OPTION_REFRESH_CAP, "State Refresh Capability"),
    (PIMV2_HELLO_OPTION_BIDIR_CAP, "Bi-Directional Capability"),
    (PIMV2_HELLO_OPTION_ADDRESS_LIST, "Address List"),
    (PIMV2_HELLO_OPTION_ADDRESS_LIST_OLD, "Address List (Old)"),
];

pub const PIMV2_REGISTER_FLAG_LEN: usize = 4;
pub const PIMV2_REGISTER_FLAG_BORDER: u32 = 0x80000000;
pub const PIMV2_REGISTER_FLAG_NULL: u32 = 0x40000000;

/// Looked up with tok2str, so a value with both flags prints "none".
const PIMV2_REGISTER_FLAG_VALUES: &[(u32, &str)] = &[
    (PIMV2_REGISTER_FLAG_BORDER, "Border"),
    (PIMV2_REGISTER_FLAG_NULL, "Null"),
];

pub const PIMV2_DF_ELECTION_OFFER: u8 = 1;
pub const PIMV2_DF_ELECTION_WINNER: u8 = 2;
pub const PIMV2_DF_ELECTION_BACKOFF: u8 = 3;
pub const PIMV2_DF_ELECTION_PASS: u8 = 4;

const PIMV2_DF_ELECTION_FLAG_VALUES: &[(u8, &str)] = &[
    (PIMV2_DF_ELECTION_OFFER, "Offer"),
    (PIMV2_DF_ELECTION_WINNER, "Winner"),
    (PIMV2_DF_ELECTION_BACKOFF, "Backoff"),
    (PIMV2_DF_ELECTION_PASS, "Pass"),
];

/// The offsets of struct pim.
const PIM_TYPEVER: usize = 0;
const PIM_RSV: usize = 1;
const PIM_CKSUM: usize = 2;

fn pim_ver(typever: u8) -> u8 {
    typever >> 4
}

fn pim_type(typever: u8) -> u8 {
    typever & 0x0f
}

/// The high 4 bits of the reserved byte, which RFC 5015 allocates for the
/// subtype of a DF election.
fn pim_subtype(rsv: u8) -> u8 {
    rsv >> 4
}

/// The dotted IPv4 address at `offset`.
fn ipaddr(ndo: &Netdissect, data: &[u8], offset: usize) -> Result<String, Stop> {
    Ok(get_ipaddr_string(ndo, data, offset)?)
}

/// `ND_TTEST_LEN`.
fn ttest(data: &[u8], offset: usize, len: usize) -> bool {
    tcheck_len(data, offset, len).is_ok()
}

/// print-pim.c, pimv1_join_prune_print.
fn pimv1_join_prune_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> Result<(), Goto> {
    // A single group with a single source fits on one line.
    if ttest(bp, 0, 30) && get_u8(bp, 11)? == 1 {
        let njoin = get_be_u16(bp, 20)?;
        if u32::from(njoin) + u32::from(get_be_u16(bp, 22)?) == 1 {
            nd_print!(ndo, " RPF {} ", ipaddr(ndo, bp, 0)?)?;
            let hold = get_be_u16(bp, 6)?;
            if hold != 180 {
                nd_print!(ndo, "Hold ")?;
                unsigned_relts_print(ndo, u32::from(hold))?;
            }
            nd_print!(
                ndo,
                "{} ({}/{}, {}",
                if njoin != 0 { "Join" } else { "Prune" },
                ipaddr(ndo, bp, 26)?,
                get_u8(bp, 25)? & 0x3f,
                ipaddr(ndo, bp, 12)?
            )?;
            if get_be_u32(bp, 16)? != 0xffffffff {
                nd_print!(ndo, "/{}", ipaddr(ndo, bp, 16)?)?;
            }
            let flags = get_u8(bp, 25)?;
            return Ok(nd_print!(
                ndo,
                ") {}{} {}",
                if get_u8(bp, 24)? & 0x01 != 0 {
                    "Sparse"
                } else {
                    "Dense"
                },
                if flags & 0x80 != 0 { " WC" } else { "" },
                if flags & 0x40 != 0 { "RP" } else { "SPT" }
            )?);
        }
    }

    let mut bp = bp;
    let mut len = len;
    if len < 4 {
        return Err(Goto::Trunc);
    }
    if ndo.vflag > 1 {
        nd_print!(ndo, "\n")?;
    }
    nd_print!(ndo, " Upstream Nbr: {}", ipaddr(ndo, bp, 0)?)?;
    bp = after(bp, 4);
    len -= 4;
    if len < 4 {
        return Err(Goto::Trunc);
    }
    if ndo.vflag > 1 {
        nd_print!(ndo, "\n")?;
    }
    nd_print!(ndo, " Hold time: ")?;
    unsigned_relts_print(ndo, u32::from(get_be_u16(bp, 2)?))?;
    if ndo.vflag < 2 {
        return Ok(());
    }
    bp = after(bp, 4);
    len -= 4;
    if len < 4 {
        return Err(Goto::Trunc);
    }
    let mut ngroups = get_u8(bp, 3)?;
    bp = after(bp, 4);
    len -= 4;
    while ngroups != 0 {
        if len < 4 {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, "\n\tGroup: {}", ipaddr(ndo, bp, 0)?)?;
        bp = after(bp, 4);
        len -= 4;
        if len < 4 {
            return Err(Goto::Trunc);
        }
        if get_be_u32(bp, 0)? != 0xffffffff {
            nd_print!(ndo, "/{}", ipaddr(ndo, bp, 0)?)?;
        }
        bp = after(bp, 4);
        len -= 4;
        if len < 4 {
            return Err(Goto::Trunc);
        }
        let njoin = u32::from(get_be_u16(bp, 0)?);
        let nprune = u32::from(get_be_u16(bp, 2)?);
        nd_print!(ndo, " joined: {njoin} pruned: {nprune}")?;
        bp = after(bp, 4);
        len -= 4;
        for njp in 0..njoin + nprune {
            let kind = if njp < njoin { "Join " } else { "Prune" };
            if len < 6 {
                return Err(Goto::Trunc);
            }
            let flags = get_u8(bp, 1)?;
            nd_print!(
                ndo,
                "\n\t{kind} {}{}{}{}/{}",
                if get_u8(bp, 0)? & 0x01 != 0 {
                    "Sparse "
                } else {
                    "Dense "
                },
                if flags & 0x80 != 0 { "WC " } else { "" },
                if flags & 0x40 != 0 { "RP " } else { "SPT " },
                ipaddr(ndo, bp, 2)?,
                flags & 0x3f
            )?;
            bp = after(bp, 6);
            len -= 6;
        }
        ngroups -= 1;
    }
    Ok(())
}

/// Prints a PIMv1 message, which comes inside IGMP. print-pim.c,
/// pimv1_print.
pub fn pimv1_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "pimv1";
    trunc_here(ndo, |ndo| {
        let kind = get_u8(bp, 1)?;
        match tok2str(PIMV1_TYPE_STR, kind) {
            Some(name) => nd_print!(ndo, " {name}")?,
            None => nd_print!(ndo, " [type {kind}]")?,
        }
        match kind {
            PIMV1_TYPE_QUERY => {
                if ttest(bp, 8, 1) {
                    match get_u8(bp, 8)? >> 4 {
                        0 => nd_print!(ndo, " Dense-mode")?,
                        1 => nd_print!(ndo, " Sparse-mode")?,
                        2 => nd_print!(ndo, " Sparse-Dense-mode")?,
                        mode => nd_print!(ndo, " mode-{mode}")?,
                    }
                }
                if ndo.vflag != 0 {
                    nd_print!(ndo, " (Hold-time ")?;
                    unsigned_relts_print(ndo, u32::from(get_be_u16(bp, 10)?))?;
                    nd_print!(ndo, ")")?;
                }
            }
            PIMV1_TYPE_REGISTER => {
                // The IP header of the registered packet.
                tcheck(bp, 8, 20)?;
                nd_print!(
                    ndo,
                    " for {} > {}",
                    ipaddr(ndo, bp, 20)?,
                    ipaddr(ndo, bp, 24)?
                )?;
            }
            PIMV1_TYPE_REGISTER_STOP => {
                nd_print!(
                    ndo,
                    " for {} > {}",
                    ipaddr(ndo, bp, 8)?,
                    ipaddr(ndo, bp, 12)?
                )?;
            }
            PIMV1_TYPE_RP_REACHABILITY => {
                if ndo.vflag != 0 {
                    nd_print!(ndo, " group {}", ipaddr(ndo, bp, 8)?)?;
                    if get_be_u32(bp, 12)? != 0xffffffff {
                        nd_print!(ndo, "/{}", ipaddr(ndo, bp, 12)?)?;
                    }
                    nd_print!(ndo, " RP {} hold ", ipaddr(ndo, bp, 16)?)?;
                    unsigned_relts_print(ndo, u32::from(get_be_u16(bp, 22)?))?;
                }
            }
            PIMV1_TYPE_ASSERT => {
                nd_print!(
                    ndo,
                    " for {} > {}",
                    ipaddr(ndo, bp, 16)?,
                    ipaddr(ndo, bp, 8)?
                )?;
                if get_be_u32(bp, 12)? != 0xffffffff {
                    nd_print!(ndo, "/{}", ipaddr(ndo, bp, 12)?)?;
                }
                nd_print!(
                    ndo,
                    " {} pref {} metric {}",
                    if get_u8(bp, 20)? & 0x80 != 0 {
                        "RP-tree"
                    } else {
                        "SPT"
                    },
                    get_be_u32(bp, 20)? & 0x7fffffff,
                    get_be_u32(bp, 24)?
                )?;
            }
            PIMV1_TYPE_JOIN_PRUNE | PIMV1_TYPE_GRAFT | PIMV1_TYPE_GRAFT_ACK if ndo.vflag != 0 => {
                if len < 8 {
                    return Err(Goto::Trunc);
                }
                // The join and prune list ends with its own label `trunc`
                // and returns here.
                trunc_here(ndo, |ndo| {
                    pimv1_join_prune_print(ndo, after(bp, 8), len - 8)
                })?;
            }
            _ => {}
        }
        let version = get_u8(bp, 4)? >> 4;
        if version != 1 {
            nd_print!(ndo, " [v{version}]")?;
        }
        Ok(())
    })
}

/// Prints a Cisco Auto-RP message. print-pim.c, cisco_autorp_print.
pub fn cisco_autorp_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "cisco_autorp";
    trunc_here(ndo, |ndo| {
        let mut bp = bp;
        let mut len = len;
        if len < 8 {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, " auto-rp ")?;
        match get_u8(bp, 0)? {
            0x11 => nd_print!(ndo, "candidate-advert")?,
            0x12 => nd_print!(ndo, "mapping")?,
            kind => nd_print!(ndo, "type-0x{kind:02x}")?,
        }
        let mut numrps = get_u8(bp, 1)?;
        nd_print!(ndo, " Hold ")?;
        let hold = get_be_u16(bp, 2)?;
        if hold != 0 {
            unsigned_relts_print(ndo, u32::from(hold))?;
        } else {
            nd_print!(ndo, "FOREVER")?;
        }
        // The next 4 bytes are reserved.
        bp = after(bp, 8);
        len -= 8;

        // Each RP has its address, a byte with the PIM versions it supports
        // in the low 2 bits, the count of its entries and the entries.
        while numrps != 0 {
            if len < 4 {
                return Err(Goto::Trunc);
            }
            nd_print!(ndo, " RP {}", ipaddr(ndo, bp, 0)?)?;
            bp = after(bp, 4);
            len -= 4;
            if len < 1 {
                return Err(Goto::Trunc);
            }
            let versions = get_u8(bp, 0)?;
            match versions & 0x3 {
                0 => nd_print!(ndo, " PIMv?")?,
                1 => nd_print!(ndo, " PIMv1")?,
                2 => nd_print!(ndo, " PIMv2")?,
                _ => nd_print!(ndo, " PIMv1+2")?,
            }
            if versions & 0xfc != 0 {
                nd_print!(ndo, " [rsvd=0x{:02x}]", versions & 0xfc)?;
            }
            bp = after(bp, 1);
            len -= 1;
            if len < 1 {
                return Err(Goto::Trunc);
            }
            let mut nentries = get_u8(bp, 0)?;
            bp = after(bp, 1);
            len -= 1;
            let mut separator = ' ';
            // Each entry has a byte of flags, the mask length and the source.
            while nentries != 0 {
                if len < 6 {
                    return Err(Goto::Trunc);
                }
                let flags = get_u8(bp, 0)?;
                nd_print!(
                    ndo,
                    "{separator}{}{}/{}",
                    if flags & 1 != 0 { "!" } else { "" },
                    ipaddr(ndo, bp, 2)?,
                    get_u8(bp, 1)?
                )?;
                if flags & 0x02 != 0 {
                    nd_print!(ndo, " bidir")?;
                }
                if flags & 0xfc != 0 {
                    nd_print!(ndo, "[rsvd=0x{:02x}]", flags & 0xfc)?;
                }
                separator = ',';
                bp = after(bp, 6);
                len -= 6;
                nentries -= 1;
            }
            numrps -= 1;
        }
        Ok(())
    })
}

/// Prints a PIM message of `len` bytes after the IP header `bp2`.
/// print-pim.c, pim_print.
pub fn pim_print(ndo: &mut Netdissect, bp: &[u8], len: u32, bp2: &[u8]) -> PrintResult {
    ndo.protocol = "pim";
    let typever = get_u8(bp, PIM_TYPEVER)?;
    let version = pim_ver(typever);
    if version != 2 {
        return nd_print!(ndo, "PIMv{version}, length {len}");
    }
    let name = tok2str(PIMV2_TYPE_VALUES, pim_type(typever)).unwrap_or("Unknown Type");
    if ndo.vflag == 0 {
        return nd_print!(ndo, "PIMv{version}, {name}, length {len}");
    }
    nd_print!(ndo, "PIMv{version}, length {len}\n\t{name}")?;
    pimv2_print(ndo, bp, len, bp2)
}

/// The kinds of encoded addresses of PIMv2. print-pim.c, enum
/// pimv2_addrtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddrType {
    Unicast,
    Group,
    Source,
}

/// Prints an encoded address and returns its length, or `None` where the
/// original returns -1. Every caller treats -1 as a cut packet.
///
/// An `addr_len` of 0 means the encoding of RFC 2362 with the address family
/// in the first byte. Otherwise the address has `addr_len` bytes and no
/// family, the encoding of RFC 2117. The original also has a `silent`
/// argument, which every caller sets to 0. print-pim.c, pimv2_addr_print.
fn pimv2_addr_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    len: u32,
    at: AddrType,
    addr_len: u32,
) -> Result<Option<u32>, Stop> {
    let (v6, addr_len, hdrlen) = if addr_len == 0 {
        if len < 2 {
            return Ok(None);
        }
        let v6 = match get_u8(bp, 0)? {
            1 => false,
            2 => true,
            _ => return Ok(None),
        };
        if get_u8(bp, 1)? != 0 {
            return Ok(None);
        }
        (v6, if v6 { 16 } else { 4 }, 2)
    } else {
        match addr_len {
            4 => (false, 4, 0),
            16 => (true, 16, 0),
            _ => return Ok(None),
        }
    };
    let bp = after(bp, hdrlen as usize);
    let len = len - hdrlen;
    let addr = |ndo: &Netdissect, offset| -> Result<String, Stop> {
        Ok(if v6 {
            get_ip6addr_string(ndo, bp, offset)?
        } else {
            get_ipaddr_string(ndo, bp, offset)?
        })
    };
    if at == AddrType::Unicast {
        if len < addr_len || !ttest(bp, 0, addr_len as usize) {
            return Ok(None);
        }
        nd_print!(ndo, "{}", addr(ndo, 0)?)?;
        return Ok(Some(hdrlen + addr_len));
    }
    if len < addr_len + 2 || !ttest(bp, 0, addr_len as usize + 2) {
        return Ok(None);
    }
    nd_print!(ndo, "{}", addr(ndo, 2)?)?;
    let mask_len = u32::from(get_u8(bp, 1)?);
    if mask_len != addr_len * 8 {
        nd_print!(ndo, "/{mask_len}")?;
    }
    let flags = get_u8(bp, 0)?;
    if flags != 0 {
        if at == AddrType::Group {
            nd_print!(ndo, "(0x{flags:02x})")?;
        } else {
            nd_print!(
                ndo,
                "({}{}{}",
                if flags & 0x04 != 0 { "S" } else { "" },
                if flags & 0x02 != 0 { "W" } else { "" },
                if flags & 0x01 != 0 { "R" } else { "" }
            )?;
            if flags & 0xf8 != 0 {
                nd_print!(ndo, "+0x{:02x}", flags & 0xf8)?;
            }
            nd_print!(ndo, ")")?;
        }
    }
    Ok(Some(hdrlen + 2 + addr_len))
}

/// The result of the check of a PIMv2 checksum. print-pim.c, enum
/// checksum_status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChecksumStatus {
    Correct,
    Incorrect,
    Unverified,
}

/// Checks the checksum over `len` bytes of the message after the IP header
/// `bp2`. print-pim.c, pimv2_check_checksum.
fn pimv2_check_checksum(bp: &[u8], bp2: &[u8], len: u32) -> Result<ChecksumStatus, Stop> {
    let Ok(data) = get_bytes(bp, 0, len as usize) else {
        // Not all the data was captured.
        return Ok(ChecksumStatus::Unverified);
    };
    let cksum = match get_u8(bp2, 0)? >> 4 {
        4 => in_cksum(&[data]),
        6 => nextproto6_cksum(bp2, bp, len, len as usize, IPPROTO_PIM)?,
        _ => return Ok(ChecksumStatus::Unverified),
    };
    Ok(if cksum != 0 {
        ChecksumStatus::Incorrect
    } else {
        ChecksumStatus::Correct
    })
}

/// The position in a PIMv2 message and the bytes left of its length.
struct Cursor<'a> {
    bp: &'a [u8],
    len: u32,
    /// The length of unicast addresses of RFC 2117, or 0.
    addr_len: u32,
}

impl Cursor<'_> {
    fn skip(&mut self, n: u32) {
        self.bp = after(self.bp, n as usize);
        self.len -= n;
    }

    /// `goto trunc` when fewer than `n` bytes are left of the length.
    fn need(&self, n: u32) -> Result<(), Goto> {
        if self.len < n {
            return Err(Goto::Trunc);
        }
        Ok(())
    }

    /// Prints `label` and the encoded address that follows, and skips it.
    fn addr(&mut self, ndo: &mut Netdissect, label: &str, at: AddrType) -> Result<(), Goto> {
        nd_print!(ndo, "{label}")?;
        let advance =
            pimv2_addr_print(ndo, self.bp, self.len, at, self.addr_len)?.ok_or(Goto::Trunc)?;
        self.skip(advance);
        Ok(())
    }
}

/// print-pim.c, pimv2_print.
fn pimv2_print(ndo: &mut Netdissect, bp: &[u8], len: u32, bp2: &[u8]) -> PrintResult {
    ndo.protocol = "pimv2";
    if len < 2 {
        nd_print!(ndo, "[length {len} < 2]")?;
        return nd_print_invalid(ndo);
    }
    let typever = get_u8(bp, PIM_TYPEVER)?;
    let rsv = get_u8(bp, PIM_RSV)?;
    let addr_len = u32::from(rsv & 0x0f);
    if addr_len != 0 {
        nd_print!(ndo, ", RFC2117-encoding")?;
    }
    if len < 4 {
        nd_print!(ndo, "[length {len} < 4]")?;
        return nd_print_invalid(ndo);
    }
    let cksum = get_be_u16(bp, PIM_CKSUM)?;
    nd_print!(ndo, ", cksum 0x{cksum:04x} ")?;
    if cksum == 0 {
        nd_print!(ndo, "(unverified)")?;
    } else {
        let mut status;
        if pim_type(typever) == PIMV2_TYPE_REGISTER {
            // The checksum covers only the header of a Register message.
            // RFC 4601 says to accept one over the whole message too.
            status = pimv2_check_checksum(bp, bp2, 8)?;
            if status == ChecksumStatus::Incorrect {
                status = pimv2_check_checksum(bp, bp2, len)?;
            }
        } else {
            status = pimv2_check_checksum(bp, bp2, len)?;
        }
        match status {
            ChecksumStatus::Correct => nd_print!(ndo, "(correct)")?,
            ChecksumStatus::Incorrect => nd_print!(ndo, "(incorrect)")?,
            ChecksumStatus::Unverified => nd_print!(ndo, "(unverified)")?,
        }
    }
    let mut c = Cursor {
        bp: after(bp, 4),
        len: len - 4,
        addr_len,
    };
    trunc_here(ndo, |ndo| match pim_type(typever) {
        PIMV2_TYPE_HELLO => hello_print(ndo, &mut c),
        PIMV2_TYPE_REGISTER => register_print(ndo, &mut c),
        PIMV2_TYPE_REGISTER_STOP => {
            c.addr(ndo, " group=", AddrType::Group)?;
            c.addr(ndo, " source=", AddrType::Unicast)
        }
        kind @ (PIMV2_TYPE_JOIN_PRUNE | PIMV2_TYPE_GRAFT | PIMV2_TYPE_GRAFT_ACK) => {
            join_prune_print(ndo, &mut c, kind)
        }
        PIMV2_TYPE_BOOTSTRAP => bootstrap_print(ndo, &mut c),
        PIMV2_TYPE_ASSERT => {
            c.addr(ndo, " group=", AddrType::Group)?;
            c.addr(ndo, " src=", AddrType::Unicast)?;
            c.need(8)?;
            tcheck(c.bp, 0, 8)?;
            if get_u8(c.bp, 0)? & 0x80 != 0 {
                nd_print!(ndo, " RPT")?;
            }
            nd_print!(ndo, " pref={}", get_be_u32(c.bp, 0)? & 0x7fffffff)?;
            Ok(nd_print!(ndo, " metric={}", get_be_u32(c.bp, 4)?)?)
        }
        PIMV2_TYPE_CANDIDATE_RP => candidate_rp_print(ndo, &mut c),
        PIMV2_TYPE_PRUNE_REFRESH => {
            c.addr(ndo, " src=", AddrType::Unicast)?;
            c.addr(ndo, " grp=", AddrType::Group)?;
            c.addr(ndo, " forwarder=", AddrType::Unicast)?;
            c.need(2)?;
            nd_print!(ndo, " TUNR ")?;
            Ok(unsigned_relts_print(ndo, u32::from(get_be_u16(c.bp, 0)?))?)
        }
        PIMV2_TYPE_DF_ELECTION => df_election_print(ndo, &mut c, pim_subtype(rsv)),
        kind => Ok(nd_print!(ndo, " [type {kind}]")?),
    })
}

/// The options of a Hello message. print-pim.c, pimv2_print.
fn hello_print(ndo: &mut Netdissect, c: &mut Cursor) -> Result<(), Goto> {
    while c.len > 0 {
        c.need(4)?;
        let otype = get_be_u16(c.bp, 0)?;
        let olen = get_be_u16(c.bp, 2)?;
        nd_print!(
            ndo,
            "\n\t  {} Option ({otype}), length {olen}, Value: ",
            tok2str(PIMV2_HELLO_OPTION_VALUES, otype).unwrap_or("Unknown")
        )?;
        c.skip(4);
        let olen32 = u32::from(olen);
        c.need(olen32)?;
        tcheck(c.bp, 0, usize::from(olen))?;
        let bp = c.bp;
        // A value of a wrong length ends the message without the mark of a
        // cut packet.
        let wrong_length = |ndo: &mut Netdissect, expected: u16| -> Result<(), Goto> {
            nd_print!(ndo, "[option length {olen} != {expected}]")?;
            Ok(nd_print_invalid(ndo)?)
        };
        match otype {
            PIMV2_HELLO_OPTION_HOLDTIME => {
                if olen != 2 {
                    return wrong_length(ndo, 2);
                }
                unsigned_relts_print(ndo, u32::from(get_be_u16(bp, 0)?))?;
            }
            PIMV2_HELLO_OPTION_LANPRUNEDELAY => {
                if olen != 4 {
                    return wrong_length(ndo, 4);
                }
                let lan_delay = get_be_u16(bp, 0)?;
                let override_interval = get_be_u16(bp, 2)?;
                nd_print!(
                    ndo,
                    "\n\t    T-bit={}, LAN delay {}ms, Override interval {override_interval}ms",
                    lan_delay >> 15,
                    lan_delay & 0x7fff
                )?;
            }
            PIMV2_HELLO_OPTION_DR_PRIORITY_OLD | PIMV2_HELLO_OPTION_DR_PRIORITY => match olen {
                0 => nd_print!(ndo, "Bi-Directional Capability (Old)")?,
                4 => nd_print!(ndo, "{}", get_be_u32(bp, 0)?)?,
                _ => return wrong_length(ndo, 4),
            },
            PIMV2_HELLO_OPTION_GENID => {
                if olen != 4 {
                    return wrong_length(ndo, 4);
                }
                nd_print!(ndo, "0x{:08x}", get_be_u32(bp, 0)?)?;
            }
            PIMV2_HELLO_OPTION_REFRESH_CAP => {
                if olen != 4 {
                    return wrong_length(ndo, 4);
                }
                nd_print!(ndo, "v{}", get_u8(bp, 0)?)?;
                let interval = get_u8(bp, 1)?;
                if interval != 0 {
                    nd_print!(ndo, ", interval ")?;
                    unsigned_relts_print(ndo, u32::from(interval))?;
                }
                let reserved = get_be_u16(bp, 2)?;
                if reserved != 0 {
                    nd_print!(ndo, " ?0x{reserved:04x}?")?;
                }
            }
            PIMV2_HELLO_OPTION_BIDIR_CAP => {}
            PIMV2_HELLO_OPTION_ADDRESS_LIST_OLD | PIMV2_HELLO_OPTION_ADDRESS_LIST => {
                if ndo.vflag > 1 {
                    // The addresses may run past the option, up to the end
                    // of the message.
                    let mut ptr = bp;
                    let mut plen = c.len;
                    let mut used = 0;
                    while used < olen32 {
                        nd_print!(ndo, "\n\t    ")?;
                        let advance =
                            pimv2_addr_print(ndo, ptr, plen, AddrType::Unicast, c.addr_len)?
                                .ok_or(Goto::Trunc)?;
                        ptr = after(ptr, advance as usize);
                        plen -= advance;
                        used += advance;
                    }
                }
            }
            _ => {
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, bp, 0, "\n\t    ", olen32)?;
                }
            }
        }
        if ndo.vflag > 1 {
            print_unknown_data(ndo, bp, 0, "\n\t    ", olen32)?;
        }
        c.skip(olen32);
    }
    Ok(())
}

/// A Register message and the packet it encapsulates. print-pim.c,
/// pimv2_print.
fn register_print(ndo: &mut Netdissect, c: &mut Cursor) -> Result<(), Goto> {
    c.need(4)?;
    tcheck(c.bp, 0, PIMV2_REGISTER_FLAG_LEN)?;
    let flags = tok2str(PIMV2_REGISTER_FLAG_VALUES, get_be_u32(c.bp, 0)?).unwrap_or("none");
    nd_print!(ndo, ", Flags [ {flags} ]\n\t")?;
    c.skip(4);
    if c.len == 0 {
        return Err(Goto::Trunc);
    }
    match get_u8(c.bp, 0)? >> 4 {
        0 => nd_print!(
            ndo,
            "IP-Null-header {} > {}",
            ipaddr(ndo, c.bp, 12)?,
            ipaddr(ndo, c.bp, 16)?
        )?,
        4 => ip_print(ndo, c.bp, c.len)?,
        6 => ip6_print(ndo, c.bp, c.len)?,
        version => nd_print!(ndo, "IP ver {version}")?,
    }
    Ok(())
}

/// A Join/Prune, Graft or Graft-Ack message. print-pim.c, pimv2_print.
fn join_prune_print(ndo: &mut Netdissect, c: &mut Cursor, kind: u8) -> Result<(), Goto> {
    let is_ack = kind == PIMV2_TYPE_GRAFT_ACK;
    if !is_ack {
        c.addr(ndo, ", upstream-neighbor: ", AddrType::Unicast)?;
    }
    c.need(4)?;
    tcheck(c.bp, 0, 4)?;
    let ngroup = get_u8(c.bp, 1)?;
    let holdtime = get_be_u16(c.bp, 2)?;
    nd_print!(ndo, "\n\t  {ngroup} group(s)")?;
    if !is_ack {
        nd_print!(ndo, ", holdtime: ")?;
        if holdtime == 0xffff {
            nd_print!(ndo, "infinite")?;
        } else {
            unsigned_relts_print(ndo, u32::from(holdtime))?;
        }
    }
    c.skip(4);
    for i in 1..=u32::from(ngroup) {
        c.addr(ndo, &format!("\n\t    group #{i}: "), AddrType::Group)?;
        c.need(4)?;
        tcheck(c.bp, 0, 4)?;
        let njoin = get_be_u16(c.bp, 0)?;
        let nprune = get_be_u16(c.bp, 2)?;
        nd_print!(ndo, ", joined sources: {njoin}, pruned sources: {nprune}")?;
        c.skip(4);
        for j in 1..=u32::from(njoin) {
            c.addr(
                ndo,
                &format!("\n\t      joined source #{j}: "),
                AddrType::Source,
            )?;
        }
        for j in 1..=u32::from(nprune) {
            c.addr(
                ndo,
                &format!("\n\t      pruned source #{j}: "),
                AddrType::Source,
            )?;
        }
    }
    Ok(())
}

/// A Bootstrap message. print-pim.c, pimv2_print.
fn bootstrap_print(ndo: &mut Netdissect, c: &mut Cursor) -> Result<(), Goto> {
    // The fragment tag, the hash mask length and the BSR priority.
    c.need(2)?;
    nd_print!(ndo, " tag={:x}", get_be_u16(c.bp, 0)?)?;
    c.skip(2);
    c.need(1)?;
    nd_print!(ndo, " hashmlen={}", get_u8(c.bp, 0)?)?;
    c.need(2)?;
    // The original checks the byte after the priority.
    tcheck(c.bp, 2, 1)?;
    nd_print!(ndo, " BSRprio={}", get_u8(c.bp, 1)?)?;
    c.skip(2);

    c.addr(ndo, " BSR=", AddrType::Unicast)?;
    let mut i = 0u32;
    while c.len > 0 {
        c.addr(ndo, &format!(" (group{i}: "), AddrType::Group)?;
        // The RP count, the fragment RP count and a reserved field.
        c.need(1)?;
        nd_print!(ndo, " RPcnt={}", get_u8(c.bp, 0)?)?;
        c.need(2)?;
        let frpcnt = get_u8(c.bp, 1)?;
        nd_print!(ndo, " FRPcnt={frpcnt}")?;
        c.need(4)?;
        c.skip(4);
        let mut j = 0;
        while j < frpcnt && c.len > 0 {
            c.addr(ndo, &format!(" RP{j}="), AddrType::Unicast)?;
            c.need(2)?;
            nd_print!(ndo, ",holdtime=")?;
            unsigned_relts_print(ndo, u32::from(get_be_u16(c.bp, 0)?))?;
            c.need(3)?;
            nd_print!(ndo, ",prio={}", get_u8(c.bp, 2)?)?;
            c.need(4)?;
            c.skip(4);
            j += 1;
        }
        nd_print!(ndo, ")")?;
        i += 1;
    }
    Ok(())
}

/// A Candidate-RP-Advertisement. print-pim.c, pimv2_print.
fn candidate_rp_print(ndo: &mut Netdissect, c: &mut Cursor) -> Result<(), Goto> {
    // The prefix count, the priority and the holdtime.
    c.need(1)?;
    let pfxcnt = get_u8(c.bp, 0)?;
    nd_print!(ndo, " prefix-cnt={pfxcnt}")?;
    c.need(2)?;
    nd_print!(ndo, " prio={}", get_u8(c.bp, 1)?)?;
    c.need(4)?;
    nd_print!(ndo, " holdtime=")?;
    unsigned_relts_print(ndo, u32::from(get_be_u16(c.bp, 2)?))?;
    c.skip(4);

    c.addr(ndo, " RP=", AddrType::Unicast)?;
    let mut i = 0;
    while i < pfxcnt && c.len > 0 {
        c.addr(ndo, &format!(" Group{i}="), AddrType::Group)?;
        i += 1;
    }
    Ok(())
}

/// A DF Election message of RFC 5015. print-pim.c, pimv2_print.
fn df_election_print(ndo: &mut Netdissect, c: &mut Cursor, subtype: u8) -> Result<(), Goto> {
    let name = tok2str(PIMV2_DF_ELECTION_FLAG_VALUES, subtype).unwrap_or("Unknown");
    nd_print!(ndo, "\n\t  {name},")?;
    c.addr(ndo, " rpa=", AddrType::Unicast)?;
    nd_print!(ndo, " sender pref={}", get_be_u32(c.bp, 0)?)?;
    nd_print!(ndo, " sender metric={}", get_be_u32(c.bp, 4)?)?;
    // The original skips the 8 bytes without a check of the length, which
    // then wraps around.
    c.bp = after(c.bp, 8);
    c.len = c.len.wrapping_sub(8);
    if subtype == PIMV2_DF_ELECTION_BACKOFF || subtype == PIMV2_DF_ELECTION_PASS {
        // print-pim.c, PIMV2_DF_ELECTION_PASS_BACKOFF_STR.
        let s = if subtype == PIMV2_DF_ELECTION_BACKOFF {
            "offer"
        } else {
            "new winner"
        };
        c.addr(ndo, &format!("\n\t  {s} addr="), AddrType::Unicast)?;
        nd_print!(ndo, " {s} pref={}", get_be_u32(c.bp, 0)?)?;
        nd_print!(ndo, " {s} metric={}", get_be_u32(c.bp, 4)?)?;
        c.bp = after(c.bp, 8);
        if subtype == PIMV2_DF_ELECTION_BACKOFF {
            nd_print!(ndo, " interval {}ms", get_be_u16(c.bp, 0)?)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    /// An IPv4 header in front of the PIM message, for the checksum.
    const IPV4: [u8; 20] = [
        0x45,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        IPPROTO_PIM,
        0,
        0,
        10,
        0,
        0,
        1,
        224,
        0,
        0,
        13,
    ];

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-pim.c");
        let defines = c_defines(&source);
        let constants = rust_constants(include_str!("print_pim.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables = [
            (values(PIMV1_TYPE_STR), "pimv1_type_str"),
            (values(PIMV2_TYPE_VALUES), "pimv2_type_values"),
            (
                values(PIMV2_HELLO_OPTION_VALUES),
                "pimv2_hello_option_values",
            ),
            (
                values(PIMV2_REGISTER_FLAG_VALUES),
                "pimv2_register_flag_values",
            ),
            (
                values(PIMV2_DF_ELECTION_FLAG_VALUES),
                "pimv2_df_election_flag_values",
            ),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    /// The output of `print` with -n and `vflag`.
    fn output(vflag: u32, print: impl FnOnce(&mut Netdissect) -> PrintResult) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            if let Err(stop) = print(&mut ndo) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn len(data: &[u8]) -> u32 {
        u32::try_from(data.len()).expect("a small message")
    }

    fn autorp(data: &[u8], length: u32) -> String {
        output(0, |ndo| cisco_autorp_print(ndo, data, length))
    }

    fn pimv1(data: &[u8], vflag: u32) -> String {
        output(vflag, |ndo| pimv1_print(ndo, data, len(data)))
    }

    /// The output of pim_print for a message after `ip`.
    fn pim_after(message: &[u8], length: u32, vflag: u32, ip: &[u8]) -> String {
        output(vflag, |ndo| pim_print(ndo, message, length, ip))
    }

    /// The output of pim_print with -v for a PIMv2 message with the type,
    /// reserved byte and body, without a checksum.
    fn pimv2(kind: u8, rsv: u8, body: &[u8]) -> String {
        let mut message = vec![0x20 | kind, rsv, 0, 0];
        message.extend_from_slice(body);
        pim_after(&message, len(&message), 1, &IPV4)
    }

    /// An encoded unicast IPv4 address of RFC 2362.
    fn unicast(addr: [u8; 4]) -> Vec<u8> {
        let mut encoded = vec![1, 0];
        encoded.extend(addr);
        encoded
    }

    #[test]
    fn autorp_lists_the_rps_and_their_groups() {
        let message = [
            0x12, 1, 0x00, 0xb4, 0, 0, 0, 0, 10, 0, 0, 1, 0x03, 2, 0x00, 4, 224, 0, 0, 0, 0x03, 8,
            239, 0, 0, 0,
        ];
        assert_eq!(
            autorp(&message, len(&message)),
            " auto-rp mapping Hold 3m RP 10.0.0.1 PIMv1+2 224.0.0.0/4,!239.0.0.0/8 bidir"
        );
        let mut odd = message;
        odd[0] = 0x13;
        odd[2..4].copy_from_slice(&[0, 0]);
        odd[12] = 0x04;
        odd[20] = 0x05;
        assert_eq!(
            autorp(&odd, len(&odd)),
            " auto-rp type-0x13 Hold FOREVER RP 10.0.0.1 PIMv? [rsvd=0x04] 224.0.0.0/4,!239.0.0.0/8[rsvd=0x04]"
        );
        // The length ends inside the second entry.
        assert_eq!(
            autorp(&message, 24),
            " auto-rp mapping Hold 3m RP 10.0.0.1 PIMv1+2 224.0.0.0/4 [|cisco_autorp]"
        );
        assert_eq!(autorp(&message, 7), " [|cisco_autorp]");
        assert_eq!(
            autorp(&message[..9], 26),
            " auto-rp mapping Hold 3m [Truncated]"
        );
    }

    #[test]
    fn pimv1_messages() {
        let mut query = [0x14, 0, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0x00, 0x69];
        assert_eq!(pimv1(&query, 1), " Query Sparse-mode (Hold-time 1m45s)");
        assert_eq!(pimv1(&query, 0), " Query Sparse-mode");
        query[8] = 0x30;
        query[4] = 0x20;
        assert_eq!(pimv1(&query, 0), " Query mode-3 [v2]");
        // Without the mode byte the mode is left out.
        assert_eq!(pimv1(&query[..8], 0), " Query [v2]");

        let stop = [0x14, 2, 0, 0, 0x10, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(pimv1(&stop, 0), " Register-Stop for 1.2.3.4 > 5.6.7.8");

        let assert = [
            0x14, 5, 0, 0, 0x10, 0, 0, 0, 224, 1, 1, 1, 255, 255, 255, 255, 10, 0, 0, 2, 0x80, 0,
            0, 100, 0, 0, 0, 7,
        ];
        assert_eq!(
            pimv1(&assert, 0),
            " Assert for 10.0.0.2 > 224.1.1.1 RP-tree pref 100 metric 7"
        );

        let reachable = [
            0x14, 4, 0, 0, 0x10, 0, 0, 0, 224, 1, 1, 0, 255, 255, 255, 0, 10, 0, 0, 9, 0, 0, 0x01,
            0x0e,
        ];
        assert_eq!(
            pimv1(&reachable, 1),
            " RP-reachable group 224.1.1.0/255.255.255.0 RP 10.0.0.9 hold 4m30s"
        );
        assert_eq!(pimv1(&reachable, 0), " RP-reachable");

        // A cut IP header of a Register ends at the label `trunc`.
        let register = [0x14, 1, 0, 0, 0x10, 0, 0, 0, 0x45, 0, 0, 0];
        assert_eq!(pimv1(&register, 0), " Register [|pimv1]");
        assert_eq!(pimv1(&[0x14, 9, 0, 0, 0x10], 0), " [type 9]");
    }

    /// A PIMv1 Join/Prune message for one group with a joined and a pruned
    /// source.
    fn join_prune() -> Vec<u8> {
        let mut message = vec![0x14, 3, 0, 0, 0x10, 0, 0, 0];
        message.extend([10, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 1]);
        message.extend([224, 3, 3, 3, 255, 255, 255, 0, 0, 1, 0, 1]);
        message.extend([0x01, 0x58, 10, 1, 1, 1, 0x00, 0xa0, 10, 2, 2, 2]);
        message
    }

    #[test]
    fn pimv1_join_prune_lists() {
        let message = join_prune();
        assert_eq!(
            pimv1(&message, 2),
            " Join/Prune\n Upstream Nbr: 10.0.0.1\n Hold time: 1m\
             \n\tGroup: 224.3.3.3/255.255.255.0 joined: 1 pruned: 1\
             \n\tJoin  Sparse RP 10.1.1.1/24\n\tPrune Dense WC SPT 10.2.2.2/32"
        );
        assert_eq!(
            pimv1(&message, 1),
            " Join/Prune Upstream Nbr: 10.0.0.1 Hold time: 1m"
        );
        assert_eq!(pimv1(&message, 0), " Join/Prune");
        // The list ends at its own label `trunc`, and the version follows.
        let mut cut = message.clone();
        cut[4] = 0x20;
        let output = output(2, |ndo| pimv1_print(ndo, &cut, 40));
        assert!(output.ends_with("10.1.1.1/24 [|pimv1] [v2]"), "{output}");
        assert_eq!(
            pimv1(&message[..12], 1),
            " Join/Prune Upstream Nbr: 10.0.0.1 [|pimv1]"
        );

        // A single group with a single source fits on one line.
        let mut single = vec![0x14, 6, 0, 0, 0x10, 0, 0, 0];
        single.extend([10, 0, 0, 1, 0, 0, 0, 200, 0, 0, 0, 1]);
        single.extend([224, 2, 2, 2, 255, 255, 255, 255, 0, 1, 0, 0]);
        single.extend([0x01, 0xe0, 10, 0, 0, 5]);
        assert_eq!(
            pimv1(&single, 1),
            " Graft RPF 10.0.0.1 Hold 3m20sJoin (10.0.0.5/32, 224.2.2.2) Sparse WC RP"
        );
        single[14..16].copy_from_slice(&[0, 180]);
        single[24..28].copy_from_slice(&[255, 255, 0, 0]);
        single[28..32].copy_from_slice(&[0, 0, 0, 1]);
        single[32..34].copy_from_slice(&[0x00, 0x08]);
        assert_eq!(
            pimv1(&single, 1),
            " Graft RPF 10.0.0.1 Prune (10.0.0.5/8, 224.2.2.2/255.255.0.0) Dense SPT"
        );
    }

    #[test]
    fn pim_headers() {
        let hello = [0x20, 0, 0, 0];
        assert_eq!(pim_after(&hello, 4, 0, &IPV4), "PIMv2, Hello, length 4");
        assert_eq!(
            pim_after(&[0x2c, 0, 0, 0], 4, 0, &IPV4),
            "PIMv2, Unknown Type, length 4"
        );
        assert_eq!(pim_after(&[0x14, 0], 2, 1, &IPV4), "PIMv1, length 2");
        assert_eq!(pim_after(&[], 0, 1, &IPV4), " [Truncated]");
        assert_eq!(
            pim_after(&hello, 1, 1, &IPV4),
            "PIMv2, length 1\n\tHello[length 1 < 2] (invalid)"
        );
        assert_eq!(
            pim_after(&[0x20, 0x04, 0, 0], 3, 1, &IPV4),
            "PIMv2, length 3\n\tHello, RFC2117-encoding[length 3 < 4] (invalid)"
        );
        assert_eq!(
            pimv2(11, 0, &[]),
            "PIMv2, length 4\n\tECMP Redirect, cksum 0x0000 (unverified) [type 11]"
        );
    }

    #[test]
    fn checksums() {
        let mut assert = vec![0x25, 0, 0, 0];
        assert.extend([1, 0, 0, 32, 224, 1, 1, 1]);
        assert.extend(unicast([10, 0, 0, 2]));
        assert.extend([0, 0, 0, 1, 0, 0, 0, 2]);
        let sum = in_cksum(&[&assert]);
        assert[2..4].copy_from_slice(&sum.to_be_bytes());
        let status = |message: &[u8], length: u32, ip: &[u8]| {
            let output = pim_after(message, length, 1, ip);
            let start = output.find(" (").expect("a status");
            let end = output[start..].find(')').expect("the end") + start;
            output[start + 2..end].to_string()
        };
        assert_eq!(status(&assert, len(&assert), &IPV4), "correct");
        assert[4] = 2;
        assert_eq!(status(&assert, len(&assert), &IPV4), "incorrect");
        // A message that was not captured whole and an IP header of another
        // version cannot be checked.
        assert_eq!(status(&assert[..10], len(&assert), &IPV4), "unverified");
        assert_eq!(status(&assert, len(&assert), &[0x50]), "unverified");

        // The checksum of a Register covers its header or the whole message.
        let mut register = vec![0x21, 0, 0, 0, 0, 0, 0, 0, 0x50];
        let sum = in_cksum(&[&register[..8]]);
        register[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(status(&register, len(&register), &IPV4), "correct");
        register[2..4].copy_from_slice(&[0, 0]);
        let sum = in_cksum(&[&register]);
        register[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(status(&register, len(&register), &IPV4), "correct");
        register[8] = 0x60;
        assert_eq!(status(&register, len(&register), &IPV4), "incorrect");
    }

    #[test]
    fn hello_options() {
        let mut body = vec![0, 2, 0, 4, 0x81, 0xf4, 0x0a, 0x28];
        body.extend([0, 21, 0, 4, 1, 60, 0, 5]);
        body.extend([0, 18, 0, 0]);
        body.extend([0, 19, 0, 4, 0, 0, 0, 9]);
        body.extend([0, 20, 0, 4, 0xde, 0xad, 0xbe, 0xef]);
        body.extend([0, 22, 0, 0]);
        body.extend([0, 99, 0, 2, 0xab, 0xcd]);
        assert_eq!(
            pimv2(0, 0, &body),
            "PIMv2, length 50\n\tHello, cksum 0x0000 (unverified)\
             \n\t  LAN Prune Delay Option (2), length 4, Value: \
             \n\t    T-bit=1, LAN delay 500ms, Override interval 2600ms\
             \n\t  State Refresh Capability Option (21), length 4, Value: v1, interval 1m ?0x0005?\
             \n\t  DR Priority (Old) Option (18), length 0, Value: Bi-Directional Capability (Old)\
             \n\t  DR Priority Option (19), length 4, Value: 9\
             \n\t  Generation ID Option (20), length 4, Value: 0xdeadbeef\
             \n\t  Bi-Directional Capability Option (22), length 0, Value: \
             \n\t  Unknown Option (99), length 2, Value: \n\t    0x0000:  abcd"
        );
        // A value of a wrong length ends the message.
        let wrong = [0, 1, 0, 3, 0, 0, 0, 0, 1, 0, 2, 0, 0];
        assert_eq!(
            pimv2(0, 0, &wrong),
            "PIMv2, length 17\n\tHello, cksum 0x0000 (unverified)\
             \n\t  Hold Time Option (1), length 3, Value: [option length 3 != 2] (invalid)"
        );
        assert!(pimv2(0, 0, &[0, 1, 0, 2, 0]).ends_with("Value:  [|pimv2]"));
        assert!(pimv2(0, 0, &[0, 1, 0]).ends_with("(unverified) [|pimv2]"));
    }

    #[test]
    fn hello_address_lists_print_from_vv_on() {
        let mut message = vec![0x20, 0, 0, 0, 0, 24, 0, 6];
        message.extend(unicast([10, 0, 0, 1]));
        let output = pim_after(&message, len(&message), 2, &IPV4);
        assert!(
            output.ends_with(
                "Address List Option (24), length 6, Value: \n\t    10.0.0.1\n\t    0x0000:  0100 0a00 0001"
            ),
            "{output}"
        );
        let output = pim_after(&message, len(&message), 1, &IPV4);
        assert!(output.ends_with("length 6, Value: "), "{output}");
        // An address that does not fit marks a cut.
        message[7] = 4;
        message.truncate(12);
        let output = pim_after(&message, len(&message), 2, &IPV4);
        assert!(output.ends_with("Value: \n\t     [|pimv2]"), "{output}");
    }

    #[test]
    fn register_messages() {
        let mut body = vec![0xc0, 0, 0, 0, 0x00];
        body.extend([0; 11]);
        body.extend([1, 1, 1, 1, 2, 2, 2, 2]);
        assert_eq!(
            pimv2(1, 0, &body),
            "PIMv2, length 28\n\tRegister, cksum 0x0000 (unverified), Flags [ none ]\
             \n\tIP-Null-header 1.1.1.1 > 2.2.2.2"
        );
        body[0] = 0x40;
        body[4] = 0x50;
        assert!(pimv2(1, 0, &body).ends_with(", Flags [ Null ]\n\tIP ver 5"));
        assert!(pimv2(1, 0, &body[..4]).ends_with(", Flags [ Null ]\n\t [|pimv2]"));
        assert!(pimv2(1, 0, &body[..3]).ends_with("(unverified) [|pimv2]"));
    }

    #[test]
    fn join_prune_and_graft_ack() {
        let mut body = unicast([10, 0, 0, 1]);
        body.extend([0, 1, 0xff, 0xff]);
        body.extend([1, 0, 0, 32, 232, 1, 1, 1]);
        body.extend([0, 1, 0, 1]);
        body.extend([1, 0, 0x0f, 32, 10, 9, 9, 9]);
        body.extend([1, 0, 0x04, 24, 10, 8, 8, 0]);
        assert_eq!(
            pimv2(3, 0, &body),
            "PIMv2, length 42\n\tJoin / Prune, cksum 0x0000 (unverified)\
             , upstream-neighbor: 10.0.0.1\n\t  1 group(s), holdtime: infinite\
             \n\t    group #1: 232.1.1.1, joined sources: 1, pruned sources: 1\
             \n\t      joined source #1: 10.9.9.9(SWR+0x08)\
             \n\t      pruned source #1: 10.8.8.0/24(S)"
        );
        assert_eq!(
            pimv2(7, 0, &body[6..]),
            "PIMv2, length 36\n\tGraft Acknowledgement, cksum 0x0000 (unverified)\
             \n\t  1 group(s)\
             \n\t    group #1: 232.1.1.1, joined sources: 1, pruned sources: 1\
             \n\t      joined source #1: 10.9.9.9(SWR+0x08)\
             \n\t      pruned source #1: 10.8.8.0/24(S)"
        );
        body[8..10].copy_from_slice(&[0, 90]);
        assert!(pimv2(6, 0, &body[..30]).contains("holdtime: 1m30s"));
        assert!(pimv2(6, 0, &body[..30]).ends_with("pruned source #1:  [|pimv2]"));
    }

    #[test]
    fn bootstrap_messages() {
        let mut body = vec![0x12, 0x34, 30, 100];
        body.extend(unicast([10, 0, 0, 1]));
        body.extend([1, 0, 0, 4, 224, 0, 0, 0]);
        body.extend([2, 1, 0, 0]);
        body.extend(unicast([10, 0, 0, 2]));
        body.extend([0, 150, 7, 0]);
        assert_eq!(
            pimv2(4, 0, &body),
            "PIMv2, length 36\n\tBootstrap, cksum 0x0000 (unverified) tag=1234 hashmlen=30 \
             BSRprio=100 BSR=10.0.0.1 (group0: 224.0.0.0/4 RPcnt=2 FRPcnt=1 \
             RP0=10.0.0.2,holdtime=2m30s,prio=7)"
        );
        assert!(pimv2(4, 0, &body[..31]).ends_with(",holdtime=2m30s,prio=7 [|pimv2]"));
        // The original checks the byte after the BSR priority.
        assert!(pimv2(4, 0, &body[..4]).ends_with(" hashmlen=30 [|pimv2]"));
    }

    #[test]
    fn other_v2_messages() {
        let mut body = vec![1, 0, 0, 32, 224, 1, 1, 1];
        body.extend(unicast([10, 0, 0, 2]));
        body.extend([0x80, 0, 0, 100, 0, 0, 0, 7]);
        assert!(
            pimv2(5, 0, &body).ends_with(" group=224.1.1.1 src=10.0.0.2 RPT pref=100 metric=7")
        );
        assert!(pimv2(5, 0, &body[..21]).ends_with(" src=10.0.0.2 [|pimv2]"));

        let mut body = vec![2, 7, 0, 150];
        body.extend(unicast([10, 0, 0, 1]));
        body.extend([1, 0, 1, 4, 224, 0, 0, 0]);
        body.extend([
            2, 0, 0, 8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert!(pimv2(8, 0, &body).ends_with(
            " prefix-cnt=2 prio=7 holdtime=2m30s RP=10.0.0.1 Group0=224.0.0.0/4(0x01) Group1=ff00::/8"
        ));

        let mut body = unicast([10, 0, 0, 1]);
        body.extend([1, 0, 0, 32, 224, 1, 1, 1]);
        body.extend(unicast([10, 0, 0, 3]));
        body.extend([0, 120]);
        assert!(
            pimv2(9, 0, &body).ends_with(" src=10.0.0.1 grp=224.1.1.1 forwarder=10.0.0.3 TUNR 2m")
        );
    }

    #[test]
    fn rfc2117_addresses_have_no_family() {
        let body = [0, 24, 224, 5, 5, 0, 10, 0, 0, 7];
        assert!(pimv2(2, 0x04, &body).ends_with(
            ", RFC2117-encoding, cksum 0x0000 (unverified) group=224.5.5.0/24 source=10.0.0.7"
        ));
        // A length of 3 bytes fits no address family.
        assert!(pimv2(2, 0x03, &body).ends_with(" group= [|pimv2]"));
    }

    #[test]
    fn df_elections() {
        let mut body = unicast([10, 0, 0, 1]);
        body.extend([0, 0, 0, 100, 0, 0, 0, 20]);
        body.extend(unicast([10, 0, 0, 2]));
        body.extend([0, 0, 0, 5, 0, 0, 0, 6, 0x03, 0xe8]);
        assert_eq!(
            pimv2(10, 0x30, &body),
            "PIMv2, length 34\n\tDF Election, cksum 0x0000 (unverified)\
             \n\t  Backoff, rpa=10.0.0.1 sender pref=100 sender metric=20\
             \n\t  offer addr=10.0.0.2 offer pref=5 offer metric=6 interval 1000ms"
        );
        assert!(pimv2(10, 0x40, &body).ends_with(
            "\n\t  Pass, rpa=10.0.0.1 sender pref=100 sender metric=20\
             \n\t  new winner addr=10.0.0.2 new winner pref=5 new winner metric=6"
        ));
        assert!(
            pimv2(10, 0x00, &body)
                .ends_with("\n\t  Unknown, rpa=10.0.0.1 sender pref=100 sender metric=20")
        );
        // The original reads the preference and the metric without a check
        // of the length.
        let mut message = vec![0x2a, 0x30, 0, 0];
        message.extend_from_slice(&body);
        let output = pim_after(&message, 10, 1, &IPV4);
        assert!(
            output
                .ends_with("\n\t  offer addr=10.0.0.2 offer pref=5 offer metric=6 interval 1000ms"),
            "{output}"
        );
        assert!(pimv2(10, 0x30, &body[..10]).ends_with("sender pref=100 [Truncated]"));
    }

    #[test]
    fn hostile_messages_do_not_panic() {
        let mut filler: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(0x3b) | 1).collect();
        for kind in 0..16 {
            for rsv in [0x00, 0x04, 0x10, 0x30, 0x40, 0x0f] {
                for first in [0, 1, 2, 3, 0x45, 0x60, 0xff] {
                    filler[0] = first;
                    let mut message = vec![0x20 | kind, rsv, 0x12, 0x34];
                    message.extend_from_slice(&filler);
                    for end in [0, 1, 2, 3, 4, 5, 8, 12, 20, 30, message.len()] {
                        for length in [0, 4, 8, 20, 0xffff] {
                            for vflag in [1, 2] {
                                pim_after(&message[..end], length, vflag, &IPV4);
                                pim_after(&message[..end], length, vflag, &[0x60; 8]);
                            }
                        }
                    }
                    for vflag in [0, 1, 2] {
                        pimv1(&message, vflag);
                        output(vflag, |ndo| pimv1_print(ndo, &message, 0xffff_ffff));
                        autorp(&message, len(&message));
                        autorp(&message, 0xffff_ffff);
                    }
                }
            }
        }
    }
}
