// Copyright (c) 2007-2011 Grégoire Henry, Juliusz Chroboczek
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

//! The Babel routing protocol, RFC 6126, RFC 7298, RFC 7557 and drafts of
//! RFC 6126bis, HMAC and source-specific routing. print-babel.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8, ttest_len};
use crate::netdissect::{Netdissect, PrintResult, Stop, Truncated, nd_print};
use crate::util_print::{nd_print_invalid, nd_print_trunc, tok2str};

// TLVs.
const MESSAGE_PAD1: u8 = 0;
const MESSAGE_PADN: u8 = 1;
const MESSAGE_ACK_REQ: u8 = 2;
const MESSAGE_ACK: u8 = 3;
const MESSAGE_HELLO: u8 = 4;
const MESSAGE_IHU: u8 = 5;
const MESSAGE_ROUTER_ID: u8 = 6;
const MESSAGE_NH: u8 = 7;
const MESSAGE_UPDATE: u8 = 8;
const MESSAGE_ROUTE_REQUEST: u8 = 9;
const MESSAGE_SEQNO_REQUEST: u8 = 10;
const MESSAGE_TSPC: u8 = 11;
const MESSAGE_HMAC: u8 = 12;
const MESSAGE_UPDATE_SRC_SPECIFIC: u8 = 13;
const MESSAGE_REQUEST_SRC_SPECIFIC: u8 = 14;
const MESSAGE_MH_REQUEST_SRC_SPECIFIC: u8 = 15;
const MESSAGE_MAC: u8 = 16;
const MESSAGE_PC: u8 = 17;
const MESSAGE_CHALLENGE_REQUEST: u8 = 18;
const MESSAGE_CHALLENGE_REPLY: u8 = 19;

// Sub-TLVs.
const MESSAGE_SUB_PAD1: u8 = 0;
const MESSAGE_SUB_PADN: u8 = 1;
const MESSAGE_SUB_DIVERSITY: u8 = 2;
const MESSAGE_SUB_TIMESTAMP: u8 = 3;

/// The "mandatory" bit in the types of sub-TLVs.
const MANDATORY_MASK: u8 = 0x80;

/// The unicast flag of the Hello TLV.
const UNICAST_MASK: u16 = 0x8000;

/// Channel codes of the Diversity sub-TLV.
const DIVERSITY_STR: &[(u8, &str)] = &[(0, "reserved"), (255, "all")];

/// The first 12 bytes of `v4prefix`, the IPv4-mapped IPv6 prefix that
/// stands for IPv4 addresses.
const V4_MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// An address or prefix as network_prefix leaves it.
type Prefix = [u8; 16];

/// `v4prefix` of the original, the IPv4 prefix with no address bits.
fn v4prefix() -> Prefix {
    let mut prefix = [0; 16];
    put(&mut prefix, 0, &V4_MAPPED);
    prefix
}

/// Copies `src` into `dst` from `at`, as the memcpy calls of
/// network_prefix do. The callers keep it within the 16 bytes.
fn put(dst: &mut Prefix, at: usize, src: &[u8]) {
    for (d, s) in dst.iter_mut().skip(at).zip(src) {
        *d = *s;
    }
}

/// Where babel_print_v2_tlvs of the original returns to.
enum Fail {
    /// `goto trunc`, a failed `ND_TCHECK`.
    Trunc,
    /// `goto invalid`.
    Invalid,
    /// A failed `GET_` macro, which leaves the printer with longjmp, or an
    /// error of the output.
    Stop(Stop),
}

impl From<Stop> for Fail {
    fn from(stop: Stop) -> Self {
        Fail::Stop(stop)
    }
}

impl From<Truncated> for Fail {
    fn from(_: Truncated) -> Self {
        Fail::Stop(Stop::Truncated)
    }
}

/// Prints a Babel packet. print-babel.c, babel_print.
pub fn babel_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "babel";
    nd_print!(ndo, "babel")?;
    if !ttest_len(cp, 0, 4) {
        return nd_print_trunc(ndo);
    }
    if get_u8(cp, 0)? != 42 {
        return nd_print!(ndo, " invalid header");
    }
    let version = get_u8(cp, 1)?;
    nd_print!(ndo, " {version}")?;
    match version {
        2 => babel_print_v2(ndo, cp, length),
        _ => nd_print!(ndo, " unknown version"),
    }
}

/// The eight bytes of a router id at `offset`, in hexadecimal with colons.
/// print-babel.c, format_id.
fn format_id(data: &[u8], offset: usize) -> Result<String, Truncated> {
    let id = get_bytes(data, offset, 8)?;
    Ok(id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":"))
}

/// A prefix with its length, as IPv4 when it is IPv4-mapped.
/// print-babel.c, format_prefix.
fn format_prefix(ndo: &Netdissect, prefix: &Prefix, plen: u8) -> Result<String, Truncated> {
    if plen >= 96 && prefix.starts_with(&V4_MAPPED) {
        Ok(format!(
            "{}/{}",
            get_ipaddr_string(ndo, prefix, 12)?,
            plen - 96
        ))
    } else {
        Ok(format!("{}/{plen}", get_ip6addr_string(ndo, prefix, 0)?))
    }
}

/// An address, as IPv4 when it is IPv4-mapped. print-babel.c,
/// format_address.
fn format_address(ndo: &Netdissect, prefix: &Prefix) -> Result<String, Truncated> {
    if prefix.starts_with(&V4_MAPPED) {
        get_ipaddr_string(ndo, prefix, 12)
    } else {
        get_ip6addr_string(ndo, prefix, 0)
    }
}

/// An interval in centiseconds. print-babel.c, format_interval.
fn format_interval(i: u16) -> String {
    if i == 0 {
        return "0.0s (bogus)".into();
    }
    format!("{}.{:02}s", i / 100, i % 100)
}

/// The interval of an Update TLV. print-babel.c, format_interval_update.
fn format_interval_update(i: u16) -> String {
    if i == 0xffff {
        "infinity".into()
    } else {
        format_interval(i)
    }
}

/// A timestamp in microseconds. print-babel.c, format_timestamp.
fn format_timestamp(i: u32) -> String {
    format!("{}.{:06}s", i / 1_000_000, i % 1_000_000)
}

/// Rebuilds a prefix of the address encoding `ae` from the bytes `p`, of
/// which `len` belong to the TLV, and the `omitted` first bytes of `dp`.
/// Gives the prefix and the number of bytes taken from `p`, or `None` for
/// a bad encoding. `plen` is `None` for a whole address.
/// print-babel.c, network_prefix.
fn network_prefix(
    ae: u8,
    plen: Option<u8>,
    omitted: u8,
    p: &[u8],
    dp: Option<&Prefix>,
    len: u32,
) -> Result<Option<(Prefix, u32)>, Truncated> {
    let pb: u32 = match plen {
        Some(plen) => u32::from(plen).div_ceil(8),
        None if ae == 1 => 4,
        None => 16,
    };
    if pb > 16 {
        return Ok(None);
    }
    let omitted = u32::from(omitted);
    let mut prefix = [0; 16];
    let mut consumed = 0;
    let usz = |n: u32| n as usize;
    match ae {
        0 => {}
        1 => {
            if omitted > 4 || pb > 4 || (pb > omitted && len < pb - omitted) {
                return Ok(None);
            }
            put(&mut prefix, 0, &V4_MAPPED);
            if omitted != 0 {
                let Some(dp) = dp else { return Ok(None) };
                put(
                    &mut prefix,
                    0,
                    dp.get(..usz(12 + omitted)).unwrap_or_default(),
                );
            }
            if pb > omitted {
                consumed = pb - omitted;
                put(
                    &mut prefix,
                    usz(12 + omitted),
                    get_bytes(p, 0, usz(consumed))?,
                );
            }
        }
        2 => {
            if omitted > 16 || (pb > omitted && len < pb - omitted) {
                return Ok(None);
            }
            if omitted != 0 {
                let Some(dp) = dp else { return Ok(None) };
                put(&mut prefix, 0, dp.get(..usz(omitted)).unwrap_or_default());
            }
            if pb > omitted {
                consumed = pb - omitted;
                put(&mut prefix, usz(omitted), get_bytes(p, 0, usz(consumed))?);
            }
        }
        3 => {
            if pb > 8 && len < pb - 8 {
                return Ok(None);
            }
            put(&mut prefix, 0, &[0xfe, 0x80]);
            if pb > 8 {
                consumed = pb - 8;
                put(&mut prefix, 8, get_bytes(p, 0, usz(consumed))?);
            }
        }
        _ => return Ok(None),
    }
    Ok(Some((prefix, consumed)))
}

/// A whole address. print-babel.c, network_address.
fn network_address(ae: u8, a: &[u8], len: u32) -> Result<Option<(Prefix, u32)>, Truncated> {
    network_prefix(ae, None, 0, a, None, len)
}

/// Prints the sub-TLVs in `data` from `cp` up to `ep`, inside a TLV of the
/// type `tlv_type`. print-babel.c, subtlvs_print.
fn subtlvs_print(
    ndo: &mut Netdissect,
    data: &[u8],
    mut cp: usize,
    ep: usize,
    tlv_type: u8,
) -> PrintResult {
    while cp < ep {
        let subtype = get_u8(data, cp)?;
        cp += 1;
        if subtype == MESSAGE_SUB_PAD1 {
            nd_print!(ndo, " sub-pad1")?;
            continue;
        }
        if MANDATORY_MASK & subtype != 0 {
            nd_print!(ndo, " (M)")?;
        }
        if cp == ep {
            return nd_print_invalid(ndo);
        }
        let sublen = usize::from(get_u8(data, cp)?);
        cp += 1;
        if cp + sublen > ep {
            return nd_print_invalid(ndo);
        }
        match subtype {
            MESSAGE_SUB_PADN => nd_print!(ndo, " sub-padn")?,
            MESSAGE_SUB_DIVERSITY => {
                nd_print!(ndo, " sub-diversity")?;
                if sublen == 0 {
                    nd_print!(ndo, " empty")?;
                    continue;
                }
                let mut sep = " ";
                for channel in get_bytes(data, cp, sublen)? {
                    let name = tok2str(DIVERSITY_STR, *channel)
                        .map_or_else(|| channel.to_string(), str::to_string);
                    nd_print!(ndo, "{sep}{name}")?;
                    sep = "-";
                }
                if tlv_type != MESSAGE_UPDATE && tlv_type != MESSAGE_UPDATE_SRC_SPECIFIC {
                    nd_print!(ndo, " (bogus)")?;
                }
            }
            MESSAGE_SUB_TIMESTAMP => {
                nd_print!(ndo, " sub-timestamp")?;
                if tlv_type == MESSAGE_HELLO {
                    if sublen < 4 {
                        return nd_print_invalid(ndo);
                    }
                    let t1 = get_be_u32(data, cp)?;
                    nd_print!(ndo, " {}", format_timestamp(t1))?;
                } else if tlv_type == MESSAGE_IHU {
                    if sublen < 8 {
                        return nd_print_invalid(ndo);
                    }
                    let t1 = get_be_u32(data, cp)?;
                    nd_print!(ndo, " {}", format_timestamp(t1))?;
                    let t2 = get_be_u32(data, cp + 4)?;
                    nd_print!(ndo, "|{}", format_timestamp(t2))?;
                } else {
                    nd_print!(ndo, " (bogus)")?;
                }
            }
            _ => nd_print!(ndo, " sub-unknown-0x{subtype:02x}")?,
        }
        cp += sublen;
    }
    Ok(())
}

/// `ICHECK` of the original, which keeps a TLV within the TLVs and the
/// packet.
fn icheck(i: u32, l: u32, tlvs_length: u32, remaining: u32) -> Result<(), Fail> {
    let end = u64::from(i) + u64::from(l);
    if end > u64::from(tlvs_length) || end > u64::from(remaining) {
        return Err(Fail::Invalid);
    }
    Ok(())
}

/// The three flags of an Update TLV.
fn update_flags(flags: u8) -> String {
    format!(
        "{}{}{}",
        if flags & 0x80 != 0 { "/prefix" } else { "" },
        if flags & 0x40 != 0 { "/id" } else { "" },
        if flags & 0x3f != 0 { "/unknown" } else { "" }
    )
}

/// Prints the TLVs in the first `tlvs_length` bytes of `cp`, with
/// `remaining` bytes left in the packet. print-babel.c,
/// babel_print_v2_tlvs.
fn babel_print_v2_tlvs(
    ndo: &mut Netdissect,
    cp: &[u8],
    tlvs_length: u32,
    remaining: u32,
) -> Result<(), Fail> {
    // The running prefixes that Update TLVs with the 0x80 flag set.
    let mut v4_prefix = v4prefix();
    let mut v6_prefix: Prefix = [0; 16];
    let vflag = ndo.vflag != 0;

    let mut i = 0;
    while i < tlvs_length {
        let message = after(cp, i as usize);

        icheck(i, 1, tlvs_length, remaining)?;
        let ty = get_u8(message, 0)?;
        if ty == MESSAGE_PAD1 {
            nd_print!(ndo, "{}", if vflag { "\n\tPad 1" } else { " pad1" })?;
            i += 1;
            continue;
        }

        icheck(i, 2, tlvs_length, remaining)?;
        if !ttest_len(message, 0, 2) {
            return Err(Fail::Trunc);
        }
        let len = u32::from(get_u8(message, 1)?);

        icheck(i, 2 + len, tlvs_length, remaining)?;
        if !ttest_len(message, 0, 2 + len as usize) {
            return Err(Fail::Trunc);
        }
        // The end of the TLV.
        let end = 2 + len as usize;

        match ty {
            MESSAGE_PADN => {
                if vflag {
                    nd_print!(ndo, "\n\tPad {}", len + 2)?;
                } else {
                    nd_print!(ndo, " padN")?;
                }
            }
            MESSAGE_ACK_REQ => {
                if !vflag {
                    nd_print!(ndo, " ack-req")?;
                } else {
                    nd_print!(ndo, "\n\tAcknowledgment Request ")?;
                    if len < 6 {
                        return Err(Fail::Invalid);
                    }
                    let nonce = get_be_u16(message, 4)?;
                    let interval = get_be_u16(message, 6)?;
                    nd_print!(ndo, "{nonce:04x} {}", format_interval(interval))?;
                }
            }
            MESSAGE_ACK => {
                if !vflag {
                    nd_print!(ndo, " ack")?;
                } else {
                    nd_print!(ndo, "\n\tAcknowledgment ")?;
                    if len < 2 {
                        return Err(Fail::Invalid);
                    }
                    let nonce = get_be_u16(message, 2)?;
                    nd_print!(ndo, "{nonce:04x}")?;
                }
            }
            MESSAGE_HELLO => {
                if !vflag {
                    nd_print!(ndo, " hello")?;
                } else {
                    nd_print!(ndo, "\n\tHello ")?;
                    if len < 6 {
                        return Err(Fail::Invalid);
                    }
                    let unicast = get_be_u16(message, 2)? & UNICAST_MASK;
                    let seqno = get_be_u16(message, 4)?;
                    let interval = get_be_u16(message, 6)?;
                    if unicast != 0 {
                        nd_print!(ndo, "(Unicast) ")?;
                    }
                    nd_print!(ndo, "seqno {seqno} ")?;
                    if interval != 0 {
                        nd_print!(ndo, "interval {}", format_interval(interval))?;
                    } else {
                        nd_print!(ndo, "unscheduled")?;
                    }
                    // Extra data.
                    if len > 6 {
                        subtlvs_print(ndo, message, 8, end, ty)?;
                    }
                }
            }
            MESSAGE_IHU => {
                if !vflag {
                    nd_print!(ndo, " ihu")?;
                } else {
                    nd_print!(ndo, "\n\tIHU ")?;
                    if len < 6 {
                        return Err(Fail::Invalid);
                    }
                    let rxcost = get_be_u16(message, 4)?;
                    let interval = get_be_u16(message, 6)?;
                    let ae = get_u8(message, 2)?;
                    // A bad address marks a cut and goes on with the next
                    // TLV, like the original.
                    match network_address(ae, after(message, 8), len - 6)? {
                        None => nd_print_trunc(ndo)?,
                        Some((address, rc)) => {
                            let address = if ae == 0 {
                                "any".into()
                            } else {
                                format_address(ndo, &address)?
                            };
                            nd_print!(
                                ndo,
                                "{address} rxcost {rxcost} interval {}",
                                format_interval(interval)
                            )?;
                            // Extra data.
                            if rc < len - 6 {
                                subtlvs_print(ndo, message, 8 + rc as usize, end, ty)?;
                            }
                        }
                    }
                }
            }
            MESSAGE_ROUTER_ID => {
                if !vflag {
                    nd_print!(ndo, " router-id")?;
                } else {
                    nd_print!(ndo, "\n\tRouter Id")?;
                    if len < 10 {
                        return Err(Fail::Invalid);
                    }
                    nd_print!(ndo, " {}", format_id(message, 4)?)?;
                }
            }
            MESSAGE_NH => {
                if !vflag {
                    nd_print!(ndo, " nh")?;
                } else {
                    nd_print!(ndo, "\n\tNext Hop")?;
                    if len < 2 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let Some((nh, _)) = network_address(ae, after(message, 4), len - 2)? else {
                        return Err(Fail::Invalid);
                    };
                    let nh = if ae == 0 {
                        "invalid AE 0".into()
                    } else {
                        format_address(ndo, &nh)?
                    };
                    nd_print!(ndo, " {nh}")?;
                }
            }
            MESSAGE_UPDATE => {
                if !vflag {
                    nd_print!(ndo, " update")?;
                    if len < 10 {
                        return Err(Fail::Invalid);
                    }
                    nd_print!(ndo, "{}", update_flags(get_u8(message, 3)?))?;
                } else {
                    nd_print!(ndo, "\n\tUpdate")?;
                    if len < 10 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let flags = get_u8(message, 3)?;
                    let raw_plen = get_u8(message, 4)?;
                    let plen = raw_plen.wrapping_add(if ae == 1 { 96 } else { 0 });
                    let dp = if ae == 1 { &v4_prefix } else { &v6_prefix };
                    let omitted = get_u8(message, 5)?;
                    let Some((prefix, rc)) = network_prefix(
                        ae,
                        Some(raw_plen),
                        omitted,
                        after(message, 12),
                        Some(dp),
                        len - 10,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    let interval = get_be_u16(message, 6)?;
                    let seqno = get_be_u16(message, 8)?;
                    let metric = get_be_u16(message, 10)?;
                    let shown = if ae == 0 {
                        "any".into()
                    } else {
                        format_prefix(ndo, &prefix, plen)?
                    };
                    nd_print!(
                        ndo,
                        "{} {shown} metric {metric} seqno {seqno} interval {}",
                        update_flags(flags),
                        format_interval_update(interval)
                    )?;
                    if flags & 0x80 != 0 {
                        if ae == 1 {
                            v4_prefix = prefix;
                        } else {
                            v6_prefix = prefix;
                        }
                    }
                    // Extra data.
                    if rc < len - 10 {
                        subtlvs_print(ndo, message, 12 + rc as usize, end, ty)?;
                    }
                }
            }
            MESSAGE_ROUTE_REQUEST => {
                if !vflag {
                    nd_print!(ndo, " route-request")?;
                } else {
                    nd_print!(ndo, "\n\tRoute Request ")?;
                    if len < 2 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let raw_plen = get_u8(message, 3)?;
                    let plen = raw_plen.wrapping_add(if ae == 1 { 96 } else { 0 });
                    let Some((prefix, _)) =
                        network_prefix(ae, Some(raw_plen), 0, after(message, 4), None, len - 2)?
                    else {
                        return Err(Fail::Invalid);
                    };
                    let shown = if ae == 0 {
                        "any".into()
                    } else {
                        format_prefix(ndo, &prefix, plen)?
                    };
                    nd_print!(ndo, "for {shown}")?;
                }
            }
            MESSAGE_SEQNO_REQUEST => {
                if !vflag {
                    nd_print!(ndo, " seqno-request")?;
                } else {
                    nd_print!(ndo, "\n\tSeqno Request ")?;
                    if len < 14 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let seqno = get_be_u16(message, 4)?;
                    let raw_plen = get_u8(message, 3)?;
                    let Some((prefix, _)) =
                        network_prefix(ae, Some(raw_plen), 0, after(message, 16), None, len - 14)?
                    else {
                        return Err(Fail::Invalid);
                    };
                    let plen = raw_plen.wrapping_add(if ae == 1 { 96 } else { 0 });
                    let hops = get_u8(message, 6)?;
                    let shown = if ae == 0 {
                        "invalid AE 0".into()
                    } else {
                        format_prefix(ndo, &prefix, plen)?
                    };
                    nd_print!(
                        ndo,
                        "({hops} hops) for {shown} seqno {seqno} id {}",
                        format_id(message, 8)?
                    )?;
                }
            }
            MESSAGE_TSPC => {
                if !vflag {
                    nd_print!(ndo, " tspc")?;
                } else {
                    nd_print!(ndo, "\n\tTS/PC ")?;
                    if len < 6 {
                        return Err(Fail::Invalid);
                    }
                    nd_print!(
                        ndo,
                        "timestamp {} packetcounter {}",
                        get_be_u32(message, 4)?,
                        get_be_u16(message, 2)?
                    )?;
                }
            }
            MESSAGE_HMAC => {
                if !vflag {
                    nd_print!(ndo, " hmac")?;
                } else {
                    nd_print!(ndo, "\n\tHMAC ")?;
                    if len < 18 {
                        return Err(Fail::Invalid);
                    }
                    nd_print!(
                        ndo,
                        "key-id {} digest-{} ",
                        get_be_u16(message, 2)?,
                        len - 2
                    )?;
                    for b in get_bytes(message, 4, len as usize - 2)? {
                        nd_print!(ndo, "{b:02X}")?;
                    }
                }
            }
            MESSAGE_UPDATE_SRC_SPECIFIC => {
                if !vflag {
                    nd_print!(ndo, " ss-update")?;
                } else {
                    nd_print!(ndo, "\n\tSS-Update")?;
                    if len < 10 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let mut src_plen = get_u8(message, 3)?;
                    let mut plen = get_u8(message, 4)?;
                    let omitted = get_u8(message, 5)?;
                    let interval = get_be_u16(message, 6)?;
                    let seqno = get_be_u16(message, 8)?;
                    let metric = get_be_u16(message, 10)?;
                    let mut parsed_len = 10;
                    let dp = if ae == 1 { &v4_prefix } else { &v6_prefix };
                    let Some((prefix, rc)) = network_prefix(
                        ae,
                        Some(plen),
                        omitted,
                        after(message, 2 + parsed_len as usize),
                        Some(dp),
                        len - parsed_len,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    if ae == 1 {
                        plen = plen.wrapping_add(96);
                    }
                    parsed_len += rc;
                    let Some((src_prefix, rc)) = network_prefix(
                        ae,
                        Some(src_plen),
                        0,
                        after(message, 2 + parsed_len as usize),
                        None,
                        len - parsed_len,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    if ae == 1 {
                        src_plen = src_plen.wrapping_add(96);
                    }
                    parsed_len += rc;
                    nd_print!(ndo, " {} from", format_prefix(ndo, &prefix, plen)?)?;
                    nd_print!(
                        ndo,
                        " {} metric {metric} seqno {seqno} interval {}",
                        format_prefix(ndo, &src_prefix, src_plen)?,
                        format_interval_update(interval)
                    )?;
                    // Extra data.
                    if parsed_len < len {
                        subtlvs_print(ndo, message, 2 + parsed_len as usize, end, ty)?;
                    }
                }
            }
            MESSAGE_REQUEST_SRC_SPECIFIC => {
                if !vflag {
                    nd_print!(ndo, " ss-request")?;
                } else {
                    nd_print!(ndo, "\n\tSS-Request ")?;
                    if len < 3 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let mut plen = get_u8(message, 3)?;
                    let mut src_plen = get_u8(message, 4)?;
                    let mut parsed_len = 3;
                    let Some((prefix, rc)) = network_prefix(
                        ae,
                        Some(plen),
                        0,
                        after(message, 2 + parsed_len as usize),
                        None,
                        len - parsed_len,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    if ae == 1 {
                        plen = plen.wrapping_add(96);
                    }
                    parsed_len += rc;
                    let Some((src_prefix, _)) = network_prefix(
                        ae,
                        Some(src_plen),
                        0,
                        after(message, 2 + parsed_len as usize),
                        None,
                        len - parsed_len,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    if ae == 1 {
                        src_plen = src_plen.wrapping_add(96);
                    }
                    if ae == 0 {
                        nd_print!(ndo, "for any")?;
                    } else {
                        nd_print!(ndo, "for ({}, ", format_prefix(ndo, &prefix, plen)?)?;
                        nd_print!(ndo, "{})", format_prefix(ndo, &src_prefix, src_plen)?)?;
                    }
                }
            }
            MESSAGE_MH_REQUEST_SRC_SPECIFIC => {
                if !vflag {
                    nd_print!(ndo, " ss-mh-request")?;
                } else {
                    nd_print!(ndo, "\n\tSS-MH-Request ")?;
                    if len < 14 {
                        return Err(Fail::Invalid);
                    }
                    let ae = get_u8(message, 2)?;
                    let mut plen = get_u8(message, 3)?;
                    let seqno = get_be_u16(message, 4)?;
                    let hopc = get_u8(message, 6)?;
                    let mut src_plen = get_u8(message, 7)?;
                    let mut parsed_len = 14;
                    let Some((prefix, rc)) = network_prefix(
                        ae,
                        Some(plen),
                        0,
                        after(message, 2 + parsed_len as usize),
                        None,
                        len - parsed_len,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    if ae == 1 {
                        plen = plen.wrapping_add(96);
                    }
                    parsed_len += rc;
                    let Some((src_prefix, _)) = network_prefix(
                        ae,
                        Some(src_plen),
                        0,
                        after(message, 2 + parsed_len as usize),
                        None,
                        len - parsed_len,
                    )?
                    else {
                        return Err(Fail::Invalid);
                    };
                    if ae == 1 {
                        src_plen = src_plen.wrapping_add(96);
                    }
                    nd_print!(
                        ndo,
                        "({hopc} hops) for ({}, ",
                        format_prefix(ndo, &prefix, plen)?
                    )?;
                    nd_print!(
                        ndo,
                        "{}) seqno {seqno} id {}",
                        format_prefix(ndo, &src_prefix, src_plen)?,
                        format_id(message, 8)?
                    )?;
                }
            }
            MESSAGE_MAC => {
                if !vflag {
                    nd_print!(ndo, " mac")?;
                } else {
                    nd_print!(ndo, "\n\tMAC ")?;
                    nd_print!(ndo, "len {len}")?;
                }
            }
            MESSAGE_PC => {
                if !vflag {
                    nd_print!(ndo, " pc")?;
                } else {
                    nd_print!(ndo, "\n\tPC")?;
                    if len < 4 {
                        return Err(Fail::Invalid);
                    }
                    nd_print!(ndo, " value {}", get_be_u32(message, 2)?)?;
                    nd_print!(ndo, " index len {}", len - 4)?;
                }
            }
            MESSAGE_CHALLENGE_REQUEST | MESSAGE_CHALLENGE_REPLY => {
                if !vflag {
                    let name = if ty == MESSAGE_CHALLENGE_REQUEST {
                        " challenge_request"
                    } else {
                        " challenge_reply"
                    };
                    nd_print!(ndo, "{name}")?;
                } else {
                    let name = if ty == MESSAGE_CHALLENGE_REQUEST {
                        "\n\tChallenge Request"
                    } else {
                        "\n\tChallenge Reply"
                    };
                    nd_print!(ndo, "{name}")?;
                    if len > 192 {
                        return Err(Fail::Invalid);
                    }
                    nd_print!(ndo, " len {len}")?;
                }
            }
            _ => {
                if !vflag {
                    nd_print!(ndo, " unknown")?;
                } else {
                    nd_print!(ndo, "\n\tUnknown message type {ty}")?;
                }
            }
        }
        i += len + 2;
    }
    Ok(())
}

/// Prints a Babel packet of version 2, its body and its trailer.
/// print-babel.c, babel_print_v2.
fn babel_print_v2(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    match babel_v2_body(ndo, cp, length) {
        Ok(()) => Ok(()),
        Err(Fail::Trunc) => nd_print_trunc(ndo),
        Err(Fail::Invalid) => nd_print_invalid(ndo),
        Err(Fail::Stop(stop)) => Err(stop),
    }
}

/// babel_print_v2 up to its labels `trunc` and `invalid`.
fn babel_v2_body(ndo: &mut Netdissect, cp: &[u8], mut length: u32) -> Result<(), Fail> {
    if !ttest_len(cp, 0, 4) {
        return Err(Fail::Trunc);
    }
    if length < 4 {
        return Err(Fail::Invalid);
    }
    let bodylen = get_be_u16(cp, 2)?;
    nd_print!(ndo, " ({bodylen})")?;
    length -= 4;
    let cp = after(cp, 4);

    // The TLVs in the body.
    let bodylen = u32::from(bodylen);
    if length < bodylen {
        return Err(Fail::Invalid);
    }
    babel_print_v2_tlvs(ndo, cp, bodylen, length)?;
    length -= bodylen;
    let cp = after(cp, bodylen as usize);

    // The TLVs in the trailer.
    if length != 0 {
        nd_print!(ndo, "{}", if ndo.vflag != 0 { "\n\t----" } else { " |" })?;
        babel_print_v2_tlvs(ndo, cp, length, length)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    /// Prints `packet` with babel_print as a UDP payload of `length` bytes.
    fn print_len(packet: &[u8], length: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.vflag = vflag;
        if let Err(Stop::Truncated) = babel_print(&mut ndo, packet, length) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn print(packet: &[u8], vflag: u32) -> String {
        print_len(packet, packet.len() as u32, vflag)
    }

    /// A version 2 packet with the TLVs `body` and the trailer `trailer`.
    fn packet(body: &[u8], trailer: &[u8]) -> Vec<u8> {
        let mut p = vec![42, 2];
        p.extend_from_slice(&(body.len() as u16).to_be_bytes());
        p.extend_from_slice(body);
        p.extend_from_slice(trailer);
        p
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-babel.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_babel.rs"));
        assert_eq!(constants.len(), 26);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(DIVERSITY_STR),
            c_table_values(&source, "diversity_str", &defines)
        );
        assert!(source.contains(
            "v4prefix[16] =\n    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0 };"
        ));
    }

    #[test]
    fn formats_follow_the_original() {
        assert_eq!(format_interval(0), "0.0s (bogus)");
        assert_eq!(format_interval(2000), "20.00s");
        assert_eq!(format_interval(65535), "655.35s");
        assert_eq!(format_interval_update(0xffff), "infinity");
        assert_eq!(format_interval_update(5), "0.05s");
        assert_eq!(format_timestamp(u32::MAX), "4294.967295s");
        assert_eq!(format_timestamp(7), "0.000007s");
        assert_eq!(
            format_id(&[0, 1, 2, 3, 0xa4, 0xb5, 0xc6, 0xd7, 8], 1).unwrap(),
            "01:02:03:a4:b5:c6:d7:08"
        );
        assert!(format_id(&[0; 7], 0).is_err());
    }

    #[test]
    fn prefixes_are_rebuilt_like_the_original() {
        let dp: Prefix = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 20, 30, 40];
        // Two omitted bytes from the running prefix and one byte of data.
        let (prefix, rc) = network_prefix(1, Some(24), 2, &[7, 9], Some(&dp), 1)
            .unwrap()
            .unwrap();
        assert_eq!((&prefix[12..], rc), (&[10, 20, 7, 0][..], 1));
        // Omitted bytes need a running prefix.
        assert_eq!(network_prefix(1, Some(24), 2, &[7], None, 1), Ok(None));
        // Too long a prefix or too few bytes.
        assert_eq!(
            network_prefix(2, Some(129), 0, &[0; 17], None, 17),
            Ok(None)
        );
        assert_eq!(network_prefix(1, Some(33), 0, &[0; 5], None, 5), Ok(None));
        assert_eq!(network_prefix(1, Some(32), 0, &[0; 3], None, 3), Ok(None));
        assert_eq!(network_prefix(2, Some(64), 17, &[], Some(&dp), 0), Ok(None));
        assert_eq!(network_prefix(4, Some(0), 0, &[], None, 0), Ok(None));
        // A link-local address takes its last 8 bytes from the data.
        let (prefix, rc) = network_address(3, &[1, 2, 3, 4, 5, 6, 7, 8], 8)
            .unwrap()
            .unwrap();
        assert_eq!(
            (prefix, rc),
            ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8], 8)
        );
        assert_eq!(network_address(3, &[1; 7], 7), Ok(None));
        // An empty encoding takes nothing.
        assert_eq!(network_address(0, &[], 0), Ok(Some(([0; 16], 0))));
    }

    #[test]
    fn headers_are_checked() {
        assert_eq!(print(&[42, 2, 0], 0), "babel [|babel]");
        assert_eq!(print(&[41, 2, 0, 0], 0), "babel invalid header");
        assert_eq!(print(&[42, 1, 0, 0], 0), "babel 1 unknown version");
        // The body is longer than the packet.
        assert_eq!(print(&[42, 2, 0, 1], 0), "babel 2 (1) (invalid)");
        // The trailer is past the capture.
        assert_eq!(
            print_len(&packet(&[1, 0], &[]), 8, 0),
            "babel 2 (2) padN | [|babel]"
        );
    }

    #[test]
    fn short_names_without_v() {
        let mut body = vec![0, 1, 0];
        for ty in 2..=20 {
            body.extend_from_slice(&[ty, 0]);
        }
        // An Update needs ten bytes even without -v.
        let names = " pad1 padN ack-req ack hello ihu router-id nh update (invalid)";
        assert_eq!(
            print(&packet(&body, &[]), 0),
            format!("babel 2 (41){names}")
        );
        let mut update = vec![MESSAGE_UPDATE, 10, 0, 0xc1];
        update.resize(12, 0);
        body.drain(..17);
        let rest = " route-request seqno-request tspc hmac ss-update ss-request \
                    ss-mh-request mac pc challenge_request challenge_reply unknown";
        update.extend_from_slice(&body);
        assert_eq!(
            print(&packet(&update, &[0]), 0),
            format!("babel 2 (36) update/prefix/id/unknown{rest} | pad1")
        );
    }

    #[test]
    fn hello_ihu_and_sub_tlvs() {
        let body = [
            // Hello, unicast, seqno 8042, interval 20.00s, a timestamp.
            4, 12, 0x80, 0, 0x1f, 0x6a, 0x07, 0xd0, 3, 4, 0, 0, 0, 1,
            // IHU of an IPv4 address with two timestamps and a mandatory
            // unknown sub-TLV.
            5, 22, 1, 0, 0, 96, 0, 0, 10, 0, 0, 1, 3, 8, 0, 0x0f, 0x42, 0x40, 0, 0, 0, 2, 0x85, 0,
        ];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (38)\n\tHello (Unicast) seqno 8042 interval 20.00s sub-timestamp \
             0.000001s\n\tIHU 10.0.0.1 rxcost 96 interval 0.0s (bogus) sub-timestamp \
             1.000000s|0.000002s (M) sub-unknown-0x85"
        );
        // Sub-TLVs: a short timestamp, diversity outside an Update, a cut.
        let body = [
            4, 8, 0, 0, 0, 1, 0, 0, 3, 0, //
            4, 12, 0, 0, 0, 1, 0, 0, 0, 2, 3, 0, 0xff, 7, //
            5, 7, 0, 0, 0, 1, 0, 1, 1,
        ];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (33)\n\tHello seqno 1 unscheduled sub-timestamp (invalid)\
             \n\tHello seqno 1 unscheduled sub-pad1 sub-diversity reserved-all-7 (bogus)\
             \n\tIHU any rxcost 1 interval 0.01s (invalid)"
        );
        // A bad address of an IHU marks a cut and the next TLV follows.
        let body = [5, 6, 9, 0, 0, 1, 0, 1, 1, 0];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (10)\n\tIHU  [|babel]\n\tPad 2"
        );
    }

    #[test]
    fn updates_keep_the_running_prefix() {
        let body = [
            // Next hop fe80::1:2:3:4.
            7, 10, 3, 0, 0, 1, 0, 2, 0, 3, 0, 4, // Router id.
            6, 10, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
            // IPv4 192.168.1.0/24 with the prefix flag and a diversity.
            8, 16, 1, 0x80, 24, 0, 0x01, 0x90, 0, 5, 1, 0, 192, 168, 1, 2, 1, 3,
            // 192.168.7.0/24 that takes two bytes from the running prefix.
            8, 11, 1, 0, 24, 2, 0xff, 0xff, 0, 6, 0xff, 0xff, 7,
            // A retraction of everything.
            8, 10, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0,
        ];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (67)\n\tNext Hop fe80::1:2:3:4\n\tRouter Id 01:02:03:04:05:06:07:08\
             \n\tUpdate/prefix 192.168.1.0/24 metric 256 seqno 5 interval 4.00s \
             sub-diversity 3\n\tUpdate 192.168.7.0/24 metric 65535 seqno 6 interval \
             infinity\n\tUpdate any metric 0 seqno 7 interval 0.0s (bogus)"
        );
        // Omitted bytes past the IPv4 limit, and AE 0 of a next hop.
        let body = [8, 10, 1, 0, 24, 5, 0, 1, 0, 1, 0, 1];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (12)\n\tUpdate (invalid)"
        );
        let body = [7, 2, 0, 0];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (4)\n\tNext Hop invalid AE 0"
        );
    }

    #[test]
    fn requests() {
        let body = [
            // Route request for 2001:db8::/32 and for anything.
            9, 6, 2, 32, 0x20, 0x01, 0x0d, 0xb8, //
            9, 2, 0, 0, // Seqno request for 10.0.0.0/8, 3 hops.
            10, 15, 1, 8, 0, 9, 3, 0, 1, 2, 3, 4, 5, 6, 7, 8, 10,
            // Source-specific request for any.
            14, 3, 0, 0, 0,
        ];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (34)\n\tRoute Request for 2001:db8::/32\n\tRoute Request for any\
             \n\tSeqno Request (3 hops) for 10.0.0.0/8 seqno 9 id 01:02:03:04:05:06:07:08\
             \n\tSS-Request for any"
        );
        // A prefix length that wraps past 255 is still refused.
        let body = [9, 2, 1, 200];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (4)\n\tRoute Request  (invalid)"
        );
        let body = [10, 14, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (16)\n\tSeqno Request (2 hops) for invalid AE 0 seqno 1 id \
             00:00:00:00:00:00:00:00"
        );
    }

    #[test]
    fn source_specific_tlvs() {
        let body = [
            // SS-Update 10.1.0.0/16 from 10.2.0.0/16 with a pad sub-TLV.
            13, 15, 1, 16, 16, 0, 0, 10, 0, 1, 0, 2, 10, 1, 10, 2, 0,
            // SS-Request for (10.3.0.0/16, 10.4.0.0/16).
            14, 7, 1, 16, 16, 10, 3, 10, 4, // SS-MH-Request.
            15, 16, 1, 8, 0, 1, 2, 8, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11,
        ];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (44)\n\tSS-Update 10.1.0.0/16 from 10.2.0.0/16 metric 2 seqno 1 \
             interval 0.10s sub-pad1\n\tSS-Request for (10.3.0.0/16, 10.4.0.0/16)\
             \n\tSS-MH-Request (2 hops) for (10.0.0.0/8, 11.0.0.0/8) seqno 1 id \
             01:02:03:04:05:06:07:08"
        );
        // The source prefix runs past the TLV.
        let body = [14, 5, 1, 16, 16, 10, 3];
        assert_eq!(
            print(&packet(&body, &[]), 1),
            "babel 2 (7)\n\tSS-Request  (invalid)"
        );
    }

    #[test]
    fn security_tlvs_and_the_trailer() {
        let mut hmac = vec![12, 18, 0, 7];
        hmac.extend(0..16u8);
        let body = [
            // TS/PC, MAC, PC, challenges, unknown.
            11, 6, 0, 3, 0, 0, 1, 0, //
            16, 2, 0xaa, 0xbb, //
            17, 5, 0, 0, 0, 9, 1, //
            18, 1, 5, //
            19, 0, //
            20, 1, 0,
        ];
        assert_eq!(
            print(&packet(&body, &hmac), 1),
            "babel 2 (27)\n\tTS/PC timestamp 256 packetcounter 3\n\tMAC len 2\
             \n\tPC value 9 index len 1\n\tChallenge Request len 1\
             \n\tChallenge Reply len 0\n\tUnknown message type 20\n\t----\
             \n\tHMAC key-id 7 digest-16 000102030405060708090A0B0C0D0E0F"
        );
        // Short HMAC and PC, and a challenge longer than 192 bytes.
        assert_eq!(print(&packet(&[12, 17], &[]), 1), "babel 2 (2) (invalid)");
        let short = [12, 0];
        assert_eq!(
            print(&packet(&short, &[]), 1),
            "babel 2 (2)\n\tHMAC  (invalid)"
        );
        assert_eq!(
            print(&packet(&[17, 3, 0, 0, 0], &[]), 1),
            "babel 2 (5)\n\tPC (invalid)"
        );
        let mut long = vec![18, 193];
        long.resize(195, 0);
        assert_eq!(
            print(&packet(&long, &[]), 1),
            "babel 2 (195)\n\tChallenge Request (invalid)"
        );
    }

    #[test]
    fn damaged_tlvs() {
        // A TLV longer than the body, a type byte alone, and a cut TLV.
        assert_eq!(print(&packet(&[1, 2, 0], &[0]), 0), "babel 2 (3) (invalid)");
        assert_eq!(
            print(&packet(&[0, 1], &[]), 0),
            "babel 2 (2) pad1 (invalid)"
        );
        let p = packet(&[1, 4, 0, 0, 0, 0], &[]);
        assert_eq!(print_len(&p[..8], 10, 0), "babel 2 (6) [|babel]");
        // A short Ack request and Ack, and a sub-TLV without its length.
        assert_eq!(
            print(&packet(&[2, 5, 0, 0, 0, 0, 0], &[]), 1),
            "babel 2 (7)\n\tAcknowledgment Request  (invalid)"
        );
        assert_eq!(
            print(&packet(&[3, 2, 0x12, 0x34, 3, 0], &[]), 1),
            "babel 2 (6)\n\tAcknowledgment 1234\n\tAcknowledgment  (invalid)"
        );
        assert_eq!(
            print(&packet(&[4, 7, 0, 0, 0, 1, 0, 0, 1], &[]), 1),
            "babel 2 (9)\n\tHello seqno 1 unscheduled (invalid)"
        );
        // Every truncation point of a packet ends without a panic.
        let mut hmac = vec![12, 18, 0, 7];
        hmac.extend(0..16u8);
        let full = packet(
            &[4, 12, 0x80, 0, 0x1f, 0x6a, 0x07, 0xd0, 3, 4, 0, 0, 0, 1],
            &hmac,
        );
        for cut in 0..full.len() {
            let out = print_len(&full[..cut], full.len() as u32, 1);
            assert!(out.ends_with(" [|babel]"), "{cut}: {out}");
        }
    }
}
