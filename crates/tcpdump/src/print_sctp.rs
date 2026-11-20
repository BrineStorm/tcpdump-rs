// Copyright (c) 2001 NETLAB, Temple University
// Copyright (c) 2001 Protocol Engineering Lab, University of Delaware
//
// Jerry Heinz <gheinz@astro.temple.edu>
// John Fiore <jfiore@joda.cis.temple.edu>
// Armando L. Caro Jr. <acaro@cis.udel.edu>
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
//! The Stream Control Transmission Protocol, RFC 4960. print-sctp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u16, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::print::nd_default_print;
use crate::print_forces::forces_print;
use crate::print_ip::{IP_DST, IP_SRC};
use crate::print_ip6::{IP6_DST, IP6_SRC};
use crate::print_m3ua::m3ua_print;
use crate::util_print::{nd_print_trunc, tok2str, tok2str_or_else};

const SCTP_DATA: u8 = 0x00;
const SCTP_INITIATION: u8 = 0x01;
const SCTP_INITIATION_ACK: u8 = 0x02;
const SCTP_SELECTIVE_ACK: u8 = 0x03;
const SCTP_HEARTBEAT_REQUEST: u8 = 0x04;
const SCTP_HEARTBEAT_ACK: u8 = 0x05;
const SCTP_ABORT_ASSOCIATION: u8 = 0x06;
const SCTP_SHUTDOWN: u8 = 0x07;
const SCTP_SHUTDOWN_ACK: u8 = 0x08;
const SCTP_OPERATION_ERR: u8 = 0x09;
const SCTP_COOKIE_ECHO: u8 = 0x0a;
const SCTP_COOKIE_ACK: u8 = 0x0b;
const SCTP_ECN_ECHO: u8 = 0x0c;
const SCTP_ECN_CWR: u8 = 0x0d;
const SCTP_SHUTDOWN_COMPLETE: u8 = 0x0e;
const SCTP_FORWARD_CUM_TSN: u8 = 0xc0;
const SCTP_RELIABLE_CNTL: u8 = 0xc1;
const SCTP_RELIABLE_CNTL_ACK: u8 = 0xc2;

const SCTP_CHUNKID_STR: &[(u8, &str)] = &[
    (SCTP_DATA, "DATA"),
    (SCTP_INITIATION, "INIT"),
    (SCTP_INITIATION_ACK, "INIT ACK"),
    (SCTP_SELECTIVE_ACK, "SACK"),
    (SCTP_HEARTBEAT_REQUEST, "HB REQ"),
    (SCTP_HEARTBEAT_ACK, "HB ACK"),
    (SCTP_ABORT_ASSOCIATION, "ABORT"),
    (SCTP_SHUTDOWN, "SHUTDOWN"),
    (SCTP_SHUTDOWN_ACK, "SHUTDOWN ACK"),
    (SCTP_OPERATION_ERR, "OP ERR"),
    (SCTP_COOKIE_ECHO, "COOKIE ECHO"),
    (SCTP_COOKIE_ACK, "COOKIE ACK"),
    (SCTP_ECN_ECHO, "ECN ECHO"),
    (SCTP_ECN_CWR, "ECN CWR"),
    (SCTP_SHUTDOWN_COMPLETE, "SHUTDOWN COMPLETE"),
    (SCTP_FORWARD_CUM_TSN, "FOR CUM TSN"),
    (SCTP_RELIABLE_CNTL, "REL CTRL"),
    (SCTP_RELIABLE_CNTL_ACK, "REL CTRL ACK"),
];

const SCTP_DATA_LAST_FRAG: u8 = 0x01;
const SCTP_DATA_FIRST_FRAG: u8 = 0x02;
const SCTP_DATA_UNORDERED: u8 = 0x04;

const CHAN_HP: u16 = 6704;
const CHAN_MP: u16 = 6705;
const CHAN_LP: u16 = 6706;

const FORCES_CHANNELS: &[(u16, &str)] = &[
    (CHAN_HP, "ForCES HP"),
    (CHAN_MP, "ForCES MP"),
    (CHAN_LP, "ForCES LP"),
];

const SCTP_PPID_IUA: u32 = 1;
const SCTP_PPID_M2UA: u32 = 2;
const SCTP_PPID_M3UA: u32 = 3;
const SCTP_PPID_SUA: u32 = 4;
const SCTP_PPID_M2PA: u32 = 5;
const SCTP_PPID_V5UA: u32 = 6;
const SCTP_PPID_H248: u32 = 7;
const SCTP_PPID_BICC: u32 = 8;
const SCTP_PPID_TALI: u32 = 9;
const SCTP_PPID_DUA: u32 = 10;
const SCTP_PPID_ASAP: u32 = 11;
const SCTP_PPID_ENRP: u32 = 12;
const SCTP_PPID_H323: u32 = 13;
const SCTP_PPID_QIPC: u32 = 14;
const SCTP_PPID_SIMCO: u32 = 15;
const SCTP_PPID_DDPSC: u32 = 16;
const SCTP_PPID_DDPSSC: u32 = 17;
const SCTP_PPID_S1AP: u32 = 18;
const SCTP_PPID_RUA: u32 = 19;
const SCTP_PPID_HNBAP: u32 = 20;
const SCTP_PPID_FORCES_HP: u32 = 21;
const SCTP_PPID_FORCES_MP: u32 = 22;
const SCTP_PPID_FORCES_LP: u32 = 23;
const SCTP_PPID_SBC_AP: u32 = 24;
const SCTP_PPID_NBAP: u32 = 25;
const SCTP_PPID_X2AP: u32 = 27;

const PAYLOAD_PROTO_IDENTS: &[(u32, &str)] = &[
    (SCTP_PPID_IUA, "ISDN Q.921"),
    (SCTP_PPID_M2UA, "M2UA"),
    (SCTP_PPID_M3UA, "M3UA"),
    (SCTP_PPID_SUA, "SUA"),
    (SCTP_PPID_M2PA, "M2PA"),
    (SCTP_PPID_V5UA, "V5.2"),
    (SCTP_PPID_H248, "H.248"),
    (SCTP_PPID_BICC, "BICC"),
    (SCTP_PPID_TALI, "TALI"),
    (SCTP_PPID_DUA, "DUA"),
    (SCTP_PPID_ASAP, "ASAP"),
    (SCTP_PPID_ENRP, "ENRP"),
    (SCTP_PPID_H323, "H.323"),
    (SCTP_PPID_QIPC, "Q.IPC"),
    (SCTP_PPID_SIMCO, "SIMCO"),
    (SCTP_PPID_DDPSC, "DDPSC"),
    (SCTP_PPID_DDPSSC, "DDPSSC"),
    (SCTP_PPID_S1AP, "S1AP"),
    (SCTP_PPID_RUA, "RUA"),
    (SCTP_PPID_HNBAP, "HNBAP"),
    (SCTP_PPID_FORCES_HP, "ForCES HP"),
    (SCTP_PPID_FORCES_MP, "ForCES MP"),
    (SCTP_PPID_FORCES_LP, "ForCES LP"),
    (SCTP_PPID_SBC_AP, "SBc-AP"),
    (SCTP_PPID_NBAP, "NBAP"),
    (SCTP_PPID_X2AP, "X2AP"),
];

/// The sizes of the structures of the original.
struct Size;

impl Size {
    const HEADER: u32 = 12;
    const CHUNK_DESC: u16 = 4;
    const DATA_PART: u16 = 12;
    const INITIATION: u16 = 16;
    const SELECTIVE_ACK: u16 = 12;
    const SELECTIVE_FRAG: u16 = 4;
}

/// The end of the original for a chunk shorter than its fields.
fn bogus(ndo: &mut Netdissect, chunk_length: u16) -> PrintResult {
    nd_print!(ndo, "bogus chunk length {chunk_length}]")
}

/// print-sctp.c, isForCES_port.
fn is_forces_port(port: u16) -> bool {
    matches!(port, CHAN_HP | CHAN_MP | CHAN_LP)
}

/// Prints an SCTP packet `bp` of `sctp_packet_length` bytes after the IPv4
/// or IPv6 header `bp2`. print-sctp.c, sctp_print.
pub fn sctp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    bp2: &[u8],
    sctp_packet_length: u32,
) -> PrintResult {
    ndo.protocol = "sctp";
    if sctp_packet_length < Size::HEADER {
        return nd_print!(
            ndo,
            "truncated-sctp - {} bytes missing!",
            Size::HEADER - sctp_packet_length
        );
    }
    if tcheck_len(bp, 0, Size::HEADER as usize).is_err() {
        return nd_print_trunc(ndo);
    }
    let source_port = get_be_u16(bp, 0)?;
    let dest_port = get_be_u16(bp, 2)?;

    let (src, dst) = if get_u8(bp2, 0)? >> 4 == 6 {
        (
            get_ip6addr_string(ndo, bp2, IP6_SRC)?,
            get_ip6addr_string(ndo, bp2, IP6_DST)?,
        )
    } else {
        (
            get_ipaddr_string(ndo, bp2, IP_SRC)?,
            get_ipaddr_string(ndo, bp2, IP_DST)?,
        )
    };
    nd_print!(ndo, "{src}.{source_port} > {dst}.{dest_port}: sctp")?;

    let mut isforces = false;
    for port in [source_port, dest_port] {
        if is_forces_port(port) {
            nd_print!(ndo, "[{}]", tok2str(FORCES_CHANNELS, port).unwrap_or(""))?;
            isforces = true;
        }
    }

    // The offset in `bp`, and the length left as an unsigned number that
    // wraps when a chunk is longer than the packet, as in the original.
    let mut off = Size::HEADER as usize;
    let mut remaining = sctp_packet_length - Size::HEADER;

    let mut sep = if ndo.vflag >= 2 { "\n\t" } else { " (" };
    let mut chunk_count: u32 = 0;
    while remaining != 0 {
        let number = chunk_count + 1;
        if remaining < u32::from(Size::CHUNK_DESC) {
            return nd_print!(
                ndo,
                "{sep}{number}) [chunk descriptor cut off at end of packet]"
            );
        }
        if tcheck_len(bp, off, usize::from(Size::CHUNK_DESC)).is_err() {
            return nd_print_trunc(ndo);
        }
        let chunk_length = get_be_u16(bp, off + 2)?;
        if chunk_length < Size::CHUNK_DESC {
            return nd_print!(
                ndo,
                "{sep}{number}) [Bad chunk length {chunk_length}, < size of chunk descriptor]"
            );
        }
        let align = match chunk_length % 4 {
            0 => 0,
            rest => 4 - rest,
        };
        if remaining < u32::from(align) {
            return nd_print!(
                ndo,
                "{sep}{number}) [Bad chunk length {chunk_length}, > remaining data in packet]"
            );
        }
        if tcheck_len(bp, off, usize::from(chunk_length)).is_err() {
            return nd_print_trunc(ndo);
        }

        let chunk = off;
        off += usize::from(Size::CHUNK_DESC);
        remaining = remaining.wrapping_sub(u32::from(Size::CHUNK_DESC));
        let mut chunk_remaining = chunk_length - Size::CHUNK_DESC;

        nd_print!(ndo, "{sep}{number}) ")?;
        let chunk_id = get_u8(bp, chunk)?;
        nd_print!(
            ndo,
            "[{}] ",
            tok2str_or_else(SCTP_CHUNKID_STR, chunk_id, |v| format!(
                "Unknown chunk type: 0x{v:x}"
            ))
        )?;
        match chunk_id {
            SCTP_DATA => {
                let flags = get_u8(bp, chunk + 1)?;
                let unordered = flags & SCTP_DATA_UNORDERED != 0;
                let first = flags & SCTP_DATA_FIRST_FRAG != 0;
                let last = flags & SCTP_DATA_LAST_FRAG != 0;
                if unordered {
                    nd_print!(ndo, "(U)")?;
                }
                if first {
                    nd_print!(ndo, "(B)")?;
                }
                if last {
                    nd_print!(ndo, "(E)")?;
                }
                if unordered || first || last {
                    nd_print!(ndo, " ")?;
                }
                if chunk_remaining < Size::DATA_PART {
                    return bogus(ndo, chunk_length);
                }
                let ppid = get_be_u32(bp, off + 8)?;
                nd_print!(ndo, "[TSN: {}] ", get_be_u32(bp, off)?)?;
                nd_print!(ndo, "[SID: {}] ", get_be_u16(bp, off + 4)?)?;
                nd_print!(ndo, "[SSEQ {}] ", get_be_u16(bp, off + 6)?)?;
                nd_print!(
                    ndo,
                    "[PPID {}] ",
                    tok2str_or_else(PAYLOAD_PROTO_IDENTS, ppid, |v| format!("0x{v:x}"))
                )?;
                if !isforces {
                    isforces = matches!(
                        ppid,
                        SCTP_PPID_FORCES_HP | SCTP_PPID_FORCES_MP | SCTP_PPID_FORCES_LP
                    );
                }
                off += usize::from(Size::DATA_PART);
                remaining = remaining.wrapping_sub(u32::from(Size::DATA_PART));
                chunk_remaining -= Size::DATA_PART;
                let payload_size = chunk_remaining;
                if payload_size == 0 {
                    return bogus(ndo, chunk_length);
                }
                let payload = after(bp, off);
                if isforces {
                    forces_print(ndo, payload, u32::from(payload_size))?;
                    ndo.protocol = "sctp";
                } else if ndo.vflag >= 2 {
                    if ppid == SCTP_PPID_M3UA {
                        m3ua_print(ndo, payload, u32::from(payload_size))?;
                        ndo.protocol = "sctp";
                    } else {
                        nd_print!(ndo, "[Payload")?;
                        if ndo.suppress_default_print == 0 {
                            nd_print!(ndo, ":")?;
                            nd_default_print(ndo, payload, u32::from(payload_size))?;
                        }
                        nd_print!(ndo, "]")?;
                    }
                }
                off += usize::from(payload_size);
                remaining = remaining.wrapping_sub(u32::from(payload_size));
                chunk_remaining = 0;
            }
            SCTP_INITIATION | SCTP_INITIATION_ACK => {
                if chunk_remaining < Size::INITIATION {
                    return bogus(ndo, chunk_length);
                }
                nd_print!(ndo, "[init tag: {}] ", get_be_u32(bp, off)?)?;
                nd_print!(ndo, "[rwnd: {}] ", get_be_u32(bp, off + 4)?)?;
                nd_print!(ndo, "[OS: {}] ", get_be_u16(bp, off + 8)?)?;
                nd_print!(ndo, "[MIS: {}] ", get_be_u16(bp, off + 10)?)?;
                nd_print!(ndo, "[init TSN: {}] ", get_be_u32(bp, off + 12)?)?;
                // The optional parameters are skipped.
                off += usize::from(chunk_remaining);
                remaining = remaining.wrapping_sub(u32::from(chunk_remaining));
                chunk_remaining = 0;
            }
            SCTP_SELECTIVE_ACK => {
                if chunk_remaining < Size::SELECTIVE_ACK {
                    return bogus(ndo, chunk_length);
                }
                let sack = off;
                let cum_ack = get_be_u32(bp, sack)?;
                let gap_acks = get_be_u16(bp, sack + 8)?;
                let dup_tsns = get_be_u16(bp, sack + 10)?;
                nd_print!(ndo, "[cum ack {cum_ack}] ")?;
                nd_print!(ndo, "[a_rwnd {}] ", get_be_u32(bp, sack + 4)?)?;
                nd_print!(ndo, "[#gap acks {gap_acks}] ")?;
                nd_print!(ndo, "[#dup tsns {dup_tsns}] ")?;
                off += usize::from(Size::SELECTIVE_ACK);
                remaining = remaining.wrapping_sub(u32::from(Size::SELECTIVE_ACK));
                chunk_remaining -= Size::SELECTIVE_ACK;

                let mut frag_no: u16 = 0;
                while chunk_remaining != 0 && frag_no < gap_acks {
                    if chunk_remaining < Size::SELECTIVE_FRAG {
                        return bogus(ndo, chunk_length);
                    }
                    // The sums are unsigned and wrap in the original.
                    nd_print!(
                        ndo,
                        "\n\t\t[gap ack block #{}: start = {}, end = {}] ",
                        u32::from(frag_no) + 1,
                        cum_ack.wrapping_add(u32::from(get_be_u16(bp, off)?)),
                        cum_ack.wrapping_add(u32::from(get_be_u16(bp, off + 2)?))
                    )?;
                    off += usize::from(Size::SELECTIVE_FRAG);
                    remaining = remaining.wrapping_sub(u32::from(Size::SELECTIVE_FRAG));
                    chunk_remaining -= Size::SELECTIVE_FRAG;
                    frag_no += 1;
                }

                let mut tsn_no: u16 = 0;
                while chunk_remaining != 0 && tsn_no < dup_tsns {
                    if chunk_remaining < 4 {
                        return bogus(ndo, chunk_length);
                    }
                    nd_print!(
                        ndo,
                        "\n\t\t[dup TSN #{}: {}] ",
                        u32::from(tsn_no) + 1,
                        get_be_u32(bp, off)?
                    )?;
                    off += 4;
                    remaining = remaining.wrapping_sub(4);
                    chunk_remaining -= 4;
                    tsn_no += 1;
                }
            }
            _ => {
                off += usize::from(chunk_remaining);
                remaining = remaining.wrapping_sub(u32::from(chunk_remaining));
                chunk_remaining = 0;
            }
        }

        // Skips what is left at the end of the chunk.
        off += usize::from(chunk_remaining);
        remaining = remaining.wrapping_sub(u32::from(chunk_remaining));

        if ndo.vflag < 2 {
            sep = ", (";
        }
        if align != 0 {
            // The padding has to be in the captured data.
            if tcheck_len(bp, off, usize::from(align)).is_err() {
                return nd_print_trunc(ndo);
            }
            off += usize::from(align);
            remaining = remaining.wrapping_sub(u32::from(align));
        }
        chunk_count += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_constants, c_table_values, module_constants, read, values};

    /// An IPv4 header from 10.0.0.1 to 10.0.0.2.
    const IP4: [u8; 20] = [
        0x45, 0, 0, 0, 0, 0, 0, 0, 64, 132, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];

    fn print(sctp: &[u8], length: u32, vflag: u32) -> (String, bool) {
        print_after(&IP4, sctp, length, vflag)
    }

    fn print_after(ip: &[u8], sctp: &[u8], length: u32, vflag: u32) -> (String, bool) {
        let mut out = Vec::new();
        let ok;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ok = sctp_print(&mut ndo, sctp, ip, length).is_ok();
        }
        (String::from_utf8(out).expect("text"), ok)
    }

    fn packet(sport: u16, dport: u16, chunks: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend(sport.to_be_bytes());
        data.extend(dport.to_be_bytes());
        data.extend([0; 8]);
        for chunk in chunks {
            data.extend(*chunk);
        }
        data
    }

    fn len(data: &[u8]) -> u32 {
        data.len() as u32
    }

    fn data_chunk(flags: u8, ppid: u32, payload: &[u8]) -> Vec<u8> {
        let mut data = vec![SCTP_DATA, flags];
        data.extend((16 + payload.len() as u16).to_be_bytes());
        data.extend(1_822_994_892_u32.to_be_bytes());
        data.extend([0, 6, 0, 42]);
        data.extend(ppid.to_be_bytes());
        data.extend(payload);
        data
    }

    #[test]
    fn prints_a_data_chunk() {
        // The first packet of isup.out, with a payload of one word.
        let words = [0xaa, 0xbb, 0xcc, 0xdd];
        let p = packet(2905, 2905, &[&data_chunk(3, SCTP_PPID_M3UA, &words)]);
        assert_eq!(
            print(&p, len(&p), 0).0,
            "10.0.0.1.2905 > 10.0.0.2.2905: sctp (1) [DATA] (B)(E) \
            [TSN: 1822994892] [SID: 6] [SSEQ 42] [PPID M3UA] "
        );
        // With -vv an M3UA payload goes to its printer, which finds one word
        // too short, and others go to a dump.
        let vv = print(&p, len(&p), 2).0;
        assert!(
            vv.ends_with(
                "sctp\n\t1) [DATA] (B)(E) [TSN: 1822994892] [SID: 6] [SSEQ 42] \
                [PPID M3UA]  (invalid)"
            ),
            "{vv}"
        );
        let p = packet(1, 2, &[&data_chunk(0, 0x63, &words)]);
        let vv = print(&p, len(&p), 2).0;
        assert!(
            vv.contains("[SSEQ 42] [PPID 0x63] [Payload:\n\t0x0000:  aabb ccdd "),
            "{vv}"
        );
        assert!(vv.ends_with("  ....]"), "{vv}");
        // A data chunk without a payload, unordered and in the middle.
        let p = packet(1, 2, &[&data_chunk(SCTP_DATA_UNORDERED, 3, &[])]);
        let out = print(&p, len(&p), 0).0;
        assert!(
            out.ends_with(
                " (1) [DATA] (U) [TSN: 1822994892] [SID: 6] [SSEQ 42] \
                [PPID M3UA] bogus chunk length 16]"
            ),
            "{out}"
        );
    }

    #[test]
    fn prints_init_and_sack_chunks() {
        let mut init = vec![SCTP_INITIATION_ACK, 0, 0, 22];
        init.extend([0, 0, 0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 0, 0, 0, 5, 9, 9, 0, 0]);
        let mut sack = vec![SCTP_SELECTIVE_ACK, 0, 0, 28];
        sack.extend([0xff, 0xff, 0xff, 0xff, 0, 0, 1, 0, 0, 1, 0, 2]);
        sack.extend([0, 1, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8]);
        let p = packet(CHAN_HP, CHAN_LP, &[&init, &sack, &[SCTP_SHUTDOWN, 0, 0, 4]]);
        // The gap blocks wrap past the largest TSN.
        assert_eq!(
            print(&p, len(&p), 0).0,
            "10.0.0.1.6704 > 10.0.0.2.6706: sctp[ForCES HP][ForCES LP] (1) [INIT ACK] \
            [init tag: 1] [rwnd: 2] [OS: 3] [MIS: 4] [init TSN: 5] , (2) [SACK] \
            [cum ack 4294967295] [a_rwnd 256] [#gap acks 1] [#dup tsns 2] \
            \n\t\t[gap ack block #1: start = 0, end = 1] \
            \n\t\t[dup TSN #1: 7] \n\t\t[dup TSN #2: 8] , (3) [SHUTDOWN] "
        );
        let mut short = vec![SCTP_INITIATION, 0, 0, 16];
        short.extend([0; 12]);
        let p = packet(1, 2, &[&short]);
        assert!(
            print(&p, len(&p), 0)
                .0
                .ends_with("(1) [INIT] bogus chunk length 16]")
        );
    }

    #[test]
    fn checks_the_lengths() {
        assert_eq!(print(&[0; 4], 4, 0).0, "truncated-sctp - 8 bytes missing!");
        let (out, ok) = print(&[0; 8], 12, 0);
        assert_eq!((out.as_str(), ok), (" [|sctp]", true));
        let p = packet(1, 2, &[&[0x42, 0, 0, 3]]);
        assert!(
            print(&p, len(&p), 2)
                .0
                .ends_with("sctp\n\t1) [Bad chunk length 3, < size of chunk descriptor]")
        );
        let p = packet(1, 2, &[&[0x42, 0, 0, 4], &[0x42, 0]]);
        assert!(print(&p, len(&p), 0).0.ends_with(
            " (1) [Unknown chunk type: 0x42] , (2) [chunk descriptor cut off at end of packet]"
        ));
        // A chunk of 5 bytes needs 3 bytes of padding in the capture.
        let p = packet(1, 2, &[&[0x42, 0, 0, 5, 0]]);
        let (out, ok) = print(&p, len(&p) + 3, 0);
        assert!(
            ok && out.ends_with(" (1) [Unknown chunk type: 0x42]  [|sctp]"),
            "{out}"
        );
        // A chunk longer than the capture.
        let p = packet(1, 2, &[&[0x42, 0, 0, 8, 0]]);
        assert!(print(&p, 40, 0).0.ends_with("sctp [|sctp]"));
    }

    #[test]
    fn prints_ipv6_addresses() {
        let mut ip6 = vec![0x60, 0, 0, 0, 0, 0, 132, 64];
        ip6.extend([0; 15]);
        ip6.push(1);
        ip6.extend([0; 15]);
        ip6.push(2);
        let p = packet(1, 2, &[]);
        assert_eq!(print_after(&ip6, &p, 12, 0).0, "::1.1 > ::2.2: sctp");
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-sctp.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_sctp.rs"));
        assert_eq!(constants.len(), 50);
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert_eq!(
            values(SCTP_CHUNKID_STR),
            c_table_values(&source, "sctp_chunkid_str", &defines)
        );
        assert_eq!(
            values(FORCES_CHANNELS),
            c_table_values(&source, "ForCES_channels", &defines)
        );
        assert_eq!(
            values(PAYLOAD_PROTO_IDENTS),
            c_table_values(&source, "PayloadProto_idents", &defines)
        );
    }
}
