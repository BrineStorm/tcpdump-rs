// Decode and print Zephyr packets.
//
//	https://web.mit.edu/zephyr/doc/protocol
//
// Copyright (c) 2001 Nickolai Zeldovich <kolya@MIT.EDU>
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// The name of the author(s) may not be used to endorse or promote
// products derived from this software without specific prior written
// permission.  THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE.

//! Zephyr notices. print-zephyr.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_bytes, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::util_print::{fn_print_str, nd_print_invalid, tok2str_or_else};

const Z_PACKET_UNSAFE: u32 = 0;
const Z_PACKET_UNACKED: u32 = 1;
const Z_PACKET_ACKED: u32 = 2;
const Z_PACKET_HMACK: u32 = 3;
const Z_PACKET_HMCTL: u32 = 4;
const Z_PACKET_SERVACK: u32 = 5;
const Z_PACKET_SERVNAK: u32 = 6;
const Z_PACKET_CLIENTACK: u32 = 7;
const Z_PACKET_STAT: u32 = 8;

const Z_TYPES: &[(u32, &str)] = &[
    (Z_PACKET_UNSAFE, "unsafe"),
    (Z_PACKET_UNACKED, "unacked"),
    (Z_PACKET_ACKED, "acked"),
    (Z_PACKET_HMACK, "hm-ack"),
    (Z_PACKET_HMCTL, "hm-ctl"),
    (Z_PACKET_SERVACK, "serv-ack"),
    (Z_PACKET_SERVNAK, "serv-nak"),
    (Z_PACKET_CLIENTACK, "client-ack"),
    (Z_PACKET_STAT, "stat"),
];

/// The size of `z_buf`, where the original builds the triples and the
/// lowercase strings. They are cut to fit it with the NUL.
const Z_BUF_SIZE: usize = 256;

/// The NUL-terminated fields of a notice, read one after another within
/// the length of the packet. print-zephyr.c, parse_field.
struct Fields<'a> {
    cp: &'a [u8],
    pos: usize,
    left: u32,
}

impl<'a> Fields<'a> {
    /// The next field without its NUL, or None when the packet ends first.
    /// Once a field is missing, every field after it is missing too.
    fn next(&mut self) -> Result<Option<&'a [u8]>, Stop> {
        let start = self.pos;
        loop {
            if self.left == 0 {
                return Ok(None);
            }
            if get_u8(self.cp, self.pos)? == 0 {
                break;
            }
            self.pos += 1;
            self.left -= 1;
        }
        let field = get_bytes(self.cp, start, self.pos - start)?;
        self.pos += 1;
        self.left -= 1;
        Ok(Some(field))
    }
}

/// strtol(s, 0, 16) of C on a 64-bit host, cut to an int like the
/// assignment to a field of `struct z_packet`.
fn strtol_hex(s: &[u8]) -> i32 {
    let start = s
        .iter()
        .position(|&c| !matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
        .unwrap_or(s.len());
    let mut rest = s.get(start..).unwrap_or_default();
    let negative = rest.first() == Some(&b'-');
    if let Some((b'-' | b'+', tail)) = rest.split_first() {
        rest = tail;
    }
    // "0x" before a non-digit parses as 0, the same as skipping it.
    if let Some(tail) = rest
        .strip_prefix(b"0x")
        .or_else(|| rest.strip_prefix(b"0X"))
    {
        rest = tail;
    }
    let magnitude = rest
        .iter()
        .map_while(|&c| char::from(c).to_digit(16))
        .fold(0u128, |acc, d| {
            acc.saturating_mul(16).saturating_add(d.into())
        })
        .min(1 << 64);
    let signed = i128::try_from(magnitude).unwrap_or(i128::MAX);
    let signed = if negative { -signed } else { signed };
    let long = i64::try_from(signed).unwrap_or(if negative { i64::MIN } else { i64::MAX });
    // The conversion of long to int keeps the low 32 bits.
    long as i32
}

/// Cuts a string built in `z_buf` to the size of the buffer.
fn z_buf(mut s: Vec<u8>) -> Vec<u8> {
    s.truncate(Z_BUF_SIZE - 1);
    s
}

/// print-zephyr.c, z_triple.
fn z_triple(class: &[u8], inst: &[u8], recipient: &[u8]) -> Vec<u8> {
    let recipient = if recipient.is_empty() {
        b"*"
    } else {
        recipient
    };
    let mut s = vec![b'<'];
    for (part, sep) in [(class, b','), (inst, b','), (recipient, b'>')] {
        s.extend_from_slice(part);
        s.push(sep);
    }
    z_buf(s)
}

/// print-zephyr.c, str_to_lower.
fn str_to_lower(s: &[u8]) -> Vec<u8> {
    z_buf(s.to_ascii_lowercase())
}

/// print-zephyr.c, ZEPHYR_PRINT.
fn zephyr_print_str(ndo: &mut Netdissect, prefix: &str, s: &[u8]) -> PrintResult {
    nd_print!(ndo, "{prefix}")?;
    fn_print_str(ndo, s)
}

/// The fields of a notice that the output shows. print-zephyr.c,
/// struct z_packet.
struct ZPacket<'a> {
    kind: i32,
    class: &'a [u8],
    inst: &'a [u8],
    opcode: &'a [u8],
    sender: &'a [u8],
    recipient: &'a [u8],
}

/// Prints a Zephyr notice. print-zephyr.c, zephyr_print.
pub fn zephyr_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "zephyr";
    let mut fields = Fields {
        cp,
        pos: 0,
        left: length,
    };
    let Some(version) = fields.next()? else {
        return nd_print_invalid(ndo);
    };
    if !version.starts_with(b"ZEPH") {
        return Ok(());
    }
    // The field order of struct z_packet.
    let mut parsed = [None; 16];
    for slot in &mut parsed {
        *slot = fields.next()?;
    }
    let [
        Some(_numfields),
        Some(kind),
        Some(_uid),
        Some(_port),
        Some(_auth),
        Some(_authlen),
        Some(_authdata),
        Some(class),
        Some(inst),
        Some(opcode),
        Some(sender),
        Some(recipient),
        Some(_format),
        Some(_cksum),
        Some(_multi),
        Some(_multi_uid),
    ] = parsed
    else {
        return nd_print_invalid(ndo);
    };
    let z = ZPacket {
        kind: strtol_hex(kind),
        class,
        inst,
        opcode,
        sender,
        recipient,
    };
    nd_print!(ndo, " zephyr")?;
    let release = version.get(4..).unwrap_or_default();
    if !release.starts_with(b"0.2") {
        return zephyr_print_str(ndo, " v", release);
    }
    // tok2str looks the int up as an unsigned value.
    let kind = tok2str_or_else(Z_TYPES, z.kind as u32, |_| format!("type {}", z.kind));
    nd_print!(ndo, " {kind}")?;
    if z.kind as u32 == Z_PACKET_SERVACK
        && let Some(ackdata) = fields.next()?
        && ackdata != b"SENT"
    {
        zephyr_print_str(ndo, "/", &str_to_lower(ackdata))?;
    }
    if !z.sender.is_empty() {
        zephyr_print_str(ndo, " ", z.sender)?;
    }
    print_class(ndo, &z, &mut fields)
}

/// Prints what the class, instance and opcode of a notice mean, the end
/// of print-zephyr.c, zephyr_print.
fn print_class(ndo: &mut Netdissect, z: &ZPacket, fields: &mut Fields) -> PrintResult {
    let lower = str_to_lower;
    match z.class {
        b"USER_LOCATE" => {
            return match z.opcode {
                b"USER_HIDE" => nd_print!(ndo, " hide"),
                b"USER_UNHIDE" => nd_print!(ndo, " unhide"),
                _ => zephyr_print_str(ndo, " locate ", z.inst),
            };
        }
        b"ZEPHYR_ADMIN" => return zephyr_print_str(ndo, " zephyr-admin ", &lower(z.opcode)),
        b"ZEPHYR_CTL" => match z.inst {
            b"CLIENT" => {
                return match z.opcode {
                    b"SUBSCRIBE" | b"SUBSCRIBE_NODEFS" | b"UNSUBSCRIBE" => {
                        let un = if z.opcode == b"SUBSCRIBE" { "" } else { "un" };
                        let nodefs = if z.opcode == b"SUBSCRIBE_NODEFS" {
                            "-nodefs"
                        } else {
                            ""
                        };
                        nd_print!(ndo, " {un}sub{nodefs}")?;
                        if z.kind as u32 != Z_PACKET_SERVACK {
                            let c = fields.next()?;
                            let i = fields.next()?;
                            let r = fields.next()?;
                            if let (Some(c), Some(i), Some(r)) = (c, i, r) {
                                zephyr_print_str(ndo, " ", &z_triple(c, i, r))?;
                            }
                        }
                        Ok(())
                    }
                    b"GIMME" => nd_print!(ndo, " ret"),
                    b"GIMMEDEFS" => nd_print!(ndo, " gimme-defs"),
                    b"CLEARSUB" => nd_print!(ndo, " clear-subs"),
                    _ => zephyr_print_str(ndo, " ", &lower(z.opcode)),
                };
            }
            b"HM" => return zephyr_print_str(ndo, " ", &lower(z.opcode)),
            b"REALM" => {
                let text = match z.opcode {
                    b"ADD_SUBSCRIBE" => " realm add-subs",
                    b"REQ_SUBSCRIBE" => " realm req-subs",
                    b"RLM_SUBSCRIBE" => " realm rlm-sub",
                    b"RLM_UNSUBSCRIBE" => " realm rlm-unsub",
                    _ => "",
                };
                return nd_print!(ndo, "{text}");
            }
            _ => {}
        },
        b"HM_CTL" => {
            zephyr_print_str(ndo, " hm_ctl ", &lower(z.inst))?;
            return zephyr_print_str(ndo, " ", &lower(z.opcode));
        }
        b"HM_STAT" => {
            if z.inst == b"HMST_CLIENT" && z.opcode == b"GIMMESTATS" {
                return nd_print!(ndo, " get-client-stats");
            }
        }
        b"WG_CTL" => {
            zephyr_print_str(ndo, " wg_ctl ", &lower(z.inst))?;
            return zephyr_print_str(ndo, " ", &lower(z.opcode));
        }
        b"LOGIN" => match z.opcode {
            b"USER_FLUSH" => return nd_print!(ndo, " flush_locs"),
            b"NONE" | b"OPSTAFF" | b"REALM-VISIBLE" | b"REALM-ANNOUNCED" | b"NET-VISIBLE"
            | b"NET-ANNOUNCED" => {
                return zephyr_print_str(ndo, " set-exposure ", &lower(z.opcode));
            }
            _ => {}
        },
        _ => {}
    }
    zephyr_print_str(ndo, " to ", &z_triple(z.class, z.inst, z.recipient))?;
    if !z.opcode.is_empty() {
        zephyr_print_str(ndo, " op ", z.opcode)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{module_constants, read};

    fn print(data: &[u8], length: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            result = zephyr_print(&mut ndo, data, length);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(fields: &[&str]) -> String {
        let mut data = Vec::new();
        for field in fields {
            data.extend_from_slice(field.as_bytes());
            data.push(0);
        }
        let (out, result) = print(&data, data.len().try_into().expect("length"));
        assert!(result.is_ok(), "{out}");
        out
    }

    /// A notice of version 0.2 with the given kind, class, instance,
    /// opcode, sender and recipient, and the fields after it.
    fn notice(kind: &str, cios: [&str; 4], recipient: &str, rest: &[&str]) -> String {
        let [class, inst, opcode, sender] = cios;
        let mut fields = vec![
            "ZEPH0.2", "1d", kind, "uid", "1", "0", "0", "", class, inst, opcode, sender,
            recipient, "", "0", "0", "",
        ];
        fields.extend_from_slice(rest);
        whole(&fields)
    }

    #[test]
    fn constants_and_the_table_match_the_original() {
        let source = read("print-zephyr.c");
        let start = source.find("enum z_packet_type {").expect("enum");
        let body = source.get(start..).expect("enum");
        let body = body.get(..body.find("};").expect("end")).expect("enum");
        let members: Vec<&str> = body
            .lines()
            .skip(1)
            .map(|line| {
                line.trim()
                    .trim_end_matches(',')
                    .split(' ')
                    .next()
                    .unwrap_or("")
            })
            .filter(|name| !name.is_empty())
            .collect();
        let constants = module_constants(include_str!("print_zephyr.rs"));
        let mut enum_values = constants.clone();
        enum_values.remove("Z_BUF_SIZE");
        let expected: Vec<(String, u64)> = members
            .iter()
            .zip(0..)
            .map(|(name, value)| ((*name).to_owned(), value))
            .collect();
        let found: Vec<(String, u64)> = enum_values
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        let mut expected_sorted = expected.clone();
        expected_sorted.sort();
        assert_eq!(found, expected_sorted);
        assert_eq!(constants.get("Z_BUF_SIZE"), Some(&256));
        assert!(source.contains("static char z_buf[256];"));
        // The table lists the enum in order.
        let names: Vec<(u64, &str)> = Z_TYPES.iter().map(|&(v, s)| (v.into(), s)).collect();
        let table_start = source.find("z_types[] = {").expect("table");
        let table = source.get(table_start..).expect("table");
        let table = table.get(..table.find("};").expect("end")).expect("table");
        for ((value, name), (member, index)) in names.iter().zip(&expected) {
            assert_eq!(value, index);
            assert!(table.contains(&format!("{{ {member},")), "{member}");
            assert!(table.contains(&format!("\"{name}\" }}")), "{name}");
        }
        assert_eq!(names.len(), expected.len());
    }

    #[test]
    fn hex_fields() {
        assert_eq!(strtol_hex(b"1d"), 0x1d);
        assert_eq!(strtol_hex(b" \t0x10zz"), 16);
        assert_eq!(strtol_hex(b"-5"), -5);
        assert_eq!(strtol_hex(b"0x"), 0);
        assert_eq!(strtol_hex(b"g"), 0);
        assert_eq!(strtol_hex(b"100000005"), 5);
        assert_eq!(strtol_hex(b"ffffffffffffffffff"), -1);
        assert_eq!(strtol_hex(b"-ffffffffffffffffff"), 0);
    }

    #[test]
    fn notices() {
        assert_eq!(
            notice("2", ["MESSAGE", "personal", "", "bob@R"], "amy@R", &[]),
            " zephyr acked bob@R to <MESSAGE,personal,amy@R>"
        );
        assert_eq!(
            notice("0", ["chat", "x", "PING", ""], "", &[]),
            " zephyr unsafe to <chat,x,*> op PING"
        );
        assert_eq!(
            notice("5", ["USER_LOCATE", "amy", "LOC", "a"], "", &["LOST"]),
            " zephyr serv-ack/lost a locate amy"
        );
        assert_eq!(
            notice("5", ["USER_LOCATE", "amy", "USER_HIDE", ""], "", &["SENT"]),
            " zephyr serv-ack hide"
        );
        assert_eq!(
            notice("9", ["ZEPHYR_ADMIN", "", "BDump", ""], "", &[]),
            " zephyr type 9 zephyr-admin bdump"
        );
        assert_eq!(
            notice(
                "1",
                ["ZEPHYR_CTL", "CLIENT", "SUBSCRIBE_NODEFS", ""],
                "",
                &["c", "i", ""]
            ),
            " zephyr unacked unsub-nodefs <c,i,*>"
        );
        assert_eq!(
            notice(
                "1",
                ["ZEPHYR_CTL", "CLIENT", "SUBSCRIBE", ""],
                "",
                &["c", "i"]
            ),
            " zephyr unacked sub"
        );
        assert_eq!(
            notice("1", ["ZEPHYR_CTL", "CLIENT", "GIMMEDEFS", ""], "", &[]),
            " zephyr unacked gimme-defs"
        );
        assert_eq!(
            notice("1", ["ZEPHYR_CTL", "REALM", "OTHER", ""], "", &[]),
            " zephyr unacked"
        );
        assert_eq!(
            notice("1", ["ZEPHYR_CTL", "OTHER", "OP", ""], "", &[]),
            " zephyr unacked to <ZEPHYR_CTL,OTHER,*> op OP"
        );
        assert_eq!(
            notice("4", ["HM_CTL", "SERVER", "SHUTDOWN", ""], "", &[]),
            " zephyr hm-ctl hm_ctl server shutdown"
        );
        assert_eq!(
            notice("8", ["HM_STAT", "HMST_CLIENT", "GIMMESTATS", ""], "", &[]),
            " zephyr stat get-client-stats"
        );
        assert_eq!(
            notice("2", ["LOGIN", "amy", "NET-VISIBLE", ""], "", &[]),
            " zephyr acked set-exposure net-visible"
        );
        assert_eq!(
            notice("ffffffff", ["c", "i", "", ""], "r", &[]),
            " zephyr type -1 to <c,i,r>"
        );
        let long = "A".repeat(300);
        let out = notice("0", [&long, "i", "", ""], "r", &[]);
        assert_eq!(out, format!(" zephyr unsafe to <{}", "A".repeat(254)));
    }

    #[test]
    fn other_versions_and_bad_notices() {
        assert_eq!(whole(&["ZEPH0.3"; 17]), " zephyr v0.3");
        assert_eq!(whole(&["XEPH0.2"]), "");
        assert_eq!(whole(&["ZEPH0.2", "1"]), " (invalid)");
        assert_eq!(print(b"ZEPH", 4).0, " (invalid)");
        // The length ends the fields before the captured data does.
        assert_eq!(print(b"ZEPH0.2\0", 7).0, " (invalid)");
        let (out, result) = print(b"ZEPH0.2\0", 9);
        assert_eq!(out, "");
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
