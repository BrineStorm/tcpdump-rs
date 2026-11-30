// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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

//! The tokens of a filter expression, after scanner.l of libpcap. The rules
//! are tried the way flex tries them. The longest match wins, and of two
//! matches of one length the earlier rule wins.

#![deny(clippy::indexing_slicing)]

use std::net::Ipv6Addr;

/// A token of grammar.y.in. The characters that the grammar uses as tokens
/// are `Char`. A value of `None` is a token that the scanner found wrong,
/// with the error already set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Dst,
    Src,
    Host,
    Gateway,
    Net,
    Netmask,
    Port,
    Portrange,
    Less,
    Greater,
    Proto,
    Protochain,
    Cbyte,
    Arp,
    Rarp,
    Ip,
    Sctp,
    Tcp,
    Udp,
    Icmp,
    Igmp,
    Igrp,
    Pim,
    Vrrp,
    Carp,
    Atalk,
    Aarp,
    Decnet,
    Lat,
    Sca,
    Moprc,
    Mopdl,
    TkBroadcast,
    TkMulticast,
    Num(u32),
    Inbound,
    Outbound,
    Ifindex,
    PfIfname,
    PfRset,
    PfRnr,
    PfSrnr,
    PfReason,
    PfAction,
    Type,
    Subtype,
    Dir,
    Addr1,
    Addr2,
    Addr3,
    Addr4,
    Ra,
    Ta,
    Link,
    Geq,
    Leq,
    Neq,
    Id(String),
    Eid(Option<String>),
    Hid(String),
    Hid6(Option<String>),
    Aid(String),
    Lsh,
    Rsh,
    Len,
    Ipv6,
    Icmpv6,
    Ah,
    Esp,
    Vlan,
    Mpls,
    Pppoed,
    Pppoes,
    Geneve,
    Vxlan,
    Iso,
    Esis,
    Clnp,
    Isis,
    L1,
    L2,
    Iih,
    Lsp,
    Snp,
    Csnp,
    Psnp,
    Stp,
    Ipx,
    Netbeui,
    Lane,
    Llc,
    Metac,
    Bcc,
    Sc,
    Ilmic,
    Oamf4ec,
    Oamf4sc,
    Oam,
    Oamf4,
    Connectmsg,
    Metaconnect,
    Vpi,
    Vci,
    Radio,
    Fisu,
    Lssu,
    Msu,
    Hfisu,
    Hlssu,
    Hmsu,
    Sio,
    Opc,
    Dpc,
    Sls,
    Hsio,
    Hopc,
    Hdpc,
    Hsls,
    And,
    Or,
    Char(u8),
    LexError,
}

use Token::*;

/// The words of the first rules of scanner.l, in their order.
pub(super) static KEYWORDS: &[(&str, Token)] = &[
    ("dst", Dst),
    ("src", Src),
    ("link", Link),
    ("ether", Link),
    ("ppp", Link),
    ("slip", Link),
    ("fddi", Link),
    ("tr", Link),
    ("wlan", Link),
    ("arp", Arp),
    ("rarp", Rarp),
    ("ip", Ip),
    ("sctp", Sctp),
    ("tcp", Tcp),
    ("udp", Udp),
    ("icmp", Icmp),
    ("igmp", Igmp),
    ("igrp", Igrp),
    ("pim", Pim),
    ("vrrp", Vrrp),
    ("carp", Carp),
    ("radio", Radio),
    ("ip6", Ipv6),
    ("icmp6", Icmpv6),
    ("ah", Ah),
    ("esp", Esp),
    ("atalk", Atalk),
    ("aarp", Aarp),
    ("decnet", Decnet),
    ("lat", Lat),
    ("sca", Sca),
    ("moprc", Moprc),
    ("mopdl", Mopdl),
    ("iso", Iso),
    ("esis", Esis),
    ("es-is", Esis),
    ("isis", Isis),
    ("is-is", Isis),
    ("l1", L1),
    ("l2", L2),
    ("iih", Iih),
    ("lsp", Lsp),
    ("snp", Snp),
    ("csnp", Csnp),
    ("psnp", Psnp),
    ("clnp", Clnp),
    ("stp", Stp),
    ("ipx", Ipx),
    ("netbeui", Netbeui),
    ("host", Host),
    ("net", Net),
    ("mask", Netmask),
    ("port", Port),
    ("portrange", Portrange),
    ("proto", Proto),
    ("protochain", Protochain),
    ("gateway", Gateway),
    ("type", Type),
    ("subtype", Subtype),
    ("direction", Dir),
    ("dir", Dir),
    ("address1", Addr1),
    ("addr1", Addr1),
    ("address2", Addr2),
    ("addr2", Addr2),
    ("address3", Addr3),
    ("addr3", Addr3),
    ("address4", Addr4),
    ("addr4", Addr4),
    ("ra", Ra),
    ("ta", Ta),
    ("less", Less),
    ("greater", Greater),
    ("byte", Cbyte),
    ("broadcast", TkBroadcast),
    ("multicast", TkMulticast),
    ("and", And),
    ("&&", And),
    ("or", Or),
    ("||", Or),
    ("not", Char(b'!')),
    ("len", Len),
    ("length", Len),
    ("inbound", Inbound),
    ("outbound", Outbound),
    ("ifindex", Ifindex),
    ("vlan", Vlan),
    ("mpls", Mpls),
    ("pppoed", Pppoed),
    ("pppoes", Pppoes),
    ("geneve", Geneve),
    ("vxlan", Vxlan),
    ("lane", Lane),
    ("llc", Llc),
    ("metac", Metac),
    ("bcc", Bcc),
    ("oam", Oam),
    ("oamf4", Oamf4),
    ("oamf4ec", Oamf4ec),
    ("oamf4sc", Oamf4sc),
    ("sc", Sc),
    ("ilmic", Ilmic),
    ("vpi", Vpi),
    ("vci", Vci),
    ("connectmsg", Connectmsg),
    ("metaconnect", Metaconnect),
    ("on", PfIfname),
    ("ifname", PfIfname),
    ("rset", PfRset),
    ("ruleset", PfRset),
    ("rnr", PfRnr),
    ("rulenum", PfRnr),
    ("srnr", PfSrnr),
    ("subrulenum", PfSrnr),
    ("reason", PfReason),
    ("action", PfAction),
    ("fisu", Fisu),
    ("lssu", Lssu),
    ("lsu", Lssu),
    ("msu", Msu),
    ("hfisu", Hfisu),
    ("hlssu", Hlssu),
    ("hmsu", Hmsu),
    ("sio", Sio),
    ("opc", Opc),
    ("dpc", Dpc),
    ("sls", Sls),
    ("hsio", Hsio),
    ("hopc", Hopc),
    ("hdpc", Hdpc),
    ("hsls", Hsls),
];

/// The characters that are tokens by themselves.
const CHARS: &[u8] = b"+-*/%:[]!<>()&|^=";

/// The operators of two characters.
static PAIRS: &[(&str, Token)] = &[
    (">=", Geq),
    ("<=", Leq),
    ("!=", Neq),
    ("==", Char(b'=')),
    ("<<", Lsh),
    (">>", Rsh),
];

/// The names that stand for numbers, in the order of their rules.
const NUMBERS: &[(&str, u32)] = &[
    ("icmptype", 0),
    ("icmpcode", 1),
    ("icmp-echoreply", 0),
    ("icmp-unreach", 3),
    ("icmp-sourcequench", 4),
    ("icmp-redirect", 5),
    ("icmp-echo", 8),
    ("icmp-routeradvert", 9),
    ("icmp-routersolicit", 10),
    ("icmp-timxceed", 11),
    ("icmp-paramprob", 12),
    ("icmp-tstamp", 13),
    ("icmp-tstampreply", 14),
    ("icmp-ireq", 15),
    ("icmp-ireqreply", 16),
    ("icmp-maskreq", 17),
    ("icmp-maskreply", 18),
    ("icmp6type", 0),
    ("icmp6code", 1),
    ("icmp6-destinationunreach", 1),
    ("icmp6-packettoobig", 2),
    ("icmp6-timeexceeded", 3),
    ("icmp6-parameterproblem", 4),
    ("icmp6-echo", 128),
    ("icmp6-echoreply", 129),
    ("icmp6-multicastlistenerquery", 130),
    ("icmp6-multicastlistenerreportv1", 131),
    ("icmp6-multicastlistenerdone", 132),
    ("icmp6-routersolicit", 133),
    ("icmp6-routeradvert", 134),
    ("icmp6-neighborsolicit", 135),
    ("icmp6-neighboradvert", 136),
    ("icmp6-redirect", 137),
    ("icmp6-routerrenum", 138),
    ("icmp6-nodeinformationquery", 139),
    ("icmp6-nodeinformationresponse", 140),
    ("icmp6-ineighbordiscoverysolicit", 141),
    ("icmp6-ineighbordiscoveryadvert", 142),
    ("icmp6-multicastlistenerreportv2", 143),
    ("icmp6-homeagentdiscoveryrequest", 144),
    ("icmp6-homeagentdiscoveryreply", 145),
    ("icmp6-mobileprefixsolicit", 146),
    ("icmp6-mobileprefixadvert", 147),
    ("icmp6-certpathsolicit", 148),
    ("icmp6-certpathadvert", 149),
    ("icmp6-multicastrouteradvert", 151),
    ("icmp6-multicastroutersolicit", 152),
    ("icmp6-multicastrouterterm", 153),
    ("tcpflags", 13),
    ("tcp-fin", 0x01),
    ("tcp-syn", 0x02),
    ("tcp-rst", 0x04),
    ("tcp-push", 0x08),
    ("tcp-ack", 0x10),
    ("tcp-urg", 0x20),
    ("tcp-ece", 0x40),
    ("tcp-cwr", 0x80),
];

/// Sets the error of a compilation unless one is set already, like
/// `bpf_set_error` in gencode.c. The first error is the one that the
/// scanner found, and the syntax error that follows it is dropped. The
/// message is cut like the buffer of `PCAP_ERRBUF_SIZE` bytes cuts it.
pub(super) fn set_error(error: &mut Option<String>, mut message: String) {
    if error.is_none() {
        let mut end = message.len().min(255);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        *error = Some(message);
    }
}

/// A pattern of scanner.l. Matching gives every length that the pattern
/// can match, so that the scanner can take the longest one.
enum Re {
    Byte(u8),
    /// From `.1` to `.2` characters of a class.
    Class(fn(u8) -> bool, usize, usize),
    Seq(Vec<Re>),
    Alt(Vec<Re>),
    Plus(Box<Re>),
}

impl Re {
    /// Where the matches that start at `starts` end.
    fn ends(&self, s: &[u8], starts: &[usize]) -> Vec<usize> {
        let mut ends = Vec::new();
        match self {
            Re::Byte(byte) => ends.extend(
                starts
                    .iter()
                    .filter(|&&at| s.get(at) == Some(byte))
                    .map(|at| at + 1),
            ),
            Re::Class(class, min, max) => {
                for &at in starts {
                    if *min == 0 {
                        ends.push(at);
                    }
                    let mut count = 0;
                    while count < *max && s.get(at + count).is_some_and(|&c| class(c)) {
                        count += 1;
                        if count >= *min {
                            ends.push(at + count);
                        }
                    }
                }
            }
            Re::Seq(parts) => {
                ends = starts.to_vec();
                for part in parts {
                    ends = part.ends(s, &ends);
                }
            }
            Re::Alt(alternatives) => {
                for alternative in alternatives {
                    ends.extend(alternative.ends(s, starts));
                }
            }
            Re::Plus(inner) => {
                let mut next = inner.ends(s, starts);
                while !next.is_empty() {
                    ends.extend(&next);
                    next = inner.ends(s, &next);
                    next.retain(|end| !ends.contains(end));
                }
            }
        }
        ends.sort_unstable();
        ends.dedup();
        ends
    }

    /// The length of the longest match at the start of `s`, 0 for none.
    fn longest(&self, s: &[u8]) -> usize {
        self.ends(s, &[0]).last().copied().unwrap_or(0)
    }
}

const MANY: usize = usize::MAX;

fn hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn decimal(c: u8) -> bool {
    c.is_ascii_digit()
}

/// `N`, a number in decimal or in hex.
fn number() -> Re {
    Re::Alt(vec![
        Re::Class(decimal, 1, MANY),
        Re::Seq(vec![
            Re::Byte(b'0'),
            Re::Alt(vec![Re::Byte(b'X'), Re::Byte(b'x')]),
            Re::Class(hex, 1, MANY),
        ]),
    ])
}

/// A sequence written like the macros of scanner.l, with `{N}`, `{B}`,
/// `{B2}` and `{W}` and plain characters, where `\` quotes the next one.
fn sequence(text: &str) -> Re {
    let mut parts = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some((name, tail)) = rest.strip_prefix('{').and_then(|r| r.split_once('}')) {
            parts.push(match name {
                "N" => number(),
                "B" => Re::Class(hex, 1, 2),
                "B2" => Re::Class(hex, 4, 4),
                _ => Re::Class(hex, 1, 4),
            });
            rest = tail;
        } else {
            let quoted = rest.strip_prefix('\\').unwrap_or(rest);
            let mut chars = quoted.chars();
            if let Some(c) = chars.next() {
                parts.push(Re::Byte(c as u8));
            }
            rest = chars.as_str();
        }
    }
    Re::Seq(parts)
}

fn alternatives(texts: &[&str]) -> Re {
    Re::Alt(texts.iter().map(|text| sequence(text)).collect())
}

/// The bodies of the macros `V680` to `V6004` of scanner.l, which `V6`
/// joins. A `::` stands for at least one group of zeros.
fn ipv6_macros() -> Vec<String> {
    let groups = |count: usize| vec!["{W}"; count].join(":");
    let mut texts = vec![groups(8)];
    for total in (0..8).rev() {
        for before in 0..=total {
            texts.push(format!("{}::{}", groups(before), groups(total - before)));
        }
    }
    let ipv4 = r"{N}\.{N}\.{N}\.{N}";
    texts.push(format!("{}:{ipv4}", groups(6)));
    for total in (0..6).rev() {
        for before in 0..=total {
            let after = total - before;
            let colon = if after > 0 { ":" } else { "" };
            texts.push(format!(
                "{}::{}{colon}{ipv4}",
                groups(before),
                groups(after)
            ));
        }
    }
    texts
}

/// The patterns of the rules that are not plain words.
struct Patterns {
    aid: Re,
    mac: Re,
    number: Re,
    hid: Re,
    ipv6: Re,
    bad_mac: Re,
    id: Re,
    escaped: Re,
}

impl Patterns {
    fn new() -> Patterns {
        let colons = || Re::Plus(Box::new(Re::Byte(b':')));
        let alphanumeric = |c: u8| c.is_ascii_alphanumeric();
        Patterns {
            aid: sequence("${B}"),
            mac: alternatives(&[
                "{B}:{B}:{B}:{B}:{B}:{B}",
                r"{B}\-{B}\-{B}\-{B}\-{B}\-{B}",
                r"{B}\.{B}\.{B}\.{B}\.{B}\.{B}",
                r"{B2}\.{B2}\.{B2}",
                "{B2}{B2}{B2}",
            ]),
            number: number(),
            hid: alternatives(&[r"{N}\.{N}", r"{N}\.{N}\.{N}", r"{N}\.{N}\.{N}\.{N}"]),
            ipv6: Re::Alt(ipv6_macros().iter().map(|text| sequence(text)).collect()),
            // `{B}:+({B}:+)+`
            bad_mac: Re::Seq(vec![
                Re::Class(hex, 1, 2),
                colons(),
                Re::Plus(Box::new(Re::Seq(vec![Re::Class(hex, 1, 2), colons()]))),
            ]),
            // `[A-Za-z0-9]([-_.A-Za-z0-9]*[.A-Za-z0-9])?`
            id: Re::Seq(vec![
                Re::Class(alphanumeric, 1, 1),
                Re::Alt(vec![
                    Re::Seq(Vec::new()),
                    Re::Seq(vec![
                        Re::Class(
                            |c| c.is_ascii_alphanumeric() || b"-_.".contains(&c),
                            0,
                            MANY,
                        ),
                        Re::Class(|c| c.is_ascii_alphanumeric() || c == b'.', 1, 1),
                    ]),
                ]),
            ]),
            // `"\\"[^ !()\n\t]+`
            escaped: Re::Seq(vec![
                Re::Byte(b'\\'),
                Re::Class(|c| !b" !()\n\t".contains(&c), 1, MANY),
            ]),
        }
    }
}

/// The rule that matched, in the order of scanner.l.
#[derive(Clone, Copy)]
enum Rule {
    Fixed(&'static Token),
    Space,
    Char(u8),
    Aid,
    Mac,
    Number,
    Hid,
    Ipv6,
    BadMac,
    Named(u32),
    Id,
    Escaped,
    Any,
}

/// The scanner of one filter expression.
pub struct Scanner<'a> {
    text: &'a [u8],
    at: usize,
    patterns: Patterns,
}

impl<'a> Scanner<'a> {
    pub fn new(text: &'a [u8]) -> Scanner<'a> {
        Scanner {
            text,
            at: 0,
            patterns: Patterns::new(),
        }
    }

    /// The rule for the start of `rest` and the length of its match.
    fn rule(&self, rest: &[u8]) -> (Rule, usize) {
        let mut best = (Rule::Any, 0);
        let mut consider = |rule, len| {
            if len > best.1 {
                best = (rule, len);
            }
        };
        for (word, token) in KEYWORDS {
            if rest.starts_with(word.as_bytes()) {
                consider(Rule::Fixed(token), word.len());
            }
        }
        if let Some(&c) = rest.first() {
            if b" \r\n\t".contains(&c) {
                consider(Rule::Space, 1);
            }
            if CHARS.contains(&c) {
                consider(Rule::Char(c), 1);
            }
        }
        for (pair, token) in PAIRS {
            if rest.starts_with(pair.as_bytes()) {
                consider(Rule::Fixed(token), 2);
            }
        }
        let p = &self.patterns;
        consider(Rule::Aid, p.aid.longest(rest));
        consider(Rule::Mac, p.mac.longest(rest));
        consider(Rule::Number, p.number.longest(rest));
        consider(Rule::Hid, p.hid.longest(rest));
        consider(Rule::Ipv6, p.ipv6.longest(rest));
        consider(Rule::BadMac, p.bad_mac.longest(rest));
        for &(name, value) in NUMBERS {
            if rest.starts_with(name.as_bytes()) {
                consider(Rule::Named(value), name.len());
            }
        }
        consider(Rule::Id, p.id.longest(rest));
        consider(Rule::Escaped, p.escaped.longest(rest));
        consider(Rule::Any, 1);
        best
    }

    /// The next token, or `None` at the end. An error found on the way is
    /// set in `error`, and the token that follows it stops the parse.
    pub fn lex(&mut self, error: &mut Option<String>) -> Option<Token> {
        loop {
            let rest = self.text.get(self.at..).filter(|rest| !rest.is_empty())?;
            let (rule, len) = self.rule(rest);
            let text = rest.get(..len).unwrap_or(rest);
            self.at += len;
            let string = || String::from_utf8_lossy(text).into_owned();
            return Some(match rule {
                Rule::Space => continue,
                Rule::Fixed(token) => token.clone(),
                Rule::Char(c) => Char(c),
                Rule::Aid => Aid(string()),
                Rule::Mac => Eid(Some(string())),
                Rule::Number => stou(text, error),
                Rule::Hid => Hid(string()),
                Rule::Ipv6 => {
                    let address = string();
                    if address.parse::<Ipv6Addr>().is_ok() {
                        Hid6(Some(address))
                    } else {
                        set_error(error, format!("invalid IPv6 address {address}"));
                        Hid6(None)
                    }
                }
                Rule::BadMac => {
                    set_error(error, format!("invalid Ethernet address {}", string()));
                    Eid(None)
                }
                Rule::Named(value) => Num(value),
                Rule::Id => Id(string()),
                Rule::Escaped => {
                    Id(String::from_utf8_lossy(text.get(1..).unwrap_or(text)).into_owned())
                }
                Rule::Any => LexError,
            });
        }
    }
}

/// Why a string is not a number. scanner.l, stoulen_ret.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotANumber {
    Octal,
    Hex,
    Decimal,
    /// The message of the error, already made.
    Overflow(String),
}

/// The value of a number in decimal, in octal after `0` or in hex after
/// `0x`. scanner.l, stoulen.
pub(super) fn stoulen(text: &[u8]) -> Result<u32, NotANumber> {
    let (radix, digits, wrong, base) = match text {
        [b'0', b'x' | b'X', rest @ ..] => (16, rest, NotANumber::Hex, "hexadecimal"),
        [b'0', rest @ ..] => (8, rest, NotANumber::Octal, "octal"),
        _ => (10, text, NotANumber::Decimal, "decimal"),
    };
    let mut n: u32 = 0;
    for &c in digits {
        let Some(digit) = char::from(c).to_digit(radix) else {
            return Err(wrong);
        };
        n = match n.checked_mul(radix).and_then(|n| n.checked_add(digit)) {
            Some(n) => n,
            None => {
                let shown = String::from_utf8_lossy(text);
                let message = format!("{base} number {shown} overflows 32 bits");
                return Err(NotANumber::Overflow(message));
            }
        };
    }
    Ok(n)
}

/// The token for a number. scanner.l, stou.
fn stou(text: &[u8], error: &mut Option<String>) -> Token {
    let text_shown = String::from_utf8_lossy(text);
    let message = match stoulen(text) {
        Ok(n) => return Num(n),
        Err(NotANumber::Octal) => format!("number {text_shown} contains non-octal digit"),
        Err(NotANumber::Hex) => format!("number {text_shown} contains non-hex digit"),
        Err(NotANumber::Decimal) => format!("number {text_shown} contains non-decimal digit"),
        Err(NotANumber::Overflow(message)) => message,
    };
    set_error(error, message);
    LexError
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// The tokens of `text` and the error, if any.
    fn lex(text: &str) -> (Vec<Token>, Option<String>) {
        let mut scanner = Scanner::new(text.as_bytes());
        let mut error = None;
        let mut tokens = Vec::new();
        while let Some(token) = scanner.lex(&mut error) {
            tokens.push(token);
        }
        (tokens, error)
    }

    fn tokens(text: &str) -> Vec<Token> {
        let (tokens, error) = lex(text);
        assert_eq!(error, None, "{text}");
        tokens
    }

    fn id(text: &str) -> Token {
        Id(text.to_string())
    }

    #[test]
    fn words_are_keywords_or_names() {
        assert_eq!(
            tokens("host hosts\tes-is is-isx not ip6 ipx"),
            [Host, id("hosts"), Esis, id("is-isx"), Char(b'!'), Ipv6, Ipx]
        );
        assert_eq!(tokens("ether wlan tr"), [Link, Link, Link]);
        // A name with a backslash is never a keyword.
        assert_eq!(tokens(r"\host \a:b"), [id("host"), id("a:b")]);
        // A name ends with a letter, a digit or a dot.
        assert_eq!(
            tokens("a-b- x_"),
            [id("a-b"), Char(b'-'), id("x"), LexError]
        );
    }

    #[test]
    fn names_of_numbers_are_numbers() {
        assert_eq!(
            tokens("tcp-syn tcp-synx icmp6-echo icmp6 tcpflags icmp-echoreply"),
            [Num(2), id("tcp-synx"), Num(128), Icmpv6, Num(13), Num(0)]
        );
    }

    #[test]
    fn operators_take_the_longest_match() {
        assert_eq!(
            tokens(">= > << ! != == = && & || |"),
            [
                Geq,
                Char(b'>'),
                Lsh,
                Char(b'!'),
                Neq,
                Char(b'='),
                Char(b'='),
                And,
                Char(b'&'),
                Or,
                Char(b'|')
            ]
        );
        assert_eq!(
            tokens("ip[0:2]&0xf0"),
            [
                Ip,
                Char(b'['),
                Num(0),
                Char(b':'),
                Num(2),
                Char(b']'),
                Char(b'&'),
                Num(0xf0)
            ]
        );
    }

    #[test]
    fn numbers_are_decimal_octal_or_hex() {
        assert_eq!(
            tokens("10 0x1F 0X1f 017 0 4294967295"),
            [Num(10), Num(31), Num(31), Num(15), Num(0), Num(u32::MAX)]
        );
        // Letters after digits make a name.
        assert_eq!(tokens("1e 0x 0xg"), [id("1e"), id("0x"), id("0xg")]);
    }

    #[test]
    fn wrong_numbers_stop_the_parse() {
        let error = |text: &str| {
            let (tokens, error) = lex(text);
            assert_eq!(tokens, [LexError], "{text}");
            error.expect("an error")
        };
        assert_eq!(error("08"), "number 08 contains non-octal digit");
        // scanner.l of libpcap 1.11.1, FORMAT_OVERFLOWS_32_BITS.
        assert_eq!(
            error("4294967296"),
            "decimal number 4294967296 overflows 32 bits"
        );
        assert_eq!(
            error("42949672960"),
            "decimal number 42949672960 overflows 32 bits"
        );
        assert_eq!(
            error("0x100000000"),
            "hexadecimal number 0x100000000 overflows 32 bits"
        );
        assert_eq!(
            error("0x1000000000"),
            "hexadecimal number 0x1000000000 overflows 32 bits"
        );
        assert_eq!(
            error("0400000000000"),
            "octal number 0400000000000 overflows 32 bits"
        );
        assert_eq!(stoulen(b"0x1g"), Err(NotANumber::Hex));
        assert_eq!(stoulen(b"1g"), Err(NotANumber::Decimal));
    }

    #[test]
    fn addresses_have_their_tokens() {
        assert_eq!(
            tokens("10.0.0.1 10.1 1.2.3.4.5 $1f"),
            [
                Hid("10.0.0.1".into()),
                Hid("10.1".into()),
                id("1.2.3.4.5"),
                Aid("$1f".into())
            ]
        );
        let eid = |text: &str| Eid(Some(text.into()));
        // A MAC address wins over a name and a number of the same length.
        assert_eq!(
            tokens("00:11:22:33:44:55 00-11-22-33-44-55 1.2.3.4.5.6 0011.2233.4455 001122334455"),
            [
                eid("00:11:22:33:44:55"),
                eid("00-11-22-33-44-55"),
                eid("1.2.3.4.5.6"),
                eid("0011.2233.4455"),
                eid("001122334455")
            ]
        );
        let hid6 = |text: &str| Hid6(Some(text.into()));
        assert_eq!(
            tokens(
                "::1 fe80::1 1:2:3:4:5:6:7:8 1:2:3:4:5:6:7:: :: ::ffff:1.2.3.4 1:2:3:4:5:6:1.2.3.4"
            ),
            [
                hid6("::1"),
                hid6("fe80::1"),
                hid6("1:2:3:4:5:6:7:8"),
                hid6("1:2:3:4:5:6:7::"),
                hid6("::"),
                hid6("::ffff:1.2.3.4"),
                hid6("1:2:3:4:5:6:1.2.3.4")
            ]
        );
    }

    #[test]
    fn wrong_addresses_set_errors() {
        assert_eq!(
            lex("::1.2.3.400 ::"),
            (
                vec![Hid6(None), Hid6(Some("::".into()))],
                Some("invalid IPv6 address ::1.2.3.400".into())
            )
        );
        assert_eq!(
            lex("00:11:22 x"),
            (
                vec![Eid(None), Num(22), id("x")],
                Some("invalid Ethernet address 00:11:".into())
            )
        );
        // The first error stays.
        assert_eq!(
            lex("08 09").1,
            Some("number 08 contains non-octal digit".into())
        );
        // A character outside the rules stops the parse with no message.
        assert_eq!(lex("ip @"), (vec![Ip, LexError], None));
    }

    /// The text of scanner.l.
    fn scanner_l() -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read_to_string(root.join("upstream-libpcap-1.11.1/scanner.l")).expect("scanner.l")
    }

    /// Compares the words with the first rules of scanner.l.
    #[test]
    fn keywords_match_the_rules_of_libpcap() {
        let source = scanner_l();
        let rules = source.split("\n%%\n").nth(1).expect("the rules");
        let mut words = Vec::new();
        for line in rules.lines() {
            if line.starts_with("[ ") {
                break;
            }
            let Some((pattern, action)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let Some(name) = action.trim().strip_prefix("return ") else {
                continue;
            };
            let name = name.trim_end_matches(';').replace('_', "");
            // A quoted word like `"||"` is one word.
            let mut rest = pattern;
            while !rest.is_empty() {
                let (word, tail) = match rest.strip_prefix('"') {
                    Some(quoted) => quoted.split_once('"').expect("a closing quote"),
                    None => rest.split_once('|').unwrap_or((rest, "")),
                };
                words.push((word.to_string(), name.clone()));
                rest = tail.strip_prefix('|').unwrap_or(tail);
            }
        }
        let ours: Vec<(String, String)> = KEYWORDS
            .iter()
            .map(|(word, token)| {
                let name = match token {
                    Char(b'!') => "'!'".to_string(),
                    _ => format!("{token:?}").to_uppercase(),
                };
                (word.to_string(), name)
            })
            .collect();
        assert_eq!(words, ours);
    }

    /// Compares the names of numbers with their rules in scanner.l.
    #[test]
    fn names_of_numbers_match_the_rules_of_libpcap() {
        let source = scanner_l();
        let mut names = Vec::new();
        for line in source.lines() {
            let Some((name, action)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let Some(value) = action.trim().strip_prefix("{ yylval->h = ") else {
                continue;
            };
            let value = value.split(';').next().expect("a value");
            let value = match value.strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => value.parse(),
            };
            names.push((name.to_string(), value.expect("a number")));
        }
        let ours: Vec<(String, u32)> = NUMBERS
            .iter()
            .map(|&(name, value)| (name.to_string(), value))
            .collect();
        assert_eq!(names, ours);
    }

    /// Compares the forms of IPv6 addresses with the macros of scanner.l.
    #[test]
    fn ipv6_forms_match_the_macros_of_libpcap() {
        let source = scanner_l();
        let macros: Vec<String> = source
            .lines()
            .filter(|line| line.starts_with("V6") && !line.starts_with("V6\t"))
            .filter_map(|line| line.split_whitespace().nth(1))
            .map(str::to_string)
            .collect();
        assert_eq!(macros, ipv6_macros());
    }
}
