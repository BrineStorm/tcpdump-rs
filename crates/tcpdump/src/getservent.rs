// Copyright (c) 1983, 1993	The Regents of the University of California.
// Copyright (c) 1993 Digital Equipment Corporation.
// Copyright (c) 2012 G. Vanem <gvanem@yahoo.no>.
// Copyright (c) 2017 Ali Abdulkadir <autostart.ini@gmail.com>.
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
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//	This product includes software developed by the University of
//	California, Berkeley and its contributors.
// 4. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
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

//! The services file as tcpdump for Windows reads it, after
//! missing/getservent.c. The C library of Windows has no getservent, so the
//! original brings this one. Other systems ask their C library.

#![cfg_attr(not(windows), allow(dead_code))]

use tcpdump_sys::Service;

/// `BUFSIZ` of the C library of Windows. fgets reads at most one byte less
/// than that, and a longer line goes on as the next one.
const BUFSIZ: usize = 512;

/// The services file. getservent.c, etc_path takes a file named `services`
/// in the current directory when there is one, and else the one under
/// `%SYSTEMROOT%`.
#[cfg(windows)]
pub fn services() -> Vec<Service> {
    const LOCAL: &str = "services";
    let path = match std::env::var_os("SYSTEMROOT") {
        Some(root) if std::fs::File::open(LOCAL).is_err() => {
            let mut path = root;
            path.push("\\System32\\drivers\\etc\\services");
            std::path::PathBuf::from(path)
        }
        _ => std::path::PathBuf::from(LOCAL),
    };
    std::fs::read(path)
        .map(|data| parse(&text_mode(&data)))
        .unwrap_or_default()
}

/// What fopen with mode "r" gives on Windows. A carriage return before a
/// line feed goes away, and Ctrl+Z ends the file.
pub(crate) fn text_mode(data: &[u8]) -> Vec<u8> {
    let end = data.iter().position(|&b| b == 0x1a).unwrap_or(data.len());
    let data = data.get(..end).unwrap_or_default();
    let mut text = Vec::with_capacity(data.len());
    let mut bytes = data.iter().peekable();
    while let Some(&b) = bytes.next() {
        if b == b'\r' && bytes.peek() == Some(&&b'\n') {
            continue;
        }
        text.push(b);
    }
    text
}

/// The entries of the file, in its order. getservent.c, getservent.
fn parse(text: &[u8]) -> Vec<Service> {
    let mut services = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        // fgets stops after a line feed or before the buffer is full.
        let limit = rest.len().min(BUFSIZ - 1);
        let len = match rest.iter().take(limit).position(|&b| b == b'\n') {
            Some(at) => at + 1,
            None => limit,
        };
        let (line, after) = rest.split_at(len);
        rest = after;
        // The string ends at a NUL in the line.
        let line = line.split(|&b| b == 0).next().unwrap_or_default();
        if let Some(service) = entry(line) {
            services.push(service);
        }
    }
    services
}

/// One entry from a line. Lines without a line feed or a `#`, comments,
/// and lines without a blank after the name or without a `/` or `,` after
/// the port are skipped.
fn entry(line: &[u8]) -> Option<Service> {
    if line.first() == Some(&b'#') {
        return None;
    }
    let end = line.iter().position(|&b| b == b'#' || b == b'\n')?;
    let line = line.get(..end)?;
    let blank = |b: &u8| *b == b' ' || *b == b'\t';
    let name_end = line.iter().position(blank)?;
    let (name, rest) = line.split_at(name_end);
    let rest = rest.get(1..)?;
    let rest = rest.get(rest.iter().take_while(|b| blank(b)).count()..)?;
    let slash = rest.iter().position(|&b| b == b',' || b == b'/')?;
    let (port, rest) = rest.split_at(slash);
    let proto = rest.get(1..)?;
    let proto = proto.split(blank).next().unwrap_or_default();
    Some(Service {
        name: name.to_vec(),
        // `(u_short)atoi(p)`.
        port: atoi(port) as u16,
        proto: proto.to_vec(),
    })
}

/// `atoi` of the C library of Windows, which gives `INT_MAX` or `INT_MIN`
/// when the number does not fit.
fn atoi(text: &[u8]) -> i32 {
    let space = |b: &&u8| matches!(**b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut bytes = text.iter().skip_while(space).peekable();
    let negative = match bytes.peek() {
        Some(b'-') => {
            bytes.next();
            true
        }
        Some(b'+') => {
            bytes.next();
            false
        }
        _ => false,
    };
    let mut value: i64 = 0;
    for b in bytes.take_while(|b| b.is_ascii_digit()) {
        value = (value * 10 + i64::from(b - b'0')).min(i64::from(i32::MAX) + 1);
    }
    let value = if negative { -value } else { value };
    i32::try_from(value).unwrap_or(if negative { i32::MIN } else { i32::MAX })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(text: &[u8]) -> Vec<(String, u16, String)> {
        parse(text)
            .into_iter()
            .map(|s| {
                (
                    String::from_utf8(s.name).unwrap(),
                    s.port,
                    String::from_utf8(s.proto).unwrap(),
                )
            })
            .collect()
    }

    fn one(name: &str, port: u16, proto: &str) -> Vec<(String, u16, String)> {
        vec![(name.into(), port, proto.into())]
    }

    #[test]
    fn lines_give_name_port_and_protocol() {
        // The format of the services file of Windows.
        let text =
            b"echo                7/tcp\nqotd               17/tcp    quote  #Quote of the day\n";
        let mut expected = one("echo", 7, "tcp");
        expected.extend(one("qotd", 17, "tcp"));
        assert_eq!(entries(text), expected);
        assert_eq!(entries(b"x\t\t 53,udp domain\n"), one("x", 53, "udp"));
    }

    #[test]
    fn broken_lines_are_skipped_like_in_the_original() {
        assert_eq!(entries(b"# comment 1/tcp\n"), vec![]);
        assert_eq!(entries(b"echo 7/tcp"), vec![], "no line feed");
        assert_eq!(entries(b"echo\n"), vec![], "no blank after the name");
        assert_eq!(entries(b"echo 7\n"), vec![], "no slash");
        assert_eq!(entries(b"\n"), vec![]);
        // A line without a line feed counts when it has a comment.
        assert_eq!(entries(b"echo 7/tcp #x"), one("echo", 7, "tcp"));
        // A blank at the start gives an empty name.
        assert_eq!(entries(b" echo 7/tcp\n"), one("", 0, "tcp"));
        // The string ends at a NUL.
        assert_eq!(entries(b"echo 7/tcp\0x\n"), vec![]);
    }

    #[test]
    fn ports_are_cut_to_16_bits() {
        assert_eq!(entries(b"a 65537/tcp\n"), one("a", 1, "tcp"));
        assert_eq!(entries(b"a -1/tcp\n"), one("a", 65535, "tcp"));
        assert_eq!(entries(b"a x/tcp\n"), one("a", 0, "tcp"));
        assert_eq!(entries(b"a 99999999999/tcp\n"), one("a", 0xffff, "tcp"));
    }

    #[test]
    fn long_lines_go_on_as_the_next_line() {
        let mut text = vec![b'a'; BUFSIZ - 1];
        text.extend(b"b 9/udp\n");
        assert_eq!(entries(&text), one("b", 9, "udp"));
    }

    #[test]
    fn the_text_mode_of_windows_drops_carriage_returns_before_line_feeds() {
        assert_eq!(text_mode(b"a\r\nb\rc\x1ad\n"), b"a\nb\rc");
    }

    #[cfg(windows)]
    #[test]
    fn the_file_of_the_system_names_the_common_ports() {
        let services = services();
        let known = |name: &[u8], port, proto: &[u8]| {
            services
                .iter()
                .any(|s| s.name == name && s.port == port && s.proto == proto)
        };
        assert!(known(b"http", 80, b"tcp"));
        assert!(known(b"domain", 53, b"udp"));
    }
}
