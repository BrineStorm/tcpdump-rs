// Copyright (c) 1990, 1993, 1994, 1995, 1996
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

//! The ethers file as libpcap reads it for tcpdump on systems without
//! `ether_ntohost`, after etherent.c, pcap_next_etherent.

/// The longest name that libpcap keeps, `sizeof(e.name) - 1` of
/// `struct pcap_etherent`.
const NAME_SIZE: usize = 121;

/// The ethers file, read like fopen with mode "r". The original opens
/// `/etc/ethers`, which on Windows is a folder at the root of the current
/// drive that any user may create, so there the port reads the one in the
/// system folder next to hosts and services.
pub fn read_ethers() -> Option<Vec<u8>> {
    if cfg!(windows) {
        let data = std::fs::read(super::nametoaddr::windows_etc_path("ethers")).ok()?;
        Some(crate::getservent::text_mode(&data))
    } else {
        std::fs::read("/etc/ethers").ok()
    }
}

/// The address of the first entry with exactly the name.
/// nametoaddr.c, pcap_ether_hostton.
pub fn hostton(text: &[u8], name: &str) -> Option<[u8; 6]> {
    etherents(text)
        .into_iter()
        .find(|(_, n)| n == name.as_bytes())
        .map(|(addr, _)| addr)
}

/// The entries of an ethers file in its order, each a MAC address and a
/// name. The file ends at the first entry that runs into its end.
pub fn etherents(text: &[u8]) -> Vec<([u8; 6], Vec<u8>)> {
    let mut file = File { text, at: 0 };
    std::iter::from_fn(|| next_etherent(&mut file)).collect()
}

/// A file read one byte at a time, like `getc`. None stands for `EOF`.
struct File<'a> {
    text: &'a [u8],
    at: usize,
}

impl File<'_> {
    fn getc(&mut self) -> Option<u8> {
        let c = self.text.get(self.at).copied()?;
        self.at += 1;
        Some(c)
    }

    /// Skips blanks and carriage returns. etherent.c, skip_space.
    fn skip_space(&mut self) -> Option<u8> {
        loop {
            let c = self.getc()?;
            if !matches!(c, b' ' | b'\t' | b'\r') {
                return Some(c);
            }
        }
    }

    /// Skips to the line feed. etherent.c, skip_line.
    fn skip_line(&mut self) -> Option<u8> {
        loop {
            if self.getc()? == b'\n' {
                return Some(b'\n');
            }
        }
    }
}

/// A hexadecimal digit as a number. Other bytes count from `A` like in
/// etherent.c, xdtoi.
fn xdtoi(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c.wrapping_sub(b'A').wrapping_add(10),
    }
}

fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// The next entry. etherent.c, pcap_next_etherent. The address starts at
/// zero once for each call, so a line skipped halfway leaves its bytes to
/// a shorter address on a later line.
fn next_etherent(file: &mut File) -> Option<([u8; 6], Vec<u8>)> {
    let mut addr = [0u8; 6];
    loop {
        let mut c = file.skip_space()?;
        if c == b'\n' {
            continue;
        }
        // A comment or a line that does not start with an address.
        if !c.is_ascii_hexdigit() {
            file.skip_line()?;
            continue;
        }
        for byte in &mut addr {
            let mut d = xdtoi(c);
            c = file.getc()?;
            if c.is_ascii_hexdigit() {
                d = (d << 4) | xdtoi(c);
                c = file.getc()?;
            }
            *byte = d;
            if c != b':' {
                break;
            }
            c = file.getc()?;
        }
        if !is_blank(c) {
            file.skip_line()?;
            continue;
        }
        // After a line feed the name comes from the next line.
        c = file.skip_space()?;
        if c == b'\n' {
            continue;
        }
        if c == b'#' {
            file.skip_line()?;
            continue;
        }
        let mut name = Vec::new();
        loop {
            name.push(c);
            c = file.getc()?;
            if is_blank(c) || name.len() == NAME_SIZE {
                break;
            }
        }
        if c != b'\n' {
            file.skip_line();
        }
        // tcpdump copies the name with strdup.
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        name.truncate(end);
        return Some((addr, name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(text: &[u8]) -> Vec<([u8; 6], String)> {
        etherents(text)
            .into_iter()
            .map(|(addr, name)| (addr, String::from_utf8(name).unwrap()))
            .collect()
    }

    fn one(addr: [u8; 6], name: &str) -> Vec<([u8; 6], String)> {
        vec![(addr, name.into())]
    }

    #[test]
    fn lines_give_an_address_and_a_name() {
        let text = b"# hosts\n\n00:1B:2c:3d:4e:5f\thost1 junk\r\n  0:1:2:3:4:5 host2#x\n";
        let mut expected = one([0, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f], "host1");
        expected.extend(one([0, 1, 2, 3, 4, 5], "host2#x"));
        assert_eq!(entries(text), expected);
    }

    /// strcmp in pcap_ether_hostton, and the first entry wins.
    #[test]
    fn hostton_takes_the_first_entry_with_exactly_the_name() {
        let text = b"0:0:0:0:0:1 host\n0:0:0:0:0:2 host\n0:0:0:0:0:3 HOST2\n";
        assert_eq!(hostton(text, "host"), Some([0, 0, 0, 0, 0, 1]));
        assert_eq!(hostton(text, "HOST2"), Some([0, 0, 0, 0, 0, 3]));
        assert_eq!(hostton(text, "host2"), None);
        assert_eq!(hostton(text, "hos"), None);
    }

    #[test]
    fn broken_lines_are_read_like_in_libpcap() {
        // The end of the file inside an entry loses it.
        assert_eq!(entries(b"0:1:2:3:4:5 host"), vec![]);
        // A comment after the address.
        assert_eq!(entries(b"0:1:2:3:4:5 # host\n"), vec![]);
        // Junk right after the address skips the line.
        assert_eq!(entries(b"0:1:2:3:4:5x host\n"), vec![]);
        // A short address keeps zeros, or the bytes of a skipped line.
        assert_eq!(
            entries(b"aa:bb name\n"),
            one([0xaa, 0xbb, 0, 0, 0, 0], "name")
        );
        assert_eq!(
            entries(b"1:2:3x\naa name\n"),
            one([0xaa, 2, 3, 0, 0, 0], "name")
        );
        // A byte after a colon need not be a digit.
        assert_eq!(entries(b"aa:g b\n"), one([0xaa, 48, 0, 0, 0, 0], "b"));
        // A line feed after the address takes the name from the next line.
        assert_eq!(
            entries(b"0:1:2:3:4:5\nhost x\n"),
            one([0, 1, 2, 3, 4, 5], "host")
        );
        // Seven bytes end the address at the sixth.
        assert_eq!(entries(b"1:2:3:4:5:6:7 h\n"), vec![]);
    }

    #[test]
    fn names_are_cut_at_121_bytes_and_at_a_nul() {
        let mut text = b"0:0:0:0:0:1 ".to_vec();
        text.extend([b'n'; 130]);
        text.extend(b"\n0:0:0:0:0:2 a\0b\n");
        let got = entries(&text);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1.len(), 121);
        assert_eq!(got[1], ([0, 0, 0, 0, 0, 2], "a".into()));
    }
}
