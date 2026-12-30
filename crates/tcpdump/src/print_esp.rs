//	$NetBSD: print-ah.c,v 1.4 1996/05/20 00:41:16 fvdl Exp $
//
// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994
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
//
// Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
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

//! The Encapsulated Security Payload of RFC 1827 and RFC 2406. print-esp.c.
//!
//! The original decrypts the payload with the secrets of `-E` when it is
//! built with libcrypto. The tests run such a build, and so does the port.
//! It decrypts every cipher that libcrypto names, also those of the legacy
//! provider of OpenSSL 3, like OpenSSL with that provider loaded. See issue
//! 1466 of tcpdump for the original without it.

#![deny(clippy::indexing_slicing)]

use std::fs;
use std::io;

use crate::evp::Cipher;
use crate::extract::{after, get_array, get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Stop, nd_print};
use crate::pcap::errno_text;
use crate::print_ip_demux::ip_demux_print;
use crate::util_print::{nd_print_trunc, os_string};
use crate::{S_ERR_ND_ESP_SECRET, S_ERR_ND_OPEN_FILE};

/// struct newesp, the SPI and the sequence number before the payload.
struct NewEsp;

impl NewEsp {
    const SPI: usize = 0;
    const SEQ: usize = 4;
    const SIZE: usize = 8;
}

/// The size of the secret of a security association, `sa_list.secret`.
const SECRET_LEN: usize = 256;

/// The longest line of a file of secrets, the buffer of fgets in
/// esp_print_decode_onesecret less the byte it keeps free and the NUL.
const FILE_LINE_LEN: usize = 1022;

/// How deep files of secrets may name other files.
const MAX_FILE_DEPTH: usize = 16;

/// How many files of secrets are read in all from the third level down.
/// The files that one file names are read whatever their number.
const MAX_FILES: usize = 1000;

/// The files of secrets that are open around a line, and those read so far.
#[derive(Default)]
struct SecretFiles {
    depth: usize,
    /// Those from the third level down.
    read: usize,
}

/// The destination address of a security association, none for the
/// default one and IKEv2.
#[derive(Clone, Copy, PartialEq)]
enum Daddr {
    None,
    V4([u8; 4]),
    V6([u8; 16]),
}

/// The cipher and the key of a security association, what
/// espprint_decode_encalgo fills in.
#[derive(Clone)]
struct Key {
    cipher: Cipher,
    authlen: usize,
    secret: [u8; SECRET_LEN],
}

/// struct sa_list, one security association.
#[derive(Clone)]
struct Sa {
    daddr: Daddr,
    spi: u32,
    /// The side and the SPIs of an IKEv2 SA, zero for ESP.
    initiator: bool,
    spii: [u8; 8],
    spir: [u8; 8],
    key: Key,
}

/// The security associations from `-E`, `ndo_sa_list_head` and
/// `ndo_sa_default`. The original puts each new one at the head, so the
/// search goes from the last one.
#[derive(Default)]
pub(crate) struct SaList {
    sas: Vec<Sa>,
    default: Option<usize>,
}

impl SaList {
    pub(crate) fn is_empty(&self) -> bool {
        self.sas.is_empty()
    }

    /// esp_print_addsa. The last default one wins.
    fn add(&mut self, sa: Sa, default: bool) {
        if default {
            self.default = Some(self.sas.len());
        }
        self.sas.push(sa);
    }

    fn find(&self, matches: impl Fn(&Sa) -> bool) -> Option<&Sa> {
        self.sas.iter().rev().find(|sa| matches(sa))
    }

    fn default(&self) -> Option<&Sa> {
        self.default.and_then(|i| self.sas.get(i))
    }
}

/// strsep. The token in front of the first of `delims`, the rest moves
/// past it, or the whole string when there is none and the rest becomes
/// none.
fn strsep<'a>(rest: &mut Option<&'a [u8]>, delims: &[u8]) -> Option<&'a [u8]> {
    let s = rest.take()?;
    match s.iter().position(|b| delims.contains(b)) {
        Some(i) => {
            *rest = s.get(i + 1..);
            s.get(..i)
        }
        None => Some(s),
    }
}

/// strtoul of glibc with the base 0, the value cut to 32 bits like the
/// `uint32_t` of the original, and the number of bytes it takes, 0 when
/// there is no number.
fn strtoul0(s: &[u8]) -> (u32, usize) {
    let mut i = s
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
        .count();
    let negative = match s.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let mut base = 10;
    if s.get(i) == Some(&b'0') {
        if matches!(s.get(i + 1), Some(b'x' | b'X'))
            && s.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            base = 16;
            i += 2;
        } else {
            base = 8;
        }
    }
    let start = i;
    let mut value = Some(0u64);
    while let Some(digit) = s.get(i).and_then(|&b| char::from(b).to_digit(base)) {
        value = value
            .and_then(|v| v.checked_mul(u64::from(base)))
            .and_then(|v| v.checked_add(u64::from(digit)));
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    // ULONG_MAX on overflow, whatever the sign.
    let value = match value {
        None => u64::MAX,
        Some(v) if negative => v.wrapping_neg(),
        Some(v) => v,
    };
    (value as u32, i)
}

/// strtoaddr.c, strtoaddr. Four dotted decimal parts, each up to 255.
/// The text may go on after a space or a tab.
fn strtoaddr(src: &[u8]) -> Option<[u8; 4]> {
    // The NUL at the end of the C string.
    let at = |i: usize| src.get(i).copied().unwrap_or(0);
    let mut parts = [0u32; 3];
    let mut n = 0;
    let mut i = 0;
    let mut val;
    loop {
        let mut c = at(i);
        if !c.is_ascii_digit() {
            return None;
        }
        val = 0u32;
        if c == b'0' {
            i += 1;
            c = at(i);
            // A leading 0 is octal in inet_aton. The original refuses it,
            // except before a 9.
            if c == b'x' || c == b'X' || (c.is_ascii_digit() && c != b'9') {
                return None;
            }
        }
        while c.is_ascii_digit() {
            val = val.wrapping_mul(10).wrapping_add(u32::from(c - b'0'));
            i += 1;
            c = at(i);
        }
        if c != b'.' {
            break;
        }
        *parts.get_mut(n)? = val;
        n += 1;
        i += 1;
    }
    if !matches!(at(i), 0 | b' ' | b'\t') || n != 3 {
        return None;
    }
    let [a, b, c] = parts;
    if (a | b | c | val) > 0xff {
        return None;
    }
    Some([a as u8, b as u8, c as u8, val as u8])
}

/// strtoaddr.c, strtoaddr6, inet_pton for IPv6.
fn strtoaddr6(src: &[u8]) -> Option<[u8; 16]> {
    let mut tmp = [0u8; 16];
    let mut tp = 0;
    let mut colonp = None;
    let mut i = 0;
    if src.first() == Some(&b':') {
        if src.get(1) != Some(&b':') {
            return None;
        }
        i = 1;
    }
    let mut curtok = i;
    let mut seen_xdigits = 0;
    let mut val = 0u32;
    let put = |tmp: &mut [u8; 16], tp: &mut usize, val: u32| -> Option<()> {
        let dst = tmp.get_mut(*tp..*tp + 2)?;
        dst.copy_from_slice(&(val as u16).to_be_bytes());
        *tp += 2;
        Some(())
    };
    while let Some(&ch) = src.get(i) {
        i += 1;
        if let Some(digit) = char::from(ch).to_digit(16) {
            val = (val << 4) | digit;
            seen_xdigits += 1;
            if seen_xdigits > 4 {
                return None;
            }
            continue;
        }
        if ch == b':' {
            curtok = i;
            if seen_xdigits == 0 {
                if colonp.is_some() {
                    return None;
                }
                colonp = Some(tp);
                continue;
            }
            // A colon may not end the address.
            src.get(i)?;
            put(&mut tmp, &mut tp, val)?;
            seen_xdigits = 0;
            val = 0;
            continue;
        }
        if ch == b'.'
            && tp + 4 <= 16
            && let Some(v4) = strtoaddr(after(src, curtok))
        {
            tmp.get_mut(tp..tp + 4)?.copy_from_slice(&v4);
            tp += 4;
            seen_xdigits = 0;
            break;
        }
        return None;
    }
    if seen_xdigits > 0 {
        put(&mut tmp, &mut tp, val)?;
    }
    if let Some(colonp) = colonp {
        // "::" stands for the zeros that the groups after it leave.
        if tp == 16 {
            return None;
        }
        let n = tp - colonp;
        tmp.copy_within(colonp..tp, 16 - n);
        for b in tmp.iter_mut().take(16 - n).skip(colonp) {
            *b = 0;
        }
        tp = 16;
    }
    (tp == 16).then_some(tmp)
}

/// hexdigit. A bad digit ends the run.
fn hexdigit(c: u8) -> Result<u8, Stop> {
    match char::from(c).to_digit(16) {
        Some(d) => Ok(d as u8),
        None => Err(Stop::Fatal(
            S_ERR_ND_ESP_SECRET,
            [b"invalid hex digit ", &[c][..], b" in espsecret\n"].concat(),
        )),
    }
}

/// espprint_decode_hex. The bytes of the pairs of hex digits, empty when
/// there are more than `max`. A last odd digit is left out.
fn decode_hex(ndo: &mut Netdissect, hex: &[u8], max: usize) -> Result<Vec<u8>, Stop> {
    let len = hex.len() / 2;
    if len > max {
        ndo.warning(format!("secret is too big: {len}\n"));
        return Ok(Vec::new());
    }
    hex.as_chunks::<2>()
        .0
        .iter()
        .map(|&[high, low]| Ok((hexdigit(high)? << 4) | hexdigit(low)?))
        .collect()
}

/// `s` cut at the first `suffix` when it is longer than `suffix` and ends
/// with it.
fn strip_suffix_at_first<'a>(s: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    if s.len() <= suffix.len() || !s.ends_with(suffix) {
        return None;
    }
    let first = s.windows(suffix.len()).position(|w| w == suffix)?;
    s.get(..first)
}

/// espprint_decode_encalgo. `decode` is `algo:secret`, the secret in hex
/// after `0x` or as is.
fn decode_encalgo(ndo: &mut Netdissect, decode: &[u8]) -> Result<Option<Key>, Stop> {
    let Some(colon) = decode.iter().position(|&b| b == b':') else {
        ndo.warning([b"failed to decode espsecret: ", decode, b"\n"].concat());
        return Ok(None);
    };
    let (mut name, secret) = (
        decode.get(..colon).unwrap_or_default(),
        after(decode, colon + 1),
    );
    let mut authlen = 0;
    if let Some(cut) = strip_suffix_at_first(name, b"-hmac96") {
        name = cut;
        authlen = 12;
    }
    if let Some(cut) = strip_suffix_at_first(name, b"-cbc") {
        name = cut;
    }
    let real: &[u8] = if name == b"3des" {
        b"des-ede3-cbc"
    } else {
        name
    };
    let Some(cipher) = Cipher::by_name(real) else {
        let message = if real == name {
            [b"failed to find cipher algo ", name, b"\n"].concat()
        } else {
            [b"failed to find cipher algo ", real, b" (", name, b")\n"].concat()
        };
        ndo.warning(message);
        return Ok(None);
    };

    let mut key = Key {
        cipher,
        authlen,
        secret: [0; SECRET_LEN],
    };
    let bytes = match secret.strip_prefix(b"0x") {
        Some(hex) => {
            let bytes = decode_hex(ndo, hex, SECRET_LEN)?;
            if bytes.is_empty() {
                return Ok(None);
            }
            bytes
        }
        None => secret.to_vec(),
    };
    for (k, b) in key.secret.iter_mut().zip(bytes) {
        *k = b;
    }
    Ok(Some(key))
}

/// espprint_decode_authalgo. Only the length of the authenticator counts,
/// and `decode` needs the form `algo:secret`.
fn decode_authalgo(ndo: &mut Netdissect, decode: &[u8], key: &mut Key) -> bool {
    let Some(colon) = decode.iter().position(|&b| b == b':') else {
        ndo.warning([b"failed to decode espsecret: ", decode, b"\n"].concat());
        return false;
    };
    let name = decode.get(..colon).unwrap_or_default();
    if name.eq_ignore_ascii_case(b"sha1") || name.eq_ignore_ascii_case(b"md5") {
        key.authlen = 12;
    }
    true
}

/// esp_print_decode_ikeline, `I|R 0xicookie 0xrcookie auth:key enc:key`
/// after `ikev2`.
fn decode_ikeline(
    ndo: &mut Netdissect,
    line: Option<&[u8]>,
    file: &[u8],
    lineno: u32,
) -> PrintResult {
    let mut rest = line;
    let fields = [(); 5].map(|()| strsep(&mut rest, b" \t"));
    let [
        Some(init),
        Some(icookie),
        Some(rcookie),
        Some(authkey),
        Some(enckey),
    ] = fields
    else {
        let lineno = lineno.to_string();
        ndo.warning(
            [
                b"print_esp: failed to find all fields for ikev2 at ",
                file,
                b":",
                lineno.as_bytes(),
            ]
            .concat(),
        );
        return Ok(());
    };

    let (ilen, rlen) = (icookie.len(), rcookie.len());
    if !matches!(init.first(), Some(b'I' | b'R'))
        || !icookie.starts_with(b"0x")
        || !rcookie.starts_with(b"0x")
        || ilen != 18
        || rlen != 18
    {
        let lineno = lineno.to_string();
        ndo.warning(
            [
                b"print_esp: line ",
                file,
                b":",
                lineno.as_bytes(),
                b" improperly formatted.",
            ]
            .concat(),
        );
        let (ilen, rlen) = (ilen.to_string(), rlen.to_string());
        ndo.warning(
            [
                b"init=",
                init,
                b" icookie=",
                icookie,
                b"(",
                ilen.as_bytes(),
                b") rcookie=",
                rcookie,
                b"(",
                rlen.as_bytes(),
                b")",
            ]
            .concat(),
        );
        return Ok(());
    }

    let (Ok(spii), Ok(spir)) = (
        <[u8; 8]>::try_from(decode_hex(ndo, after(icookie, 2), 8)?),
        <[u8; 8]>::try_from(decode_hex(ndo, after(rcookie, 2), 8)?),
    ) else {
        return Ok(());
    };
    let Some(mut key) = decode_encalgo(ndo, enckey)? else {
        return Ok(());
    };
    if !decode_authalgo(ndo, authkey, &mut key) {
        return Ok(());
    }
    let sa = Sa {
        daddr: Daddr::None,
        spi: 0,
        initiator: init.first() == Some(&b'I'),
        spii,
        spir,
        key,
    };
    ndo.sa_list.add(sa, false);
    Ok(())
}

/// The `file` form of esp_print_decode_onesecret. Each line of the file
/// is a secret, empty lines and those that start with `#` are left out.
fn decode_secret_file(
    ndo: &mut Netdissect,
    filename: &[u8],
    files: &mut SecretFiles,
) -> PrintResult {
    if files.depth >= MAX_FILE_DEPTH {
        return Ok(());
    }
    if files.depth > 1 {
        if files.read >= MAX_FILES {
            return Ok(());
        }
        files.read += 1;
    }
    let data = match fs::read(os_string(filename.to_vec())) {
        Ok(data) => data,
        // fopen opens a directory on Linux, and fgets reads nothing.
        Err(e) if e.kind() == io::ErrorKind::IsADirectory => Vec::new(),
        Err(e) => {
            let text = errno_text(&e);
            return Err(Stop::Fatal(
                S_ERR_ND_OPEN_FILE,
                [
                    b"esp_print_decode_onesecret: can't open ",
                    filename,
                    b": ",
                    text.as_bytes(),
                    b"\n",
                ]
                .concat(),
            ));
        }
    };
    // The file is opened with fopen in text mode.
    #[cfg(windows)]
    let data = crate::getservent::text_mode(&data);
    let mut rest = data.as_slice();
    let mut lineno = 0;
    files.depth += 1;
    while !rest.is_empty() {
        // A chunk of fgets ends after a newline or when the buffer fills.
        let chunk_len = rest
            .iter()
            .take(FILE_LINE_LEN)
            .position(|&b| b == b'\n')
            .map_or(rest.len().min(FILE_LINE_LEN), |i| i + 1);
        let Some((chunk, tail)) = rest.split_at_checked(chunk_len) else {
            break;
        };
        rest = tail;
        lineno += 1;
        let line = chunk
            .split(|&b| b == b'\n' || b == 0)
            .next()
            .unwrap_or_default();
        if line.first().is_none_or(|&b| b == b'#') {
            continue;
        }
        decode_onesecret(ndo, line, filename, lineno, files)?;
    }
    files.depth -= 1;
    Ok(())
}

/// esp_print_decode_onesecret, one secret of `-E` or of a file:
/// `algo:secret` for any SA, `spi@addr algo:secret`, `file name` or
/// `ikev2 ...`.
fn decode_onesecret(
    ndo: &mut Netdissect,
    line: &[u8],
    file: &[u8],
    lineno: u32,
    files: &mut SecretFiles,
) -> PrintResult {
    let mut rest = Some(line);
    let first = strsep(&mut rest, b" \t").unwrap_or_default();
    // One token is the secret of the default SA.
    let Some(decode) = rest else {
        return decode_sa(ndo, None, first);
    };
    let spikey = first;

    if spikey.eq_ignore_ascii_case(b"file") {
        return decode_secret_file(ndo, decode, files);
    }
    if spikey.eq_ignore_ascii_case(b"ikev2") {
        return decode_ikeline(ndo, rest, file, lineno);
    }

    let mut addr = Some(spikey);
    let spistr = strsep(&mut addr, b"@").unwrap_or_default();
    let (spi, used) = strtoul0(spistr);
    let Some(addr) = addr.filter(|_| used != 0) else {
        let end = after(spistr, used);
        ndo.warning([b"print_esp: failed to decode spi# ", end, b"\n"].concat());
        return Ok(());
    };
    let daddr = if let Some(a) = strtoaddr6(addr) {
        Daddr::V6(a)
    } else if let Some(a) = strtoaddr(addr) {
        Daddr::V4(a)
    } else {
        ndo.warning([b"print_esp: can not decode IP# ", addr, b"\n"].concat());
        return Ok(());
    };
    decode_sa(ndo, Some((spi, daddr)), decode)
}

/// The end of esp_print_decode_onesecret, the key of an SA for the SPI
/// and the address, or of the default SA.
fn decode_sa(ndo: &mut Netdissect, target: Option<(u32, Daddr)>, decode: &[u8]) -> PrintResult {
    let skip = decode
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    let Some(key) = decode_encalgo(ndo, after(decode, skip))? else {
        return Ok(());
    };
    let (spi, daddr) = target.unwrap_or((0, Daddr::None));
    let sa = Sa {
        daddr,
        spi,
        initiator: false,
        spii: [0; 8],
        spir: [0; 8],
        key,
    };
    ndo.sa_list.add(sa, target.is_none());
    Ok(())
}

/// esp_decodesecret_print, the secrets of `-E` split at newlines and
/// commas. The original reads them once.
pub(crate) fn esp_decodesecret_print(ndo: &mut Netdissect) -> PrintResult {
    let Some(secret) = ndo.espsecret.take() else {
        return Ok(());
    };
    let mut rest = Some(secret.as_slice());
    let mut files = SecretFiles::default();
    while rest.is_some_and(|r| !r.is_empty()) {
        let line = strsep(&mut rest, b"\n,").unwrap_or_default();
        decode_onesecret(ndo, line, b"cmdline", 0, &mut files)?;
    }
    Ok(())
}

/// do_decrypt. The plaintext, or none after a warning when the length of
/// the ciphertext is not a multiple of the block size or libcrypto fails.
fn do_decrypt(
    ndo: &mut Netdissect,
    caller: &str,
    key: &Key,
    iv: &[u8],
    ct: &[u8],
) -> Result<Option<Vec<u8>>, Stop> {
    let block_size = key.cipher.block_size();
    if !ct.len().is_multiple_of(block_size) {
        ndo.warning(format!(
            "{caller}: ciphertext size {} is not a multiple of the cipher block size {block_size}",
            ct.len()
        ));
        return Ok(None);
    }
    let pt = key.cipher.decrypt(&key.secret, iv, ct);
    if pt.is_none() {
        ndo.warning(format!("{caller}: EVP_DecryptUpdate failed"));
    }
    Ok(pt)
}

/// Decrypts the encrypted payload `buf` of an IKEv2 message with the SA of
/// its side and SPIs. It pushes a buffer, which the caller pops after it
/// prints the plaintext. print-esp.c, esp_decrypt_buffer_by_ikev2_print.
pub(crate) fn esp_decrypt_buffer_by_ikev2_print(
    ndo: &mut Netdissect,
    initiator: bool,
    spii: &[u8; 8],
    spir: &[u8; 8],
    buf: &[u8],
) -> Result<Option<Vec<u8>>, Stop> {
    let Some(sa) = ndo
        .sa_list
        .find(|sa| sa.spi == 0 && sa.initiator == initiator && sa.spii == *spii && sa.spir == *spir)
        .cloned()
    else {
        return Ok(None);
    };
    let ivlen = sa.key.cipher.iv_len();
    // The authenticator ends the payload.
    let Some(end) = buf
        .len()
        .checked_sub(sa.key.authlen)
        .filter(|&end| end > ivlen)
    else {
        return Ok(None);
    };
    let iv = get_bytes(buf, 0, ivlen)?;
    let ct = get_bytes(buf, ivlen, end - ivlen)?;
    let pt = do_decrypt(ndo, "esp_decrypt_buffer_by_ikev2_print", &sa.key, iv, ct)?;
    if pt.is_some() {
        ndo.push_buffer();
    }
    Ok(pt)
}

/// Prints an ESP packet and, with the secret of its SA, the packet inside.
/// `bp2` is the IP header of version `ver` in front of it, `fragmented`
/// tells whether more fragments follow and `ttl_hl` is the TTL or the hop
/// limit. print-esp.c, esp_print.
#[allow(
    clippy::too_many_arguments,
    reason = "the arguments of esp_print in the original"
)]
pub fn esp_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    bp2: &[u8],
    ver: u32,
    fragmented: bool,
    ttl_hl: u8,
) -> PrintResult {
    ndo.protocol = "esp";
    // The original wants at least one byte of the captured data after the
    // header.
    if bp.len() <= NewEsp::SIZE {
        return nd_print_trunc(ndo);
    }
    let spi = get_be_u32(bp, NewEsp::SPI)?;
    nd_print!(ndo, "ESP(spi=0x{spi:08x}")?;
    nd_print!(ndo, ",seq=0x{:x})", get_be_u32(bp, NewEsp::SEQ)?)?;
    nd_print!(ndo, ", length {length}")?;

    if ndo.sa_list.is_empty() {
        esp_decodesecret_print(ndo)?;
        if ndo.sa_list.is_empty() {
            return Ok(());
        }
    }

    let daddr = match ver {
        // Jumbograms are not decrypted.
        6 if get_be_u16(bp2, 4)? == 0 => return Ok(()),
        6 => Daddr::V6(get_array(bp2, 24)?),
        // The next header and the padding are in the last fragment.
        4 if fragmented => return Ok(()),
        4 => Daddr::V4(get_array(bp2, 16)?),
        _ => return Ok(()),
    };
    let sa = ndo.sa_list.find(|sa| sa.spi == spi && sa.daddr == daddr);
    let Some(sa) = sa.or_else(|| ndo.sa_list.default()).cloned() else {
        return Ok(());
    };

    let key = &sa.key;
    let ct = NewEsp::SIZE + key.cipher.iv_len();
    // The authenticator ends the packet.
    let Some(end) = bp.len().checked_sub(key.authlen).filter(|&end| end >= ct) else {
        return nd_print_trunc(ndo);
    };
    let iv = get_bytes(bp, NewEsp::SIZE, ct - NewEsp::SIZE)?;
    let Some(pt) = do_decrypt(ndo, "esp_print", key, iv, get_bytes(bp, ct, end - ct)?)? else {
        return Ok(());
    };
    ndo.push_buffer();

    // The pad length and the next header end the plaintext. A plaintext
    // without them prints as truncated.
    let payloadlen = pt.len();
    let Some(padlen_at) = payloadlen.checked_sub(2) else {
        return nd_print_trunc(ndo);
    };
    let padlen = usize::from(get_u8(&pt, padlen_at)?);
    if padlen + 2 > payloadlen {
        return nd_print_trunc(ndo);
    }
    let nh = get_u8(&pt, payloadlen - 1)?;
    nd_print!(ndo, ": ")?;
    let inner = get_bytes(&pt, 0, payloadlen - padlen - 2)?;
    ndo.push_snaplen(inner);
    ip_demux_print(
        ndo,
        inner,
        inner.len() as u32,
        ver,
        fragmented,
        ttl_hl,
        nh,
        bp2,
    )?;
    ndo.pop_packet_info();
    ndo.pop_packet_info();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::evp::{Block, Mode};
    use crate::upstream_test::{c_struct_size, read};

    fn print(data: &[u8], length: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let result = esp_print(&mut ndo, data, length, &[], 4, false, 64);
            assert!(result.is_ok());
        }
        String::from_utf8(out).expect("text")
    }

    /// The warnings, the SAs and the default SA.
    type Decoded = (Vec<String>, Vec<Sa>, Option<usize>);

    /// What `-E secret` gives, or the fatal error.
    fn decode(secret: &str) -> Result<Decoded, Stop> {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.espsecret = Some(secret.as_bytes().to_vec());
        esp_decodesecret_print(&mut ndo)?;
        let warnings = ndo
            .warnings
            .iter()
            .map(|w| String::from_utf8_lossy(w).into_owned());
        let list = std::mem::take(&mut ndo.sa_list);
        Ok((warnings.collect(), list.sas, list.default))
    }

    fn warnings(secret: &str) -> Vec<String> {
        decode(secret).expect("no fatal error").0
    }

    fn fatal(secret: &str) -> (u8, String) {
        match decode(secret) {
            Err(Stop::Fatal(status, message)) => {
                (status, String::from_utf8_lossy(&message).into_owned())
            }
            _ => panic!("no fatal error for {secret}"),
        }
    }

    #[test]
    fn structure_matches_the_original() {
        let size = c_struct_size(&read("print-esp.c"), "newesp");
        assert_eq!(size, u32::try_from(NewEsp::SIZE).expect("size"));
    }

    #[test]
    fn headers() {
        // The first packet of 02-sunrise-sunset-esp.pcap, as esp0.out
        // shows it.
        let packet = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1, 0xaa];
        assert_eq!(
            print(&packet, 116),
            "ESP(spi=0x12345678,seq=0x1), length 116"
        );
        assert_eq!(
            print(&[0, 0, 0, 1, 0xab, 0, 0, 0, 0], 9),
            "ESP(spi=0x00000001,seq=0xab000000), length 9"
        );
        assert_eq!(print(&[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1], 116), " [|esp]");
        assert_eq!(print(&[], 0), " [|esp]");
    }

    #[test]
    fn strsep_splits_like_c() {
        let mut rest = Some(&b"a  b"[..]);
        assert_eq!(strsep(&mut rest, b" \t"), Some(&b"a"[..]));
        assert_eq!(strsep(&mut rest, b" \t"), Some(&b""[..]));
        assert_eq!(strsep(&mut rest, b" \t"), Some(&b"b"[..]));
        assert_eq!(rest, None);
        assert_eq!(strsep(&mut rest, b" \t"), None);
    }

    /// strtoul of glibc with the base 0.
    #[test]
    fn numbers_parse_like_strtoul() {
        assert_eq!(strtoul0(b"x"), (0, 0));
        assert_eq!(strtoul0(b""), (0, 0));
        assert_eq!(strtoul0(b"0x1f"), (0x1f, 4));
        assert_eq!(strtoul0(b"0X1F"), (0x1f, 4));
        // "0x" without a hex digit is the number 0.
        assert_eq!(strtoul0(b"0x"), (0, 1));
        assert_eq!(strtoul0(b"0xg"), (0, 1));
        assert_eq!(strtoul0(b"010"), (8, 3));
        assert_eq!(strtoul0(b"09"), (0, 1));
        assert_eq!(strtoul0(b" \t+12z"), (12, 5));
        assert_eq!(strtoul0(b"-1"), (u32::MAX, 2));
        assert_eq!(strtoul0(b"4294967297"), (1, 10));
        assert_eq!(strtoul0(b"99999999999999999999"), (u32::MAX, 20));
        assert_eq!(strtoul0(b"-99999999999999999999"), (u32::MAX, 21));
    }

    #[test]
    fn ipv4_addresses_parse_like_strtoaddr() {
        assert_eq!(strtoaddr(b"192.168.1.2"), Some([192, 168, 1, 2]));
        assert_eq!(strtoaddr(b"0.0.0.0"), Some([0; 4]));
        assert_eq!(strtoaddr(b"1.2.3.4 rest"), Some([1, 2, 3, 4]));
        assert_eq!(strtoaddr(b"1.2.3.4\trest"), Some([1, 2, 3, 4]));
        // A 0 may only come before a 9.
        assert_eq!(strtoaddr(b"09.2.3.4"), Some([9, 2, 3, 4]));
        assert_eq!(strtoaddr(b"01.2.3.4"), None);
        assert_eq!(strtoaddr(b"0x1.2.3.4"), None);
        for bad in [
            "1.2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            "1.2.3.256",
            "1.2.3.4x",
            "",
            ".1.2.3",
            "1..2.3",
        ] {
            assert_eq!(strtoaddr(bad.as_bytes()), None, "{bad}");
        }
        // The parts wrap at 32 bits.
        assert_eq!(strtoaddr(b"1.2.3.4294967297"), Some([1, 2, 3, 1]));
    }

    #[test]
    fn ipv6_addresses_parse_like_strtoaddr6() {
        let addr = |groups: [u16; 8]| {
            let mut a = [0u8; 16];
            for (i, g) in groups.iter().enumerate() {
                a[2 * i..2 * i + 2].copy_from_slice(&g.to_be_bytes());
            }
            Some(a)
        };
        assert_eq!(strtoaddr6(b"::"), Some([0; 16]));
        assert_eq!(strtoaddr6(b"::1"), addr([0, 0, 0, 0, 0, 0, 0, 1]));
        assert_eq!(strtoaddr6(b"::1:2"), addr([0, 0, 0, 0, 0, 0, 1, 2]));
        assert_eq!(strtoaddr6(b"1::"), addr([1, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(
            strtoaddr6(b"fe80::A:b"),
            addr([0xfe80, 0, 0, 0, 0, 0, 0xa, 0xb])
        );
        assert_eq!(
            strtoaddr6(b"1:2:3:4:5:6:7:8"),
            addr([1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(
            strtoaddr6(b"::ffff:1.2.3.4"),
            addr([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304])
        );
        for bad in [
            "",
            ":1",
            "1:",
            "1::2::3",
            "12345::",
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7::8",
            "1.2.3.4",
            "::g",
            "1:2:3:4:5:6:7:1.2.3.4",
        ] {
            assert_eq!(strtoaddr6(bad.as_bytes()), None, "{bad}");
        }
    }

    /// Run against the build of the original with `-E` on
    /// 02-sunrise-sunset-esp.pcap.
    #[test]
    fn secrets_warn_like_the_original() {
        assert_eq!(
            warnings("0x1@1.2.3.4"),
            ["failed to decode espsecret: 0x1@1.2.3.4\n"]
        );
        assert_eq!(
            warnings("x@1.2.3.4 3des:0x00"),
            ["print_esp: failed to decode spi# x\n"]
        );
        assert_eq!(warnings("1@::1:2 3des:0x00"), Vec::<String>::new());
        assert_eq!(warnings("3des:0x"), Vec::<String>::new());
        assert_eq!(
            fatal("3des:0xzy"),
            (
                S_ERR_ND_ESP_SECRET,
                "invalid hex digit z in espsecret\n".into()
            )
        );
        assert_eq!(
            fatal("3des:0x1y"),
            (
                S_ERR_ND_ESP_SECRET,
                "invalid hex digit y in espsecret\n".into()
            )
        );
    }

    /// The warnings that print-esp.c writes.
    #[test]
    fn secrets_warn_like_print_esp() {
        assert_eq!(warnings("1@1.2.3.4 "), ["failed to decode espsecret: \n"]);
        assert_eq!(
            warnings("1@1.2.3.4.5 3des:x"),
            ["print_esp: can not decode IP# 1.2.3.4.5\n"]
        );
        assert_eq!(
            warnings("1 3des:x"),
            ["print_esp: failed to decode spi# \n"]
        );
        assert_eq!(warnings("foo:x"), ["failed to find cipher algo foo\n"]);
        assert_eq!(warnings("3DES:x"), ["failed to find cipher algo 3DES\n"]);
        let long = format!("aes128:0x{}", "00".repeat(257));
        assert_eq!(warnings(&long), ["secret is too big: 257\n"]);
        assert_eq!(
            warnings("ikev2 I 0x00"),
            ["print_esp: failed to find all fields for ikev2 at cmdline:0"]
        );
        assert_eq!(
            warnings("ikev2 X 0x00 0x00 sha1:x aes128:x"),
            [
                "print_esp: line cmdline:0 improperly formatted.",
                "init=X icookie=0x00(4) rcookie=0x00(4)",
            ]
        );
        assert_eq!(
            warnings("ikev2 I 0x0011223344556677 0x0011223344556677 sha1 aes128:x"),
            ["failed to decode espsecret: sha1\n"]
        );
    }

    #[test]
    fn secrets_make_security_associations() {
        let (warnings, sas, default) = decode(
            "aes128-cbc-hmac96:0x0102,3des:k1\n0x10@::1 aes256:key ,7@1.2.3.4 des-ede3-hmac96:0x00",
        )
        .expect("secrets");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(sas.len(), 4);
        // The last default SA wins.
        assert_eq!(default, Some(1));
        let aes = &sas[0].key;
        assert_eq!(aes.cipher, Cipher::Block(Block::Aes(16), Mode::Cbc));
        assert_eq!((aes.authlen, &aes.secret[..3]), (12, &[1, 2, 0][..]));
        assert_eq!(&sas[1].key.secret[..3], b"k1\0");
        assert!(sas[2].spi == 0x10 && sas[2].daddr == Daddr::V6(strtoaddr6(b"::1").expect("::1")));
        assert_eq!(&sas[2].key.secret[..4], b"key ");
        assert!(sas[3].spi == 7 && sas[3].daddr == Daddr::V4([1, 2, 3, 4]));
        assert_eq!(sas[3].key.cipher, Cipher::Block(Block::Des3(24), Mode::Ecb));
        assert_eq!(sas[3].key.authlen, 12);

        let (_, sas, default) =
            decode("ikev2 R 0x0011223344556677 0x8899aabbccddeeff md5:x aes256:0x01")
                .expect("ikev2");
        assert_eq!(default, None);
        let sa = &sas[0];
        assert!(!sa.initiator && sa.spi == 0 && sa.key.authlen == 12);
        assert_eq!(sa.spii, [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
        assert_eq!(sa.spir, [0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }

    #[test]
    fn files_of_secrets_are_read_by_lines() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&dir).expect("target/tmp");
        let inner = dir.join("esp-secrets-inner.txt");
        let long = format!("1@1.2.3.4 aes128:{}\n", "k".repeat(1100));
        let text = format!(
            "# comment\n\naes128:a\0ignored\nfile {}\n{long}ikev2 I\n",
            inner.display()
        );
        std::fs::write(dir.join("esp-secrets.txt"), text).expect("secrets");
        std::fs::write(&inner, "self\n").expect("inner secrets");
        let outer = dir.join("esp-secrets.txt");
        let (warnings, sas, _) = decode(&format!("file {}", outer.display())).expect("secrets");
        let outer = outer.display().to_string();
        assert_eq!(
            warnings,
            [
                "failed to decode espsecret: self\n".to_string(),
                // The long line goes on in a second chunk.
                format!("failed to decode espsecret: {}\n", "k".repeat(95)),
                format!("print_esp: failed to find all fields for ikev2 at {outer}:7"),
            ]
        );
        assert_eq!(sas.len(), 2);
        assert_eq!(&sas[0].key.secret[..2], b"a\0");
        assert_eq!(sas[1].key.secret[..256], [b'k'; 256]);
    }

    #[test]
    fn missing_files_of_secrets_end_the_run() {
        let (status, message) = fatal("file target/tmp/no-such-file");
        assert_eq!(status, S_ERR_ND_OPEN_FILE);
        assert_eq!(
            message,
            "esp_print_decode_onesecret: can't open target/tmp/no-such-file: No such file or directory\n"
        );
    }

    #[test]
    fn a_file_of_secrets_names_any_number_of_files() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&dir).expect("target/tmp");
        let inner = dir.join("esp-secrets-many-inner.txt");
        std::fs::write(&inner, "aes128:x\n").expect("inner secrets");
        let outer = dir.join("esp-secrets-many.txt");
        let count = MAX_FILES + 500;
        let text = format!("file {}\n", inner.display()).repeat(count);
        std::fs::write(&outer, text).expect("secrets");
        let (warnings, sas, _) = decode(&format!("file {}", outer.display())).expect("secrets");
        assert!(warnings.is_empty());
        assert_eq!(sas.len(), count);
    }

    #[test]
    fn files_of_secrets_nest_up_to_the_limit() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&dir).expect("target/tmp");
        let path = dir.join("esp-secrets-nested.txt");
        std::fs::write(&path, format!("file {}\naes128:x\n", path.display())).expect("secrets");
        let (warnings, sas, _) = decode(&format!("file {}", path.display())).expect("secrets");
        assert!(warnings.is_empty());
        assert_eq!(sas.len(), MAX_FILE_DEPTH);

        // Two names in each file double the files of every level.
        let text = format!("file {0}\nfile {0}\naes128:x\n", path.display());
        std::fs::write(&path, text).expect("secrets");
        let (warnings, sas, _) = decode(&format!("file {}", path.display())).expect("secrets");
        assert!(warnings.is_empty());
        // The first file and the two that it names are not counted.
        assert_eq!(sas.len(), 3 + MAX_FILES);
    }
}
