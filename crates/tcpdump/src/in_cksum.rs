// in_cksum.c
// 4.4-Lite-2 Internet checksum routine, modified to take a vector of
// pointers/lengths giving the pieces to be checksummed.  Also using
// Tahoe/CGI version of ADDCARRY(x) macro instead of from portable version.
//
// Copyright (c) 1988, 1992, 1993
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the University nor the names of its contributors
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
//
//	@(#)in_cksum.c	8.1 (Berkeley) 6/10/93

//! The Internet checksum, after in_cksum.c.

/// The one's complement checksum of the pieces, read one after another as
/// a single run of bytes. A run that includes a correct checksum field
/// gives 0.
///
/// The value is the 16-bit word in network order, the way a printer reads
/// the checksum field. The C function returns it in host order, so on the
/// x86 machines of the reference outputs its value has the bytes swapped.
/// Only the comparisons with 0 and in_cksum_shouldbe use it in the
/// original. in_cksum.c, in_cksum.
pub fn in_cksum(pieces: &[&[u8]]) -> u16 {
    // Below 64 KiB the 32-bit sum of the original can't wrap, and any
    // order of the additions gives its value.
    if pieces.iter().map(|p| p.len()).sum::<usize>() >= 0x1_0000 {
        return in_cksum_wrapping(pieces);
    }
    in_cksum_short(pieces)
}

/// The sum of a run below 64 KiB, in any order of the additions.
fn in_cksum_short(pieces: &[&[u8]]) -> u16 {
    let mut sum: u64 = 0;
    let mut odd = false;
    for &piece in pieces {
        let mut piece = piece;
        // A piece after an odd one starts in the low byte of a word.
        if odd && let Some((&first, rest)) = piece.split_first() {
            sum += u64::from(first);
            odd = false;
            piece = rest;
        }
        // Eight bytes at a time as two 32-bit halves. Their sum folds to
        // the same 16-bit sum, and a u64 cannot overflow below 16 GiB.
        let (words, tail) = piece.as_chunks::<8>();
        for word in words {
            let word = u64::from_be_bytes(*word);
            sum += (word >> 32) + (word & 0xffff_ffff);
        }
        for &byte in tail {
            sum += if odd {
                u64::from(byte)
            } else {
                u64::from(byte) << 8
            };
            odd = !odd;
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// in_cksum.c, in_cksum, step by step, for a run long enough that its sum
/// wraps. The original adds the 16-bit words of host order in an int and
/// folds the sum only at some ends of the pieces, so a run of more than
/// 128 KiB loses carries. The pieces are taken to start at even addresses,
/// as the headers and the packet buffer of tcpdump do.
fn in_cksum_wrapping(pieces: &[&[u8]]) -> u16 {
    fn reduce(sum: &mut u32) {
        *sum = (*sum & 0xffff) + (*sum >> 16);
        if *sum > 0xffff {
            *sum -= 0xffff;
        }
    }
    let word = |pair: [u8; 2]| u32::from(u16::from_le_bytes(pair));
    let mut sum: u32 = 0;
    // The byte of an odd end that waits for the next piece, in s_util.
    let mut pending: Option<u8> = None;
    for &piece in pieces {
        if piece.is_empty() {
            continue;
        }
        let mut rest = piece;
        let mut swapped = None;
        if let Some(low) = pending.take()
            && let Some((&high, tail)) = rest.split_first()
        {
            sum = sum.wrapping_add(word([low, high]));
            rest = tail;
            // The words now start at an odd address.
            if let Some((&first, tail)) = rest.split_first() {
                reduce(&mut sum);
                sum <<= 8;
                swapped = Some(first);
                rest = tail;
            }
        }
        let (words, tail) = rest.as_chunks::<2>();
        // Groups of four words, then a fold before the rest of the words.
        let (grouped, last) = words.split_at(words.len() / 4 * 4);
        for &pair in grouped {
            sum = sum.wrapping_add(word(pair));
        }
        if rest.len() % 8 == 0 && swapped.is_none() {
            continue;
        }
        reduce(&mut sum);
        for &pair in last {
            sum = sum.wrapping_add(word(pair));
        }
        let odd = tail.first().copied();
        match (swapped, odd) {
            (Some(first), Some(last)) => {
                reduce(&mut sum);
                sum <<= 8;
                sum = sum.wrapping_add(word([first, last]));
            }
            (Some(first), None) => {
                reduce(&mut sum);
                sum <<= 8;
                pending = Some(first);
            }
            (None, odd) => pending = odd,
        }
    }
    if let Some(low) = pending {
        sum = sum.wrapping_add(word([low, 0]));
    }
    reduce(&mut sum);
    // The value of the original is in host order, little-endian on the
    // machines of the reference outputs.
    (!sum as u16).swap_bytes()
}

/// The value the checksum field should have had, given the field as read
/// from the packet and the checksum `in_cksum` computed over the data with
/// that field. in_cksum.c, in_cksum_shouldbe.
pub fn in_cksum_shouldbe(sum: u16, computed: u16) -> u16 {
    let mut shouldbe = u32::from(sum) + u32::from(computed);
    shouldbe = (shouldbe & 0xffff) + (shouldbe >> 16);
    shouldbe = (shouldbe & 0xffff) + (shouldbe >> 16);
    shouldbe as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 header with a correct checksum, 0xb861, the usual example
    /// of the header checksum. The field is at bytes 10 and 11.
    const HEADER: [u8; 20] = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];

    #[test]
    fn a_long_run_loses_the_carries_of_the_original() {
        // 65540 words of 0xffff sum to 0 in one's complement. The int of
        // in_cksum.c is not folded inside a piece whose length is a
        // multiple of 8, so it wraps to 196604, the final fold gives 65534,
        // and the original returns 1.
        let run = vec![0xff; 2 * 65540];
        assert_eq!(in_cksum(&[&run]), 1u16.swap_bytes());
        // Split at odd places, the steps of the original give the same sum
        // as the fast path wherever no carry is lost.
        let data: Vec<u8> = (0..70_001u32).map(|i| (i * 7 + i / 255) as u8).collect();
        let fast = |pieces: &[&[u8]]| {
            let mut sum = 0u64;
            let mut odd = false;
            for byte in pieces.iter().flat_map(|p| p.iter()) {
                sum += u64::from(*byte) << if odd { 0 } else { 8 };
                odd = !odd;
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        };
        for cut in [(1, 2), (3, 3), (7, 30_001), (8, 16), (13, 70_000)] {
            let (a, rest) = data.split_at(cut.0);
            let (b, c) = rest.split_at(cut.1 - cut.0);
            let pieces = [a, b, &[][..], c];
            assert_eq!(in_cksum_wrapping(&pieces), fast(&pieces), "{cut:?}");
        }
    }

    #[test]
    fn a_correct_header_sums_to_zero() {
        assert_eq!(in_cksum(&[&HEADER]), 0);
        let (a, b) = HEADER.split_at(7);
        assert_eq!(in_cksum(&[a, b]), 0);
        assert_eq!(in_cksum(&[]), 0xffff);
    }

    #[test]
    fn a_wrong_field_gives_the_right_value() {
        let mut header = HEADER;
        header[10] = 0x12;
        header[11] = 0x34;
        let computed = in_cksum(&[&header]);
        assert_ne!(computed, 0);
        assert_eq!(in_cksum_shouldbe(0x1234, computed), 0xb861);
    }

    #[test]
    fn an_odd_byte_is_the_high_half_of_a_word() {
        assert_eq!(in_cksum(&[&[0x12]]), !0x1200);
        assert_eq!(in_cksum(&[&[0x12], &[0x34]]), !0x1234);
    }

    /// The sum of in_cksum.c, a word at a time in host order, here taken
    /// in network order.
    fn by_words(pieces: &[&[u8]]) -> u16 {
        let data: Vec<u8> = pieces.concat();
        let mut sum: u32 = 0;
        for word in data.chunks(2) {
            let high = u32::from(word.first().copied().unwrap_or(0)) << 8;
            sum += high | u32::from(word.get(1).copied().unwrap_or(0));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn long_pieces_split_anywhere_sum_like_words() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 167 + 13) as u8).collect();
        for len in [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 300] {
            let data = data.get(..len).unwrap_or_default();
            assert_eq!(in_cksum(&[data]), by_words(&[data]), "{len}");
            for cut in 0..=len.min(20) {
                let (a, b) = data.split_at(cut);
                let (b, c) = b.split_at(b.len() / 2);
                assert_eq!(in_cksum(&[a, b, c]), by_words(&[a, b, c]), "{len} {cut}");
            }
        }
        let ones = [0xff; 4096];
        assert_eq!(
            in_cksum(&[&ones, &ones[..3]]),
            by_words(&[&ones, &ones[..3]])
        );
    }
}

/// Proofs for the Kani model checker.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Data with its checksum in the checksum field sums to zero, the test
    /// that the printers make.
    #[kani::proof]
    #[kani::unwind(11)]
    fn data_with_its_checksum_sums_to_zero() {
        let mut data: [u8; 10] = kani::any();
        let field = 2 * kani::any_where(|&i: &usize| i < 5);
        data[field] = 0;
        data[field + 1] = 0;
        let [high, low] = in_cksum(&[&data]).to_be_bytes();
        data[field] = high;
        data[field + 1] = low;
        assert_eq!(in_cksum(&[&data]), 0);
    }

    /// Splitting the data into three pieces keeps the checksum. Ten bytes
    /// let a piece after an odd one still have a group of eight. Runs of
    /// 64 KiB and more take the steps of the original, which the unit
    /// tests check.
    #[kani::proof]
    #[kani::unwind(11)]
    fn pieces_sum_like_the_whole() {
        let data: [u8; 10] = kani::any();
        let first = kani::any_where(|&cut: &usize| cut <= 10);
        let second = kani::any_where(|&cut: &usize| first <= cut && cut <= 10);
        let (head, rest) = data.split_at(first);
        let (middle, tail) = rest.split_at(second - first);
        assert_eq!(
            in_cksum_short(&[head, middle, tail]),
            in_cksum_short(&[&data])
        );
    }
}
