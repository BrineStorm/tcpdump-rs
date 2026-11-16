// Copyright (c) 1998-2006 The TCPDUMP project
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.
//
// miscellaneous checksumming routines
//
// Original code by Hannes Gredler (hannes@gredler.at)

//! Checksums of protocols outside IP, after checksum.c.

/// The Fletcher checksum of ISO 8473 annex C over `data`, with the two
/// bytes of the checksum field at `checksum_offset` taken as zero.
/// checksum.c, create_osi_cksum.
pub fn create_osi_cksum(data: &[u8], checksum_offset: usize) -> u16 {
    let mut c0: u64 = 0;
    let mut c1: u64 = 0;
    for (idx, &byte) in data.iter().enumerate() {
        if idx != checksum_offset && idx != checksum_offset + 1 {
            c0 += u64::from(byte);
        }
        c1 += c0;
    }
    let c0 = (c0 % 255) as i64;
    let c1 = (c1 % 255) as i64;

    // The original computes in int, where % keeps the sign of the
    // dividend like in Rust. The lengths of its callers keep the product
    // within int.
    let mul = (data.len() as i64 - checksum_offset as i64) * c0;
    let mut x = (mul - c0 - c1) % 255;
    let mut y = (c1 - mul) % 255;
    if x <= 0 {
        x += 255;
    }
    if y <= 0 {
        y += 255;
    }
    ((x << 8) | (y & 0xff)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osi_checksums() {
        // A checksum field filled with the result makes the sums of the
        // whole data zero modulo 255, ISO 8473 annex C.
        let mut data = vec![
            0x81, 0x0f, 1, 0x20, 0x1c, 0, 0x10, 0, 0, 3, 0x49, 0, 1, 0x40, 0x41,
        ];
        let checksum = create_osi_cksum(&data, 7);
        data[7..9].copy_from_slice(&checksum.to_be_bytes());
        let (c0, c1) = data.iter().fold((0u32, 0u32), |(c0, c1), &b| {
            let c0 = (c0 + u32::from(b)) % 255;
            (c0, (c1 + c0) % 255)
        });
        assert_eq!((c0, c1), (0, 0));
        // The field itself does not count.
        data[7..9].copy_from_slice(&[0xab, 0xcd]);
        assert_eq!(create_osi_cksum(&data, 7), checksum);
        // A zero result is written as 255.
        assert_eq!(create_osi_cksum(&[0, 0, 0, 0], 1), 0xffff);
    }
}
