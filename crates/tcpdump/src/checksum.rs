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

/// The CRC-10 table of the original, built with the Python snippet in its
/// comment. checksum.c, crc10_table.
const CRC10_TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut accum = (i as u16) << 2;
        let mut j = 0;
        while j < 8 {
            accum <<= 1;
            if accum & 0x400 != 0 {
                accum ^= 0x633;
            }
            j += 1;
        }
        table[i] = accum;
        i += 1;
    }
    table
};

/// The CRC-10 of ATM OAM cells over `data`, starting from `accum`. Zero
/// over a whole cell means that it is correct. checksum.c,
/// verify_crc10_cksum.
pub fn verify_crc10_cksum(mut accum: u16, data: &[u8]) -> u16 {
    for &byte in data {
        let index = usize::from((accum >> 2) & 0xff);
        let entry = CRC10_TABLE.get(index).copied().unwrap_or(0);
        accum = ((accum << 8) & 0x3ff) ^ entry ^ u16::from(byte);
    }
    accum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc10_table_matches_the_original() {
        let source = crate::upstream_test::read("checksum.c");
        let start = source.find("crc10_table[256] =").expect("table");
        let end = start + source[start..].find("};").expect("end");
        let table: Vec<u16> = source[start..end]
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter_map(|word| word.strip_prefix("0x"))
            .map(|hex| u16::from_str_radix(hex, 16).expect("hex"))
            .collect();
        assert_eq!(table, CRC10_TABLE);
    }

    #[test]
    fn crc10() {
        // A cell with its CRC in the last ten bits checks to zero.
        let mut cell = [0u8; 48];
        cell[0] = 0x18;
        cell[1] = 0x01;
        let crc = verify_crc10_cksum(0, &cell);
        cell[46] = (crc >> 8) as u8;
        cell[47] = crc as u8;
        assert_eq!(verify_crc10_cksum(0, &cell), 0);
        cell[3] = 1;
        assert_ne!(verify_crc10_cksum(0, &cell), 0);
    }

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
