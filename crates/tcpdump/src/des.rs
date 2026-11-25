//! The DES block cipher of FIPS 46-3, triple DES and DESX. The original takes
//! them from libcrypto to decrypt ESP with `-E`.

/// The initial permutation. The tables number the bits from 1, the most
/// significant first.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// The final permutation, the inverse of `IP`.
const FP: [u8; 64] = {
    let mut table = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        table[IP[i] as usize - 1] = i as u8 + 1;
        i += 1;
    }
    table
};

/// The expansion of the right half to 48 bits.
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// The permutation after the S-boxes.
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// Permuted choice 1, the 56 bits of the key without the parity bits.
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2, the 48 bits of a round key.
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// The left rotations of the key halves before each round.
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// The eight S-boxes, four rows of 16 each.
#[rustfmt::skip]
const S: [[u8; 64]; 8] = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
];

/// Picks the bits of `input`, `width` bits wide, in the order of `table`.
fn permute(input: u64, width: u32, table: &[u8]) -> u64 {
    table.iter().fold(0, |out, &bit| {
        (out << 1) | ((input >> (width - u32::from(bit))) & 1)
    })
}

/// A DES key expanded into its 16 round keys of 48 bits.
pub struct Des {
    round_keys: [u64; 16],
}

impl Des {
    /// The key schedule. The parity bits of the key are ignored, like
    /// `DES_set_key_unchecked` of libcrypto does.
    pub fn new(key: [u8; 8]) -> Self {
        let cd = permute(u64::from_be_bytes(key), 64, &PC1);
        let (mut c, mut d) = (cd >> 28, cd & 0x0fff_ffff);
        let rotate = |half: u64, n: u32| ((half << n) | (half >> (28 - n))) & 0x0fff_ffff;
        let mut round_keys = [0; 16];
        for (round_key, n) in round_keys.iter_mut().zip(SHIFTS) {
            c = rotate(c, n);
            d = rotate(d, n);
            *round_key = permute((c << 28) | d, 56, &PC2);
        }
        Des { round_keys }
    }

    pub fn encrypt_block(&self, block: u64) -> u64 {
        self.rounds(block, self.round_keys.iter())
    }

    pub fn decrypt_block(&self, block: u64) -> u64 {
        self.rounds(block, self.round_keys.iter().rev())
    }

    fn rounds<'k>(&self, block: u64, keys: impl Iterator<Item = &'k u64>) -> u64 {
        let lr = permute(block, 64, &IP);
        let (mut l, mut r) = (lr >> 32, lr & 0xffff_ffff);
        for &key in keys {
            (l, r) = (r, l ^ feistel(r, key));
        }
        permute((r << 32) | l, 64, &FP)
    }
}

/// The function f of a round on the right half.
fn feistel(r: u64, key: u64) -> u64 {
    let x = permute(r, 32, &E) ^ key;
    let s = S.iter().enumerate().fold(0, |out, (i, sbox)| {
        let six = (x >> (42 - 6 * i)) & 0x3f;
        let row = ((six & 0x20) >> 4) | (six & 1);
        let column = (six >> 1) & 0x0f;
        let value = sbox
            .get((row * 16 + column) as usize)
            .copied()
            .unwrap_or_default();
        (out << 4) | u64::from(value)
    });
    permute(s, 32, &P)
}

/// Triple DES with keys k1, k2 and k3, encryption with k1, decryption with
/// k2 and encryption with k3. Two-key triple DES has k3 equal to k1.
pub struct Des3 {
    keys: [Des; 3],
}

impl Des3 {
    /// The keys, or none unless the key has 16 or 24 bytes.
    pub fn new(key: &[u8]) -> Option<Self> {
        let part = |i: usize| -> Option<[u8; 8]> {
            let start = if i == 2 && key.len() == 16 { 0 } else { 8 * i };
            key.get(start..start + 8)?.try_into().ok()
        };
        if !matches!(key.len(), 16 | 24) {
            return None;
        }
        Some(Des3 {
            keys: [Des::new(part(0)?), Des::new(part(1)?), Des::new(part(2)?)],
        })
    }

    pub fn encrypt_block(&self, block: &mut [u8; 8]) {
        let [k1, k2, k3] = &self.keys;
        let x = k1.encrypt_block(u64::from_be_bytes(*block));
        *block = k3.encrypt_block(k2.decrypt_block(x)).to_be_bytes();
    }

    pub fn decrypt_block(&self, block: &mut [u8; 8]) {
        let [k1, k2, k3] = &self.keys;
        let x = k3.decrypt_block(u64::from_be_bytes(*block));
        *block = k1.decrypt_block(k2.encrypt_block(x)).to_be_bytes();
    }
}

/// DESX of RSA, DES with a key of its first 8 bytes between two whitening
/// keys. libcrypto, e_xcbc_d.c.
pub struct DesX {
    des: Des,
    input: u64,
    output: u64,
}

impl DesX {
    /// The keys, or none unless the key has 24 bytes.
    pub fn new(key: &[u8]) -> Option<Self> {
        let [k, input, output] = <&[u8; 24]>::try_from(key).ok()?.as_chunks::<8>().0 else {
            return None;
        };
        Some(DesX {
            des: Des::new(*k),
            input: u64::from_be_bytes(*input),
            output: u64::from_be_bytes(*output),
        })
    }

    pub fn encrypt_block(&self, block: &mut [u8; 8]) {
        let x = self
            .des
            .encrypt_block(u64::from_be_bytes(*block) ^ self.input);
        *block = (x ^ self.output).to_be_bytes();
    }

    pub fn decrypt_block(&self, block: &mut [u8; 8]) {
        let x = self
            .des
            .decrypt_block(u64::from_be_bytes(*block) ^ self.output);
        *block = (x ^ self.input).to_be_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_row_of_the_sboxes_is_a_permutation() {
        for sbox in S {
            for row in sbox.chunks(16) {
                let mut sorted = row.to_vec();
                sorted.sort_unstable();
                assert_eq!(sorted, (0..16).collect::<Vec<u8>>());
            }
        }
    }

    #[test]
    fn keys_of_other_lengths_are_refused() {
        for len in [0, 8, 15, 17, 23, 25, 32] {
            assert!(Des3::new(&vec![0; len]).is_none(), "{len}");
        }
        assert!(Des3::new(&[0; 16]).is_some() && Des3::new(&[0; 24]).is_some());
        for len in [0, 8, 16, 23, 25] {
            assert!(DesX::new(&vec![0; len]).is_none(), "{len}");
        }
        assert!(DesX::new(&[0; 24]).is_some());
    }

    /// The worked example of DES with the key 133457799BBCDFF1.
    #[test]
    fn a_block_goes_both_ways() {
        let des = Des::new(0x1334_5779_9bbc_dff1u64.to_be_bytes());
        assert_eq!(
            des.encrypt_block(0x0123_4567_89ab_cdef),
            0x85e8_1354_0f0a_b405
        );
        assert_eq!(
            des.decrypt_block(0x85e8_1354_0f0a_b405),
            0x0123_4567_89ab_cdef
        );
    }

    /// The example of three-key triple DES in ECB mode of NIST SP 800-67
    /// revision 2, appendix B.
    #[test]
    fn triple_des_follows_sp_800_67() {
        let key = [
            0x0123_4567_89ab_cdefu64,
            0x2345_6789_abcd_ef01,
            0x4567_89ab_cdef_0123,
        ]
        .map(u64::to_be_bytes)
        .concat();
        let des3 = Des3::new(&key).unwrap();
        let plain = b"The qufck brown fox jump";
        let cipher = [
            0xa826_fd8c_e53b_855fu64,
            0xcce2_1c81_1225_6fe6,
            0x68d5_c05d_d9b6_b900,
        ];
        for (block, expected) in plain.as_chunks::<8>().0.iter().zip(cipher) {
            let mut x = *block;
            des3.encrypt_block(&mut x);
            assert_eq!(u64::from_be_bytes(x), expected);
            des3.decrypt_block(&mut x);
            assert_eq!(&x, block);
        }
    }

    /// Two-key triple DES takes k1 again as k3, and equal keys give DES.
    #[test]
    fn triple_des_keys_of_16_bytes_and_equal_keys() {
        let (k1, k2) = (0x0123_4567_89ab_cdefu64, 0x2345_6789_abcd_ef01u64);
        let short = Des3::new(&[k1, k2].map(u64::to_be_bytes).concat()).unwrap();
        let long = Des3::new(&[k1, k2, k1].map(u64::to_be_bytes).concat()).unwrap();
        let same = Des3::new(&[k1; 3].map(u64::to_be_bytes).concat()).unwrap();
        let des = Des::new(k1.to_be_bytes());
        let block = 0x5468_6520_7175_6663u64;
        let (mut a, mut b, mut c) = (
            block.to_be_bytes(),
            block.to_be_bytes(),
            block.to_be_bytes(),
        );
        short.encrypt_block(&mut a);
        long.encrypt_block(&mut b);
        same.encrypt_block(&mut c);
        assert_eq!(a, b);
        assert_eq!(u64::from_be_bytes(c), des.encrypt_block(block));
    }

    /// DESX XORs the block with the second 8 bytes of the key before DES
    /// and with the last 8 bytes after it. RSA, the DESX construction of
    /// Rivest, as libcrypto, e_xcbc_d.c, runs it.
    #[test]
    fn desx_whitens_around_des() {
        let (k, input, output) = (
            0x0123_4567_89ab_cdefu64,
            0xfedc_ba98_7654_3210u64,
            0x0f1e_2d3c_4b5a_6978u64,
        );
        let desx = DesX::new(&[k, input, output].map(u64::to_be_bytes).concat()).unwrap();
        let des = Des::new(k.to_be_bytes());
        let block = 0x4e6f_7720_6973_2074u64;
        let mut x = block.to_be_bytes();
        desx.encrypt_block(&mut x);
        assert_eq!(
            u64::from_be_bytes(x),
            des.encrypt_block(block ^ input) ^ output
        );
        desx.decrypt_block(&mut x);
        assert_eq!(u64::from_be_bytes(x), block);
    }
}
