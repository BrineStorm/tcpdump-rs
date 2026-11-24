//! The AES block cipher of FIPS 197. The original takes it from libcrypto to
//! decrypt ESP with `-E`.

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
const fn gf_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut p) = (a, b, 0u8);
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// The S-box of FIPS 197, section 5.1.1, the inverse in GF(2^8) followed by
/// the affine transformation.
const fn sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        // x^254 is the inverse of x, and 0 stays 0.
        let mut inv = 1u8;
        let mut i = 0;
        while i < 254 {
            inv = gf_mul(inv, x as u8);
            i += 1;
        }
        if x == 0 {
            inv = 0;
        }
        table[x] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        x += 1;
    }
    table
}

const fn inv_sbox(sbox: &[u8; 256]) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        table[sbox[x] as usize] = x as u8;
        x += 1;
    }
    table
}

pub const SBOX: [u8; 256] = sbox();
pub const INV_SBOX: [u8; 256] = inv_sbox(&SBOX);

/// An AES key expanded into its round keys.
pub struct Aes {
    /// The round keys, 16 bytes per round.
    round_keys: Vec<[u8; 16]>,
}

impl Aes {
    /// The key schedule of FIPS 197, section 5.2, or none unless the key
    /// has 16, 24 or 32 bytes.
    pub fn new(key: &[u8]) -> Option<Self> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return None;
        }
        let nk = key.len() / 4;
        let rounds = nk + 6;
        let mut words: Vec<[u8; 4]> = key.as_chunks::<4>().0.to_vec();
        let mut rcon = 1u8;
        for i in nk..4 * (rounds + 1) {
            let mut temp = words.get(i - 1).copied().unwrap_or_default();
            if i % nk == 0 {
                temp.rotate_left(1);
                temp = temp.map(|b| SBOX[usize::from(b)]);
                temp[0] ^= rcon;
                rcon = gf_mul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                temp = temp.map(|b| SBOX[usize::from(b)]);
            }
            let before = words.get(i - nk).copied().unwrap_or_default();
            words.push(std::array::from_fn(|j| before[j] ^ temp[j]));
        }
        let round_keys = words
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| std::array::from_fn(|j| w[j / 4][j % 4]))
            .collect();
        Some(Aes { round_keys })
    }

    /// The inverse cipher of FIPS 197, section 5.3, on one block.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut keys = self.round_keys.iter();
        if let Some(key) = keys.next() {
            add_round_key(block, key);
        }
        let last = self.round_keys.len().saturating_sub(2);
        for (round, key) in keys.enumerate() {
            for b in block.iter_mut() {
                *b = SBOX[usize::from(*b)];
            }
            shift_rows(block);
            if round < last {
                mix_columns(block);
            }
            add_round_key(block, key);
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut keys = self.round_keys.iter().rev();
        if let Some(key) = keys.next() {
            add_round_key(block, key);
        }
        let last = self.round_keys.len().saturating_sub(2);
        for (round, key) in keys.enumerate() {
            inv_shift_rows(block);
            for b in block.iter_mut() {
                *b = INV_SBOX[usize::from(*b)];
            }
            add_round_key(block, key);
            if round < last {
                inv_mix_columns(block);
            }
        }
    }
}

fn add_round_key(block: &mut [u8; 16], key: &[u8; 16]) {
    for (b, k) in block.iter_mut().zip(key) {
        *b ^= k;
    }
}

/// Row `r` of the state, the bytes `r`, `r + 4`, `r + 8` and `r + 12`,
/// moves `r` columns to the right.
fn shift_rows(block: &mut [u8; 16]) {
    let state = *block;
    for (i, b) in block.iter_mut().enumerate() {
        let (row, column) = (i % 4, i / 4);
        *b = state[row + 4 * ((column + row) % 4)];
    }
}

fn mix_columns(block: &mut [u8; 16]) {
    for column in block.as_chunks_mut::<4>().0 {
        let [a, b, c, d] = *column;
        let mix = |w, x, y, z| gf_mul(w, 2) ^ gf_mul(x, 3) ^ y ^ z;
        *column = [
            mix(a, b, c, d),
            mix(b, c, d, a),
            mix(c, d, a, b),
            mix(d, a, b, c),
        ];
    }
}

fn inv_shift_rows(block: &mut [u8; 16]) {
    let state = *block;
    for (i, b) in block.iter_mut().enumerate() {
        let (row, column) = (i % 4, i / 4);
        *b = state[row + 4 * ((column + 4 - row) % 4)];
    }
}

fn inv_mix_columns(block: &mut [u8; 16]) {
    for column in block.as_chunks_mut::<4>().0 {
        let [a, b, c, d] = *column;
        let mix = |w, x, y, z| gf_mul(w, 14) ^ gf_mul(x, 11) ^ gf_mul(y, 13) ^ gf_mul(z, 9);
        *column = [
            mix(a, b, c, d),
            mix(b, c, d, a),
            mix(c, d, a, b),
            mix(d, a, b, c),
        ];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn the_sbox_matches_fips_197() {
        assert_eq!(&SBOX[..4], [0x63, 0x7c, 0x77, 0x7b]);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        assert_eq!(INV_SBOX[0xed], 0x53);
    }

    /// FIPS 197, appendix C.
    #[test]
    fn keys_of_other_lengths_are_refused() {
        for len in [0, 4, 15, 17, 28, 33] {
            assert!(Aes::new(&vec![0; len]).is_none(), "{len}");
        }
    }

    #[test]
    fn blocks_go_both_ways_like_the_examples_of_fips_197() {
        let plain = hex("00112233445566778899aabbccddeeff");
        let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let cases = [
            (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (32, "8ea2b7ca516745bfeafc49904b496089"),
        ];
        for (len, cipher) in cases {
            let mut block: [u8; 16] = hex(cipher).try_into().expect("block");
            let aes = Aes::new(&key[..len]).expect("key");
            aes.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), plain, "{len}");
            aes.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher), "{len}");
        }
    }
}
