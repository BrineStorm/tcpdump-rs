//! The ARIA block cipher of RFC 5794. The original takes it from libcrypto
//! to decrypt ESP with `-E`.

use crate::aes::{INV_SBOX, SBOX};
use crate::modes::array;
use crate::sboxes::{ARIA_SB2, ARIA_SB4};

/// The key schedule constants CK1 to CK3, the fraction of 1/pi.
const C: [u128; 3] = [
    0x517c_c1b7_2722_0a94_fe13_abe8_fa9a_6ee0,
    0x6db1_4acc_9e21_c820_ff28_b1d5_ef5d_e2b0,
    0xdb92_371d_2126_e970_0324_9775_04e8_c90e,
];

/// The bytes of the input that each byte of the diffusion layer adds.
const A: [[usize; 7]; 16] = [
    [3, 4, 6, 8, 9, 13, 14],
    [2, 5, 7, 8, 9, 12, 15],
    [1, 4, 6, 10, 11, 12, 15],
    [0, 5, 7, 10, 11, 13, 14],
    [0, 2, 5, 8, 11, 14, 15],
    [1, 3, 4, 9, 10, 14, 15],
    [0, 2, 7, 9, 10, 12, 13],
    [1, 3, 6, 8, 11, 12, 13],
    [0, 1, 4, 7, 10, 13, 15],
    [0, 1, 5, 6, 11, 12, 14],
    [2, 3, 5, 6, 8, 13, 15],
    [2, 3, 4, 7, 9, 12, 14],
    [1, 2, 6, 7, 9, 11, 12],
    [0, 3, 6, 7, 8, 10, 13],
    [0, 3, 4, 5, 9, 11, 14],
    [1, 2, 4, 5, 8, 10, 15],
];

/// The diffusion layer, its own inverse.
fn a(x: u128) -> u128 {
    let x = x.to_be_bytes();
    let byte = |i: usize| x.get(i).copied().unwrap_or_default();
    u128::from_be_bytes(A.map(|row| row.iter().fold(0, |y, &i| y ^ byte(i))))
}

/// The substitution layers SL1 of the odd rounds and SL2 of the even ones.
fn sl(x: u128, odd: bool) -> u128 {
    let mut x = x.to_be_bytes();
    for (i, b) in x.iter_mut().enumerate() {
        let table = match (i % 4, odd) {
            (0, true) | (2, false) => &SBOX,
            (1, true) | (3, false) => &ARIA_SB2,
            (2, true) | (0, false) => &INV_SBOX,
            _ => &ARIA_SB4,
        };
        *b = table[usize::from(*b)];
    }
    u128::from_be_bytes(x)
}

fn fo(d: u128, rk: u128) -> u128 {
    a(sl(d ^ rk, true))
}

fn fe(d: u128, rk: u128) -> u128 {
    a(sl(d ^ rk, false))
}

/// Runs the rounds with one round key more than rounds.
fn run(keys: &[u128], block: &mut [u8; 16]) {
    let mut x = u128::from_be_bytes(*block);
    if let [rounds @ .., last, white] = keys {
        for (i, &k) in rounds.iter().enumerate() {
            x = if i % 2 == 0 { fo(x, k) } else { fe(x, k) };
        }
        x = sl(x ^ last, false) ^ white;
    }
    *block = x.to_be_bytes();
}

/// An ARIA key of 16, 24 or 32 bytes, ready for both directions.
pub struct Aria {
    encrypt: Vec<u128>,
    decrypt: Vec<u128>,
}

impl Aria {
    pub fn new(key: &[u8]) -> Self {
        let kl = u128::from_be_bytes(array(key));
        let kr = u128::from_be_bytes(array(key.get(16..).unwrap_or_default()));
        let [c1, c2, c3] = C;
        let (ck1, ck2, ck3, rounds) = match key.len() {
            16 => (c1, c2, c3, 12),
            24 => (c2, c3, c1, 14),
            _ => (c3, c1, c2, 16),
        };
        let w0 = kl;
        let w1 = fo(w0, ck1) ^ kr;
        let w2 = fe(w1, ck2) ^ w0;
        let w3 = fo(w2, ck3) ^ w1;
        let w = [w0, w1, w2, w3];
        let next = [w1, w2, w3, w0];
        let rotations: [fn(u128) -> u128; 5] = [
            |x| x.rotate_right(19),
            |x| x.rotate_right(31),
            |x| x.rotate_left(61),
            |x| x.rotate_left(31),
            |x| x.rotate_left(19),
        ];
        let encrypt: Vec<u128> = rotations
            .iter()
            .flat_map(|rot| w.iter().zip(next).map(move |(&x, y)| x ^ rot(y)))
            .take(rounds + 1)
            .collect();
        // The decryption keys run backwards through the diffusion layer,
        // all but the first and the last.
        let decrypt = encrypt
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &k)| if i == 0 || i == rounds { k } else { a(k) })
            .collect();
        Aria { encrypt, decrypt }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        run(&self.encrypt, block);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        run(&self.decrypt, block);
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
    fn the_diffusion_layer_is_its_own_inverse() {
        let x = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff;
        assert_eq!(a(a(x)), x);
    }

    /// RFC 5794, appendix A.
    #[test]
    fn blocks_go_both_ways_like_the_examples_of_rfc_5794() {
        let plain = hex("00112233445566778899aabbccddeeff");
        let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let cases = [
            (16, "d718fbd6ab644c739da95f3be6451778"),
            (24, "26449c1805dbe7aa25a468ce263a9e79"),
            (32, "f92bd7c79fb72e2f2b8f80c1972d24fc"),
        ];
        for (len, cipher) in cases {
            let mut block: [u8; 16] = hex(cipher).try_into().expect("block");
            let aria = Aria::new(&key[..len]);
            aria.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), plain, "{len}");
            aria.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher), "{len}");
        }
    }
}
