//! The SM4 block cipher of GB/T 32907-2016. The original takes it from
//! libcrypto to decrypt ESP with `-E`.

use crate::modes::array;
use crate::sboxes::SM4_SBOX;

/// The system parameter FK.
const FK: [u32; 4] = [0xa3b1_bac6, 0x56aa_3350, 0x677d_9197, 0xb270_22dc];

/// The substitution of each byte.
fn tau(x: u32) -> u32 {
    u32::from_be_bytes(x.to_be_bytes().map(|b| SM4_SBOX[usize::from(b)]))
}

/// The round function T of the data.
fn t(x: u32) -> u32 {
    let b = tau(x);
    b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24)
}

/// The round function T' of the key schedule.
fn t_key(x: u32) -> u32 {
    let b = tau(x);
    b ^ b.rotate_left(13) ^ b.rotate_left(23)
}

/// The fixed parameter CK of round `i`, bytes of `(4i + j) * 7` modulo 256.
fn ck(i: usize) -> u32 {
    u32::from_be_bytes(std::array::from_fn(|j| ((4 * i + j) * 7) as u8))
}

fn run(keys: impl Iterator<Item = u32>, block: &mut [u8; 16]) {
    let mut x: [u32; 4] =
        std::array::from_fn(|i| u32::from_be_bytes(array(block.get(4 * i..).unwrap_or_default())));
    for rk in keys {
        let [x0, x1, x2, x3] = x;
        x = [x1, x2, x3, x0 ^ t(x1 ^ x2 ^ x3 ^ rk)];
    }
    let [x0, x1, x2, x3] = x;
    for (out, word) in block
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([x3, x2, x1, x0])
    {
        *out = word.to_be_bytes();
    }
}

/// An SM4 key of 16 bytes.
pub struct Sm4 {
    rk: [u32; 32],
}

impl Sm4 {
    pub fn new(key: &[u8]) -> Self {
        let mut k: [u32; 4] = std::array::from_fn(|i| {
            let word = u32::from_be_bytes(array(key.get(4 * i..).unwrap_or_default()));
            word ^ FK.get(i).copied().unwrap_or_default()
        });
        let rk = std::array::from_fn(|i| {
            let [k0, k1, k2, k3] = k;
            let next = k0 ^ t_key(k1 ^ k2 ^ k3 ^ ck(i));
            k = [k1, k2, k3, next];
            next
        });
        Sm4 { rk }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        run(self.rk.iter().copied(), block);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        run(self.rk.iter().rev().copied(), block);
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

    /// GB/T 32907-2016, appendix A, example 1.
    #[test]
    fn blocks_go_both_ways_like_the_example_of_the_standard() {
        let plain = hex("0123456789abcdeffedcba9876543210");
        let cipher = hex("681edf34d206965e86b3e94f536e4246");
        let sm4 = Sm4::new(&plain);
        let mut block: [u8; 16] = cipher.clone().try_into().expect("block");
        sm4.decrypt_block(&mut block);
        assert_eq!(block.to_vec(), plain);
        sm4.encrypt_block(&mut block);
        assert_eq!(block.to_vec(), cipher);
    }
}
