//! The RC2 block cipher of RFC 2268. The original takes it from libcrypto
//! to decrypt ESP with `-E`.

use crate::sboxes::RC2_PITABLE;

fn pi(i: u8) -> u8 {
    RC2_PITABLE[usize::from(i)]
}

/// The rotations of the four words in a mixing round.
const SHIFTS: [u32; 4] = [1, 2, 3, 5];

/// An RC2 key with its effective length in bits.
pub struct Rc2 {
    k: [u16; 64],
}

impl Rc2 {
    pub fn new(key: &[u8], bits: usize) -> Self {
        let t = key.len().clamp(1, 128);
        let mut l = [0u8; 128];
        for (d, s) in l.iter_mut().zip(key) {
            *d = *s;
        }
        for i in t..128 {
            l[i] = pi(l[i - 1].wrapping_add(l[i - t]));
        }
        // Cut the key down to its effective bits.
        let t8 = bits.div_ceil(8).clamp(1, 128);
        let tm = 0xffu8 >> (8 * t8 - bits.clamp(1, 1024).min(8 * t8));
        l[128 - t8] = pi(l[128 - t8] & tm);
        for i in (0..128 - t8).rev() {
            l[i] = pi(l[i + 1] ^ l[i + t8]);
        }
        Rc2 {
            k: std::array::from_fn(|i| u16::from_le_bytes([l[2 * i], l[2 * i + 1]])),
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 8]) {
        let mut r = words(block);
        let mut j = 0;
        for round in 0..16 {
            for i in 0..4 {
                let (a, b, c) = (r[(i + 3) % 4], r[(i + 2) % 4], r[(i + 1) % 4]);
                let mix = self.k[j].wrapping_add(a & b).wrapping_add(!a & c);
                r[i] = r[i].wrapping_add(mix).rotate_left(SHIFTS[i]);
                j += 1;
            }
            // A mashing round after the fifth and the eleventh mixing round.
            if round == 4 || round == 10 {
                for i in 0..4 {
                    r[i] = r[i].wrapping_add(self.k[usize::from(r[(i + 3) % 4] & 63)]);
                }
            }
        }
        *block = bytes(r);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 8]) {
        let mut r = words(block);
        let mut j = 64;
        for round in (0..16).rev() {
            for i in (0..4).rev() {
                j -= 1;
                let (a, b, c) = (r[(i + 3) % 4], r[(i + 2) % 4], r[(i + 1) % 4]);
                let mix = self.k[j].wrapping_add(a & b).wrapping_add(!a & c);
                r[i] = r[i].rotate_right(SHIFTS[i]).wrapping_sub(mix);
            }
            if round == 5 || round == 11 {
                for i in (0..4).rev() {
                    r[i] = r[i].wrapping_sub(self.k[usize::from(r[(i + 3) % 4] & 63)]);
                }
            }
        }
        *block = bytes(r);
    }
}

fn words(block: &[u8; 8]) -> [u16; 4] {
    let mut r = [0; 4];
    for (w, b) in r.iter_mut().zip(block.as_chunks::<2>().0) {
        *w = u16::from_le_bytes(*b);
    }
    r
}

fn bytes(r: [u16; 4]) -> [u8; 8] {
    let mut block = [0; 8];
    for (b, w) in block.as_chunks_mut::<2>().0.iter_mut().zip(r) {
        *b = w.to_le_bytes();
    }
    block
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

    /// RFC 2268, section 5.
    #[test]
    fn blocks_go_both_ways_like_the_examples_of_rfc_2268() {
        let cases = [
            (
                "0000000000000000",
                63,
                "0000000000000000",
                "ebb773f993278eff",
            ),
            (
                "ffffffffffffffff",
                64,
                "ffffffffffffffff",
                "278b27e42e2f0d49",
            ),
            (
                "3000000000000000",
                64,
                "1000000000000001",
                "30649edf9be7d2c2",
            ),
            ("88", 64, "0000000000000000", "61a8a244adacccf0"),
            (
                "88bca90e90875a7f0f79c384627bafb2",
                128,
                "0000000000000000",
                "2269552ab0f85ca6",
            ),
        ];
        for (key, bits, plain, cipher) in cases {
            let rc2 = Rc2::new(&hex(key), bits);
            let mut block: [u8; 8] = hex(cipher).try_into().expect("block");
            rc2.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(plain), "{key}");
            rc2.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher), "{key}");
        }
    }
}
