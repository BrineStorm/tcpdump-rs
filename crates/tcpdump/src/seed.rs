//! The SEED block cipher of RFC 4269. The original takes it from libcrypto
//! to decrypt ESP with `-E`.

use crate::modes::array;
use crate::sboxes::{SEED_S0, SEED_S1};

/// The function G, four lookups of S0 and S1 under the masks of the
/// tables SS0 to SS3 of libcrypto.
fn g(x: u32) -> u32 {
    let [x0, x1, x2, x3] = x.to_le_bytes();
    let ss = |table: &[u8; 256], i: u8, mask: u32| {
        u32::from(table[usize::from(i)]).wrapping_mul(0x0101_0101) & mask
    };
    ss(&SEED_S0, x0, 0x3fcf_f3fc)
        ^ ss(&SEED_S1, x1, 0xfc3f_cff3)
        ^ ss(&SEED_S0, x2, 0xf3fc_3fcf)
        ^ ss(&SEED_S1, x3, 0xcff3_fc3f)
}

/// The round function F of the right half and the round key.
fn f((c, d): (u32, u32), (k0, k1): (u32, u32)) -> (u32, u32) {
    let c = c ^ k0;
    let d = g(c ^ d ^ k1);
    let c = g(c.wrapping_add(d));
    let d = g(d.wrapping_add(c));
    (c.wrapping_add(d), d)
}

/// A SEED key of 16 bytes, 16 rounds.
pub struct Seed {
    k: [(u32, u32); 16],
}

impl Seed {
    pub fn new(key: &[u8]) -> Self {
        let key = u128::from_be_bytes(array(key));
        let (mut a, mut b) = ((key >> 64) as u64, key as u64);
        // The constants KC, the golden ratio rotated by one bit a round.
        let mut kc = 0x9e37_79b9_u32;
        let k = std::array::from_fn(|i| {
            let (k0, k1, k2, k3) = ((a >> 32) as u32, a as u32, (b >> 32) as u32, b as u32);
            let round = (
                g(k0.wrapping_add(k2).wrapping_sub(kc)),
                g(k1.wrapping_sub(k3).wrapping_add(kc)),
            );
            if i % 2 == 0 {
                a = a.rotate_right(8);
            } else {
                b = b.rotate_left(8);
            }
            kc = kc.rotate_left(1);
            round
        });
        Seed { k }
    }

    fn rounds<'a>(block: &mut [u8; 16], keys: impl Iterator<Item = &'a (u32, u32)>) {
        let x = u128::from_be_bytes(*block);
        let word = |n: u32| (x >> n) as u32;
        let (mut l, mut r) = ((word(96), word(64)), (word(32), word(0)));
        for &k in keys {
            let (t0, t1) = f(r, k);
            (l, r) = (r, (l.0 ^ t0, l.1 ^ t1));
        }
        // The last round leaves the halves in place.
        let [a, b, c, d] = [r.0, r.1, l.0, l.1].map(u128::from);
        *block = (a << 96 | b << 64 | c << 32 | d).to_be_bytes();
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        Self::rounds(block, self.k.iter());
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        Self::rounds(block, self.k.iter().rev());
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

    /// RFC 4269, appendix B.
    #[test]
    fn blocks_go_both_ways_like_the_examples_of_rfc_4269() {
        let counting = "000102030405060708090a0b0c0d0e0f";
        let zero = "00000000000000000000000000000000";
        let cases = [
            (zero, counting, "5ebac6e0054e166819aff1cc6d346cdb"),
            (counting, zero, "c11f22f20140505084483597e4370f43"),
        ];
        for (key, plain, cipher) in cases {
            let seed = Seed::new(&hex(key));
            let mut block: [u8; 16] = hex(cipher).try_into().expect("block");
            seed.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(plain), "{key}");
            seed.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher), "{key}");
        }
    }
}
