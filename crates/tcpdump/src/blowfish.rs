//! The Blowfish block cipher of Bruce Schneier. The original takes it from
//! libcrypto to decrypt ESP with `-E`.

use crate::sboxes::{BLOWFISH_P, BLOWFISH_S};

/// A Blowfish key, the P-array and the S-boxes that it makes.
pub struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    pub fn new(key: &[u8]) -> Self {
        let mut bf = Blowfish {
            p: BLOWFISH_P,
            s: BLOWFISH_S,
        };
        let mut bytes = key.iter().cycle();
        for p in &mut bf.p {
            let word = std::array::from_fn(|_| bytes.next().copied().unwrap_or_default());
            *p ^= u32::from_be_bytes(word);
        }
        // Each pair of words of the tables is the encryption of the pair
        // before it, the first of zeros.
        let mut block = (0, 0);
        for i in 0..9 {
            block = bf.encrypt_words(block);
            (bf.p[2 * i], bf.p[2 * i + 1]) = block;
        }
        for t in 0..4 {
            for i in 0..128 {
                block = bf.encrypt_words(block);
                (bf.s[t][2 * i], bf.s[t][2 * i + 1]) = block;
            }
        }
        bf
    }

    fn f(&self, x: u32) -> u32 {
        let [a, b, c, d] = x.to_be_bytes();
        let [s0, s1, s2, s3] = &self.s;
        (s0[usize::from(a)].wrapping_add(s1[usize::from(b)]) ^ s2[usize::from(c)])
            .wrapping_add(s3[usize::from(d)])
    }

    /// Sixteen rounds, then the last two keys on the halves.
    fn rounds(
        &self,
        (mut l, mut r): (u32, u32),
        keys: impl Iterator<Item = u32>,
        (k16, k17): (u32, u32),
    ) -> (u32, u32) {
        for k in keys {
            l ^= k;
            r ^= self.f(l);
            (l, r) = (r, l);
        }
        (r ^ k17, l ^ k16)
    }

    fn encrypt_words(&self, block: (u32, u32)) -> (u32, u32) {
        let [.., p16, p17] = self.p;
        self.rounds(block, self.p.iter().take(16).copied(), (p16, p17))
    }

    fn decrypt_words(&self, block: (u32, u32)) -> (u32, u32) {
        let [p0, p1, ..] = self.p;
        self.rounds(block, self.p.iter().skip(2).rev().copied(), (p1, p0))
    }

    pub fn encrypt_block(&self, block: &mut [u8; 8]) {
        *block = join(self.encrypt_words(split(block)));
    }

    pub fn decrypt_block(&self, block: &mut [u8; 8]) {
        *block = join(self.decrypt_words(split(block)));
    }
}

fn split(block: &[u8; 8]) -> (u32, u32) {
    let x = u64::from_be_bytes(*block);
    ((x >> 32) as u32, x as u32)
}

fn join((l, r): (u32, u32)) -> [u8; 8] {
    (u64::from(l) << 32 | u64::from(r)).to_be_bytes()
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

    /// The test vectors of Eric Young that Bruce Schneier publishes.
    #[test]
    fn blocks_go_both_ways_like_the_published_vectors() {
        let cases = [
            ("0000000000000000", "0000000000000000", "4ef997456198dd78"),
            ("ffffffffffffffff", "ffffffffffffffff", "51866fd5b85ecb8a"),
            ("3000000000000000", "1000000000000001", "7d856f9a613063f2"),
            ("fedcba9876543210", "0123456789abcdef", "0aceab0fc6a0a28d"),
        ];
        for (key, plain, cipher) in cases {
            let bf = Blowfish::new(&hex(key));
            let mut block: [u8; 8] = hex(cipher).try_into().expect("block");
            bf.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(plain), "{key}");
            bf.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher), "{key}");
        }
    }
}
