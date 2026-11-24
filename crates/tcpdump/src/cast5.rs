//! The CAST-128 block cipher of RFC 2144, CAST5 in libcrypto. The original
//! takes it from libcrypto to decrypt ESP with `-E`.

use crate::modes::array;
use crate::sboxes::CAST5_S;

fn s(table: usize, i: u8) -> u32 {
    CAST5_S[table][usize::from(i)]
}

/// The bytes of the array being written that the second to the fourth
/// word of a step of the key schedule look up in S5 to S8.
const LOOKUPS: [[usize; 4]; 3] = [[0, 2, 1, 3], [7, 6, 5, 4], [10, 9, 11, 8]];

/// The S-boxes S7, S8, S5 and S6 of the fifth lookup of each word.
const FIFTH: [usize; 4] = [6, 7, 4, 5];

/// One step of the key schedule, RFC 2144, section 2.4. Each word of `dst`
/// is a word of `src` XOR five lookups. The first word looks up only `src`,
/// the others look up the words of `dst` before them.
fn step(
    dst: &mut [u8; 16],
    src: &[u8; 16],
    words: [usize; 4],
    first: [usize; 4],
    fifth: [usize; 4],
) {
    for (line, ((w, e), box5)) in words.iter().zip(fifth).zip(FIFTH).enumerate() {
        let (from, idx) = match line.checked_sub(1).and_then(|l| LOOKUPS.get(l)) {
            Some(idx) => (*dst, *idx),
            None => (*src, first),
        };
        let mut v = u32::from_be_bytes(array(src.get(4 * w..).unwrap_or_default()));
        for (table, &i) in (4..8).zip(&idx) {
            v ^= s(table, from[i]);
        }
        v ^= s(box5, src[e]);
        if let Some(out) = dst.get_mut(4 * line..4 * line + 4) {
            out.copy_from_slice(&v.to_be_bytes());
        }
    }
}

/// Four subkeys from the bytes of `a`, each the XOR of S5 to S8 and one more
/// lookup in S5, S6, S7 and S8 in turn.
fn subkeys(a: &[u8; 16], idx: [[usize; 5]; 4]) -> [u32; 4] {
    let mut table = 3;
    idx.map(|[i0, i1, i2, i3, i4]| {
        table += 1;
        s(4, a[i0]) ^ s(5, a[i1]) ^ s(6, a[i2]) ^ s(7, a[i3]) ^ s(table, a[i4])
    })
}

/// The bytes that the four groups of subkeys of RFC 2144, section 2.4,
/// look up. The groups come from z, x, z and x in turn.
const KEYS: [[[usize; 5]; 4]; 4] = [
    [
        [8, 9, 7, 6, 2],
        [10, 11, 5, 4, 6],
        [12, 13, 3, 2, 9],
        [14, 15, 1, 0, 12],
    ],
    [
        [3, 2, 12, 13, 8],
        [1, 0, 14, 15, 13],
        [7, 6, 8, 9, 3],
        [5, 4, 10, 11, 7],
    ],
    [
        [3, 2, 12, 13, 9],
        [1, 0, 14, 15, 12],
        [7, 6, 8, 9, 2],
        [5, 4, 10, 11, 6],
    ],
    [
        [8, 9, 7, 6, 3],
        [10, 11, 5, 4, 7],
        [12, 13, 3, 2, 8],
        [14, 15, 1, 0, 13],
    ],
];

/// A CAST5 key of 16 bytes, 16 rounds.
pub struct Cast5 {
    km: [u32; 16],
    kr: [u32; 16],
}

impl Cast5 {
    pub fn new(key: &[u8]) -> Self {
        let mut x: [u8; 16] = array(key);
        let mut z = [0; 16];
        let mut k = Vec::with_capacity(32);
        let z_step = |z: &mut [u8; 16], x: &[u8; 16]| {
            step(z, x, [0, 2, 3, 1], [13, 15, 12, 14], [8, 10, 9, 11]);
        };
        let x_step = |x: &mut [u8; 16], z: &[u8; 16]| {
            step(x, z, [2, 0, 1, 3], [5, 7, 4, 6], [0, 2, 1, 3]);
        };
        for _ in 0..2 {
            let [ka, kb, kc, kd] = KEYS;
            z_step(&mut z, &x);
            k.extend(subkeys(&z, ka));
            x_step(&mut x, &z);
            k.extend(subkeys(&x, kb));
            z_step(&mut z, &x);
            k.extend(subkeys(&z, kc));
            x_step(&mut x, &z);
            k.extend(subkeys(&x, kd));
        }
        let key = |i: usize| k.get(i).copied().unwrap_or_default();
        Cast5 {
            km: std::array::from_fn(key),
            kr: std::array::from_fn(|i| key(16 + i) & 31),
        }
    }

    /// The round function of round `i`, counted from 0.
    fn f(&self, i: usize, d: u32) -> u32 {
        let (km, kr) = (self.km[i], self.kr[i]);
        match i % 3 {
            0 => {
                let [a, b, c, e] = km.wrapping_add(d).rotate_left(kr).to_be_bytes();
                ((s(0, a) ^ s(1, b)).wrapping_sub(s(2, c))).wrapping_add(s(3, e))
            }
            1 => {
                let [a, b, c, e] = (km ^ d).rotate_left(kr).to_be_bytes();
                (s(0, a).wrapping_sub(s(1, b)).wrapping_add(s(2, c))) ^ s(3, e)
            }
            _ => {
                let [a, b, c, e] = km.wrapping_sub(d).rotate_left(kr).to_be_bytes();
                (s(0, a).wrapping_add(s(1, b)) ^ s(2, c)).wrapping_sub(s(3, e))
            }
        }
    }

    fn rounds(&self, block: &mut [u8; 8], order: impl Iterator<Item = usize>) {
        let x = u64::from_be_bytes(*block);
        let (mut l, mut r) = ((x >> 32) as u32, x as u32);
        for i in order {
            (l, r) = (r, l ^ self.f(i, r));
        }
        *block = (u64::from(r) << 32 | u64::from(l)).to_be_bytes();
    }

    pub fn encrypt_block(&self, block: &mut [u8; 8]) {
        self.rounds(block, 0..16);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 8]) {
        self.rounds(block, (0..16).rev());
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

    /// RFC 2144, appendix B.1, the 128-bit key.
    #[test]
    fn blocks_go_both_ways_like_the_example_of_rfc_2144() {
        let cast = Cast5::new(&hex("0123456712345678234567893456789a"));
        let mut block: [u8; 8] = hex("238b4fe5847e44b2").try_into().expect("block");
        cast.decrypt_block(&mut block);
        assert_eq!(block.to_vec(), hex("0123456789abcdef"));
        cast.encrypt_block(&mut block);
        assert_eq!(block.to_vec(), hex("238b4fe5847e44b2"));
    }
}
