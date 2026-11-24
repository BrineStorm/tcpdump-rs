//! The Camellia block cipher of RFC 3713. The original takes it from
//! libcrypto to decrypt ESP with `-E`.

use crate::modes::array;
use crate::sboxes::CAMELLIA_SBOX1;

/// The key schedule constants Sigma1 to Sigma6.
const SIGMA: [u64; 6] = [
    0xa09e_667f_3bcc_908b,
    0xb67a_e858_4caa_73b2,
    0xc6ef_372f_e94f_82be,
    0x54ff_53a5_f1d3_6f1c,
    0x10e5_27fa_de68_2d1d,
    0xb056_88c2_b3e6_c1fd,
];

fn s1(x: u8) -> u8 {
    CAMELLIA_SBOX1[usize::from(x)]
}

fn s2(x: u8) -> u8 {
    s1(x).rotate_left(1)
}

fn s3(x: u8) -> u8 {
    s1(x).rotate_left(7)
}

fn s4(x: u8) -> u8 {
    s1(x.rotate_left(1))
}

/// The F-function.
fn f(x: u64, k: u64) -> u64 {
    let [t1, t2, t3, t4, t5, t6, t7, t8] = (x ^ k).to_be_bytes();
    let (t1, t2, t3, t4) = (s1(t1), s2(t2), s3(t3), s4(t4));
    let (t5, t6, t7, t8) = (s2(t5), s3(t6), s4(t7), s1(t8));
    u64::from_be_bytes([
        t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8,
        t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8,
        t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8,
        t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7,
        t1 ^ t2 ^ t6 ^ t7 ^ t8,
        t2 ^ t3 ^ t5 ^ t7 ^ t8,
        t3 ^ t4 ^ t5 ^ t6 ^ t8,
        t1 ^ t4 ^ t5 ^ t6 ^ t7,
    ])
}

fn halves(x: u64) -> (u32, u32) {
    ((x >> 32) as u32, x as u32)
}

fn join(hi: u32, lo: u32) -> u64 {
    u64::from(hi) << 32 | u64::from(lo)
}

fn fl(x: u64, k: u64) -> u64 {
    let ((mut x1, mut x2), (k1, k2)) = (halves(x), halves(k));
    x2 ^= (x1 & k1).rotate_left(1);
    x1 ^= x2 | k2;
    join(x1, x2)
}

fn fl_inv(y: u64, k: u64) -> u64 {
    let ((mut y1, mut y2), (k1, k2)) = (halves(y), halves(k));
    y1 ^= y2 | k2;
    y2 ^= (y1 & k1).rotate_left(1);
    join(y1, y2)
}

fn hi(x: u128) -> u64 {
    (x >> 64) as u64
}

fn lo(x: u128) -> u64 {
    x as u64
}

/// The subkeys in the order one direction uses them.
struct Keys {
    kw: [u64; 4],
    k: Vec<u64>,
    ke: Vec<u64>,
}

impl Keys {
    fn reversed(&self) -> Keys {
        let [a, b, c, d] = self.kw;
        Keys {
            kw: [c, d, a, b],
            k: self.k.iter().rev().copied().collect(),
            ke: self.ke.iter().rev().copied().collect(),
        }
    }

    fn run(&self, block: &mut [u8; 16]) {
        let m = u128::from_be_bytes(*block);
        let [w1, w2, w3, w4] = self.kw;
        let (mut d1, mut d2) = (hi(m) ^ w1, lo(m) ^ w2);
        let mut ke = self.ke.as_chunks::<2>().0.iter();
        for (i, &[a, b]) in self.k.as_chunks::<2>().0.iter().enumerate() {
            // An FL layer after every six rounds.
            if i > 0
                && i % 3 == 0
                && let Some(&[c, d]) = ke.next()
            {
                d1 = fl(d1, c);
                d2 = fl_inv(d2, d);
            }
            d2 ^= f(d1, a);
            d1 ^= f(d2, b);
        }
        *block = (u128::from(d2 ^ w3) << 64 | u128::from(d1 ^ w4)).to_be_bytes();
    }
}

/// A Camellia key of 16, 24 or 32 bytes, ready for both directions.
pub struct Camellia {
    encrypt: Keys,
    decrypt: Keys,
}

impl Camellia {
    pub fn new(key: &[u8]) -> Self {
        let kl = u128::from_be_bytes(array(key));
        let rest = key.get(16..).unwrap_or_default();
        let kr = match rest.len() {
            0 => 0,
            8 => {
                let r = u64::from_be_bytes(array(rest));
                u128::from(r) << 64 | u128::from(!r)
            }
            _ => u128::from_be_bytes(array(rest)),
        };
        let mix = |x: u128, s1: u64, s2: u64| {
            let (mut d1, mut d2) = (hi(x), lo(x));
            d2 ^= f(d1, s1);
            d1 ^= f(d2, s2);
            u128::from(d1) << 64 | u128::from(d2)
        };
        let [g1, g2, g3, g4, g5, g6] = SIGMA;
        let ka = mix(mix(kl ^ kr, g1, g2) ^ kl, g3, g4);
        let kb = mix(ka ^ kr, g5, g6);
        let pair = |x: u128, r: u32| {
            let v = x.rotate_left(r);
            [hi(v), lo(v)]
        };
        let encrypt = if rest.is_empty() {
            let mut k = Vec::new();
            for (x, r) in [(ka, 0), (kl, 15), (ka, 15), (kl, 45)] {
                k.extend(pair(x, r));
            }
            k.push(hi(ka.rotate_left(45)));
            k.push(lo(kl.rotate_left(60)));
            for (x, r) in [(ka, 60), (kl, 94), (ka, 94), (kl, 111)] {
                k.extend(pair(x, r));
            }
            Keys {
                kw: [pair(kl, 0), pair(ka, 111)]
                    .concat()
                    .try_into()
                    .unwrap_or_default(),
                k,
                ke: [pair(ka, 30), pair(kl, 77)].concat(),
            }
        } else {
            let k = [
                (kb, 0),
                (kr, 15),
                (ka, 15),
                (kb, 30),
                (kl, 45),
                (ka, 45),
                (kr, 60),
                (kb, 60),
                (kl, 77),
                (kr, 94),
                (ka, 94),
                (kl, 111),
            ];
            Keys {
                kw: [pair(kl, 0), pair(kb, 111)]
                    .concat()
                    .try_into()
                    .unwrap_or_default(),
                k: k.iter().flat_map(|&(x, r)| pair(x, r)).collect(),
                ke: [pair(kr, 30), pair(kl, 60), pair(ka, 77)].concat(),
            }
        };
        let decrypt = encrypt.reversed();
        Camellia { encrypt, decrypt }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.encrypt.run(block);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.decrypt.run(block);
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

    /// RFC 3713, appendix A.
    #[test]
    fn blocks_go_both_ways_like_the_examples_of_rfc_3713() {
        let plain = hex("0123456789abcdeffedcba9876543210");
        let key = hex("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff");
        let cases = [
            (16, "67673138549669730857065648eabe43"),
            (24, "b4993401b3e996f84ee5cee7d79b09b9"),
            (32, "9acc237dff16d76c20ef7c919e3a7509"),
        ];
        for (len, cipher) in cases {
            let mut block: [u8; 16] = hex(cipher).try_into().expect("block");
            let camellia = Camellia::new(&key[..len]);
            camellia.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), plain, "{len}");
            camellia.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher), "{len}");
        }
    }
}
