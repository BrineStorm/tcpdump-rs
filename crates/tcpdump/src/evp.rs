//! The ciphers of libcrypto that `-E` names, `EVP_get_cipherbyname` and
//! `EVP_DecryptUpdate` without padding.

use crate::aes::Aes;
use crate::aria::Aria;
use crate::blowfish::Blowfish;
use crate::camellia::Camellia;
use crate::cast5::Cast5;
use crate::chacha20::chacha20;
use crate::des::{Des, Des3, DesX};
use crate::evp_names::EVP_NAMES;
use crate::modes::{self, BlockCipher, array};
use crate::rc2::Rc2;
use crate::rc4::rc4;
use crate::seed::Seed;
use crate::sm4::Sm4;

/// A block cipher with the length of its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Aes(usize),
    Aria(usize),
    Blowfish,
    Camellia(usize),
    Cast5,
    Des,
    Des3(usize),
    DesX,
    /// RC2 with the length of its key and its effective bits.
    Rc2(usize, usize),
    Seed,
    Sm4,
}

/// A mode of a block cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ecb,
    Cbc,
    Cfb,
    Cfb1,
    Cfb8,
    Ofb,
    Ctr,
    Gcm,
    Ccm,
    Ocb,
    Xts,
    Wrap,
    WrapPad,
    CmsWrap,
}

/// A cipher found by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Block(Block, Mode),
    /// RC4 with the length of its key.
    Rc4(usize),
    /// ChaCha20, alone or as the cipher of the AEAD of RFC 8439.
    ChaCha20 {
        poly1305: bool,
    },
}

impl Block {
    /// The length of the key, two keys for XTS.
    fn key_len(self) -> usize {
        match self {
            Block::Aes(n) | Block::Aria(n) | Block::Camellia(n) | Block::Des3(n) => n,
            Block::Rc2(n, _) => n,
            Block::Blowfish | Block::Cast5 | Block::Seed | Block::Sm4 => 16,
            Block::Des => 8,
            Block::DesX => 24,
        }
    }

    fn size(self) -> usize {
        match self {
            Block::Aes(_) | Block::Aria(_) | Block::Camellia(_) | Block::Seed | Block::Sm4 => 16,
            Block::Blowfish
            | Block::Cast5
            | Block::Des
            | Block::Des3(_)
            | Block::DesX
            | Block::Rc2(..) => 8,
        }
    }
}

fn mode(name: &str) -> Option<Mode> {
    Some(match name {
        "ECB" => Mode::Ecb,
        // The stitched ciphers decrypt like CBC when no TLS record is set.
        "CBC" | "CBC-HMAC-SHA1" | "CBC-HMAC-SHA256" => Mode::Cbc,
        "CFB" => Mode::Cfb,
        "CFB1" => Mode::Cfb1,
        "CFB8" => Mode::Cfb8,
        "OFB" => Mode::Ofb,
        "CTR" => Mode::Ctr,
        "GCM" => Mode::Gcm,
        "CCM" => Mode::Ccm,
        "OCB" => Mode::Ocb,
        "XTS" => Mode::Xts,
        "WRAP" => Mode::Wrap,
        "WRAP-PAD" => Mode::WrapPad,
        _ => return None,
    })
}

/// The cipher of an algorithm name of libcrypto, such as `AES-128-CBC`.
fn algorithm(name: &str) -> Option<Cipher> {
    let block = |b, m| Some(Cipher::Block(b, mode(m)?));
    let bytes = |bits: &str| Some(bits.parse::<usize>().ok()? / 8);
    match name {
        // The stitched cipher decrypts like RC4 when no TLS record is set.
        "RC4" | "RC4-HMAC-MD5" => return Some(Cipher::Rc4(16)),
        "RC4-40" => return Some(Cipher::Rc4(5)),
        "CHACHA20" => return Some(Cipher::ChaCha20 { poly1305: false }),
        "CHACHA20-POLY1305" => return Some(Cipher::ChaCha20 { poly1305: true }),
        "DES-EDE" => return block(Block::Des3(16), "ECB"),
        "DES-EDE3" => return block(Block::Des3(24), "ECB"),
        "DESX-CBC" => return block(Block::DesX, "CBC"),
        "RC2-40-CBC" => return block(Block::Rc2(5, 40), "CBC"),
        "RC2-64-CBC" => return block(Block::Rc2(8, 64), "CBC"),
        "ID-SMIME-ALG-CMS3DESWRAP" => return Some(Cipher::Block(Block::Des3(24), Mode::CmsWrap)),
        _ => {}
    }
    if let Some(rest) = name.strip_prefix("ID-AES") {
        let (bits, m) = rest.split_once('-')?;
        return block(Block::Aes(bytes(bits)?), m);
    }
    let (family, rest) = name.split_once('-')?;
    match family {
        "AES" | "ARIA" | "CAMELLIA" => {
            let (bits, m) = rest.split_once('-')?;
            let n = bytes(bits)?;
            match family {
                // XTS takes two keys.
                "AES" if m == "XTS" => block(Block::Aes(2 * n), m),
                "AES" => block(Block::Aes(n), m),
                "ARIA" => block(Block::Aria(n), m),
                _ => block(Block::Camellia(n), m),
            }
        }
        "BF" => block(Block::Blowfish, rest),
        "CAST5" => block(Block::Cast5, rest),
        "RC2" => block(Block::Rc2(16, 128), rest),
        "SEED" => block(Block::Seed, rest),
        "SM4" => block(Block::Sm4, rest),
        "DES" => match rest.split_once('-') {
            Some(("EDE", m)) => block(Block::Des3(16), m),
            Some(("EDE3", m)) => block(Block::Des3(24), m),
            _ => block(Block::Des, rest),
        },
        _ => None,
    }
}

impl Cipher {
    /// `EVP_get_cipherbyname`, which ignores the case of the name.
    pub fn by_name(name: &[u8]) -> Option<Cipher> {
        let name = name.to_ascii_lowercase();
        let i = EVP_NAMES
            .binary_search_by(|(n, _)| n.as_bytes().cmp(&name))
            .ok()?;
        let &(_, algorithm_name) = EVP_NAMES.get(i)?;
        algorithm(algorithm_name)
    }

    /// `EVP_CIPHER_CTX_block_size`. The modes that run as a stream have
    /// blocks of 1 byte.
    pub fn block_size(self) -> usize {
        match self {
            Cipher::Block(b, Mode::Ecb | Mode::Cbc) => b.size(),
            Cipher::Block(_, Mode::Ocb) => 16,
            Cipher::Block(_, Mode::Wrap | Mode::WrapPad | Mode::CmsWrap) => 8,
            Cipher::Block(..) | Cipher::Rc4(_) | Cipher::ChaCha20 { .. } => 1,
        }
    }

    /// `EVP_CIPHER_iv_length`.
    pub fn iv_len(self) -> usize {
        match self {
            Cipher::Block(_, Mode::Ecb | Mode::CmsWrap) | Cipher::Rc4(_) => 0,
            Cipher::ChaCha20 { poly1305: false } => 16,
            Cipher::ChaCha20 { poly1305: true } => 12,
            Cipher::Block(_, Mode::Gcm | Mode::Ccm | Mode::Ocb) => 12,
            Cipher::Block(_, Mode::Xts) => 16,
            Cipher::Block(_, Mode::Wrap) => 8,
            Cipher::Block(_, Mode::WrapPad) => 4,
            Cipher::Block(b, _) => b.size(),
        }
    }

    /// Decrypts `ct`, whose length is a multiple of the block size, with
    /// the first bytes of `secret` as the key. The buffer of print-esp.c,
    /// do_decrypt, or none when `EVP_DecryptUpdate` fails.
    pub fn decrypt(self, secret: &[u8; 256], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let (block, mode) = match self {
            Cipher::Block(block, mode) => (block, mode),
            Cipher::Rc4(n) => return Some(rc4(secret.get(..n).unwrap_or_default(), ct)),
            // The AEAD keeps the block of counter 0 for the key of Poly1305.
            Cipher::ChaCha20 { poly1305: true } => {
                return Some(chacha20(secret, &[&[1, 0, 0, 0], iv].concat(), ct));
            }
            Cipher::ChaCha20 { poly1305: false } => return Some(chacha20(secret, iv, ct)),
        };
        let n = block.key_len();
        let key = secret.get(..n).unwrap_or_default();
        match block {
            Block::Aes(_) if mode == Mode::Xts => {
                let half = |k: &[u8]| Aes::new(k);
                let (data, tweak) = key.split_at(n / 2);
                modes::xts(&half(data), &half(tweak), array(iv), ct)
            }
            Block::Aes(_) => run::<16>(&Aes::new(key), mode, iv, ct),
            Block::Aria(_) => run::<16>(&Aria::new(key), mode, iv, ct),
            Block::Camellia(_) => run::<16>(&Camellia::new(key), mode, iv, ct),
            Block::Seed => run::<16>(&Seed::new(key), mode, iv, ct),
            Block::Sm4 => run::<16>(&Sm4::new(key), mode, iv, ct),
            Block::Des => run::<8>(&Des::new(array(key)), mode, iv, ct),
            Block::Des3(_) => run::<8>(&Des3::new(key), mode, iv, ct),
            Block::DesX => run::<8>(&DesX::new(key), mode, iv, ct),
            Block::Blowfish => run::<8>(&Blowfish::new(key), mode, iv, ct),
            Block::Cast5 => run::<8>(&Cast5::new(key), mode, iv, ct),
            Block::Rc2(_, bits) => run::<8>(&Rc2::new(key, bits), mode, iv, ct),
        }
    }
}

/// The modes that work with blocks of any size.
fn run<const N: usize>(c: &impl Modes<N>, mode: Mode, iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let iv_n: [u8; N] = array(iv);
    Some(match mode {
        Mode::Ecb => modes::ecb_cbc(c, None, ct),
        Mode::Cbc => modes::ecb_cbc(c, Some(iv_n), ct),
        Mode::Cfb => modes::cfb(c, iv_n, ct),
        Mode::Cfb1 => modes::cfb1(c, iv_n, ct),
        Mode::Cfb8 => modes::cfb8(c, iv_n, ct),
        Mode::Ofb => modes::ofb(c, iv_n, ct),
        Mode::Ctr => modes::ctr(c, iv_n, ct, false),
        // libcrypto wants the length of the message before CCM decrypts.
        Mode::Ccm => return None,
        Mode::Gcm | Mode::Ocb | Mode::Xts | Mode::Wrap | Mode::WrapPad | Mode::CmsWrap => {
            return c.special(mode, iv, ct);
        }
    })
}

/// The modes that need a certain block size.
trait Modes<const N: usize>: BlockCipher<N> {
    fn special(&self, mode: Mode, iv: &[u8], ct: &[u8]) -> Option<Vec<u8>>;
}

impl<B: BlockCipher<16>> Modes<16> for B {
    fn special(&self, mode: Mode, iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        match mode {
            Mode::Gcm => Some(modes::gcm(self, iv, ct)),
            Mode::Ocb => Some(modes::ocb(self, iv, ct)),
            Mode::Wrap => modes::unwrap(self, iv, ct),
            Mode::WrapPad => modes::unwrap_pad(self, iv, ct),
            _ => None,
        }
    }
}

impl<B: BlockCipher<8>> Modes<8> for B {
    fn special(&self, mode: Mode, _iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        match mode {
            Mode::CmsWrap => modes::cms_unwrap(self, ct),
            _ => None,
        }
    }
}

/// The ciphers whose blocks are arrays of bytes.
macro_rules! block_cipher {
    ($n:literal: $($cipher:ty),*) => {$(
        impl BlockCipher<$n> for $cipher {
            fn encrypt(&self, block: &mut [u8; $n]) {
                self.encrypt_block(block);
            }
            fn decrypt(&self, block: &mut [u8; $n]) {
                self.decrypt_block(block);
            }
        }
    )*};
}

block_cipher!(16: Aes, Aria, Camellia, Seed, Sm4);
block_cipher!(8: Blowfish, Cast5, Des3, DesX, Rc2);

impl BlockCipher<8> for Des {
    fn encrypt(&self, block: &mut [u8; 8]) {
        *block = self.encrypt_block(u64::from_be_bytes(*block)).to_be_bytes();
    }
    fn decrypt(&self, block: &mut [u8; 8]) {
        *block = self.decrypt_block(u64::from_be_bytes(*block)).to_be_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::md5::md5;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn the_names_are_sorted_for_the_search() {
        assert!(EVP_NAMES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn every_name_of_libcrypto_has_a_cipher() {
        for (name, algorithm_name) in EVP_NAMES {
            assert!(
                Cipher::by_name(name.as_bytes()).is_some(),
                "{algorithm_name}"
            );
        }
    }

    #[test]
    fn names_are_found_regardless_of_case() {
        let aes = Cipher::Block(Block::Aes(16), Mode::Cbc);
        assert_eq!(Cipher::by_name(b"AES128"), Some(aes));
        assert_eq!(Cipher::by_name(b"Aes-128-Cbc"), Some(aes));
        assert_eq!(Cipher::by_name(b"2.16.840.1.101.3.4.1.2"), Some(aes));
        let des3 = Cipher::Block(Block::Des3(24), Mode::Cbc);
        assert_eq!(Cipher::by_name(b"des3"), Some(des3));
        assert_eq!(Cipher::by_name(b"des-ede3-cbc"), Some(des3));
        assert_eq!(
            Cipher::by_name(b"des-ede3-ecb"),
            Some(Cipher::Block(Block::Des3(24), Mode::Ecb))
        );
        assert_eq!(
            Cipher::by_name(b"aes-256-xts"),
            Some(Cipher::Block(Block::Aes(64), Mode::Xts))
        );
        // print-esp.c strips "-cbc", and libcrypto has no such name.
        assert_eq!(Cipher::by_name(b"aes-128"), None);
        assert_eq!(Cipher::by_name(b"3des"), None);
    }

    /// The patterns of maint/esp_vectors.py.
    fn pattern_secret() -> [u8; 256] {
        std::array::from_fn(|i| if i < 64 { (i * 7 + 3) as u8 } else { 0 })
    }

    fn pattern_iv(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 13 + 5) as u8).collect()
    }

    fn pattern_ct(n: usize) -> Vec<u8> {
        (0..n)
            .map(|j| ((j * 29 + n * 11 + 17) % 256) as u8)
            .collect()
    }

    /// tests/esp_vectors.txt, written by maint/esp_vectors.py with the
    /// libcrypto of the build of the original.
    #[test]
    fn decryption_matches_libcrypto() {
        let vectors = include_str!("../../../tests/esp_vectors.txt");
        let mut failures = Vec::new();
        let mut checked = 0;
        for line in vectors.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            let name = fields[0];
            let (alias, _) = EVP_NAMES.iter().find(|(_, a)| *a == name).expect(name);
            let cipher = Cipher::by_name(alias.as_bytes()).expect(name);
            match fields[1..] {
                ["iv", iv, "block", block] => {
                    let expected = (iv.parse().expect("iv"), block.parse().expect("block"));
                    if (cipher.iv_len(), cipher.block_size()) != expected {
                        failures.push(format!("{name}: iv and block {expected:?}"));
                    }
                }
                [secret, ct, result] => {
                    let secret = if secret == "a" {
                        pattern_secret()
                    } else {
                        [0; 256]
                    };
                    let ct = match ct.strip_prefix("hex:") {
                        Some(h) => hex(h),
                        None => pattern_ct(ct.parse().expect("length")),
                    };
                    let pt = cipher.decrypt(&secret, &pattern_iv(cipher.iv_len()), &ct);
                    let got = pt.map_or("!update".to_owned(), |pt| {
                        assert_eq!(pt.len(), ct.len(), "{line}");
                        md5(&pt).iter().map(|b| format!("{b:02x}")).collect()
                    });
                    if got != result {
                        failures.push(line.to_owned());
                    }
                    checked += 1;
                }
                _ => panic!("{line}"),
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {checked}: {:#?}",
            failures.len(),
            &failures[..failures.len().min(12)]
        );
    }
}
