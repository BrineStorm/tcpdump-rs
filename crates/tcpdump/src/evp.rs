//! The ciphers of libcrypto that `-E` names, `EVP_get_cipherbyname` and
//! `EVP_DecryptUpdate` without padding. The port decrypts AES and triple
//! DES in the CBC and ECB modes. The other ciphers that libcrypto finds
//! print a `** Not implemented` line.

use crate::aes::Aes;
use crate::des::Des3;
use crate::evp_names::EVP_NAMES;

/// A cipher found by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// AES with a key of 16, 24 or 32 bytes.
    Aes { key_len: usize, cbc: bool },
    /// Triple DES with a key of 16 or 24 bytes.
    Des3 { key_len: usize, cbc: bool },
    /// A cipher of libcrypto that the port lacks, by the name of its
    /// algorithm.
    Unported(&'static str),
}

impl Cipher {
    /// `EVP_get_cipherbyname`, which ignores the case of the name.
    pub fn by_name(name: &[u8]) -> Option<Cipher> {
        let name = name.to_ascii_lowercase();
        let i = EVP_NAMES
            .binary_search_by(|(n, _)| n.as_bytes().cmp(&name))
            .ok()?;
        let (_, algorithm) = EVP_NAMES.get(i)?;
        Some(match *algorithm {
            "AES-128-CBC" => Cipher::Aes {
                key_len: 16,
                cbc: true,
            },
            "AES-192-CBC" => Cipher::Aes {
                key_len: 24,
                cbc: true,
            },
            "AES-256-CBC" => Cipher::Aes {
                key_len: 32,
                cbc: true,
            },
            "AES-128-ECB" => Cipher::Aes {
                key_len: 16,
                cbc: false,
            },
            "AES-192-ECB" => Cipher::Aes {
                key_len: 24,
                cbc: false,
            },
            "AES-256-ECB" => Cipher::Aes {
                key_len: 32,
                cbc: false,
            },
            "DES-EDE3-CBC" => Cipher::Des3 {
                key_len: 24,
                cbc: true,
            },
            "DES-EDE3" => Cipher::Des3 {
                key_len: 24,
                cbc: false,
            },
            "DES-EDE-CBC" => Cipher::Des3 {
                key_len: 16,
                cbc: true,
            },
            "DES-EDE" => Cipher::Des3 {
                key_len: 16,
                cbc: false,
            },
            other => Cipher::Unported(other),
        })
    }

    /// `EVP_CIPHER_block_size`.
    pub fn block_size(self) -> usize {
        match self {
            Cipher::Aes { .. } => 16,
            Cipher::Des3 { .. } | Cipher::Unported(_) => 8,
        }
    }

    /// `EVP_CIPHER_iv_length`. The ECB mode has no IV.
    pub fn iv_len(self) -> usize {
        match self {
            Cipher::Aes { cbc: true, .. } | Cipher::Des3 { cbc: true, .. } => self.block_size(),
            _ => 0,
        }
    }

    /// Decrypts `ct`, whose length is a multiple of the block size, with
    /// the first bytes of `secret` as the key. print-esp.c, do_decrypt.
    pub fn decrypt(self, secret: &[u8; 256], iv: &[u8], ct: &[u8]) -> Vec<u8> {
        match self {
            Cipher::Aes { key_len, cbc } => {
                let aes = Aes::new(secret.get(..key_len).unwrap_or_default());
                blocks::<16>(ct, iv, cbc, |b| aes.decrypt_block(b))
            }
            Cipher::Des3 { key_len, cbc } => {
                let des = Des3::new(secret.get(..key_len).unwrap_or_default());
                blocks::<8>(ct, iv, cbc, |b| des.decrypt_block(b))
            }
            Cipher::Unported(_) => Vec::new(),
        }
    }
}

/// Decrypts the blocks of `ct` in the CBC or ECB mode.
fn blocks<const N: usize>(
    ct: &[u8],
    iv: &[u8],
    cbc: bool,
    decrypt: impl Fn(&mut [u8; N]),
) -> Vec<u8> {
    let mut previous: [u8; N] = iv
        .get(..N)
        .and_then(|v| v.try_into().ok())
        .unwrap_or([0; N]);
    let mut pt = Vec::with_capacity(ct.len());
    for block in ct.as_chunks::<N>().0 {
        let mut out = *block;
        decrypt(&mut out);
        if cbc {
            for (o, p) in out.iter_mut().zip(&previous) {
                *o ^= p;
            }
            previous = *block;
        }
        pt.extend_from_slice(&out);
    }
    pt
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
    fn the_names_are_sorted_for_the_search() {
        assert!(EVP_NAMES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn names_are_found_regardless_of_case() {
        let aes = Cipher::Aes {
            key_len: 16,
            cbc: true,
        };
        assert_eq!(Cipher::by_name(b"AES128"), Some(aes));
        assert_eq!(Cipher::by_name(b"Aes-128-Cbc"), Some(aes));
        assert_eq!(Cipher::by_name(b"2.16.840.1.101.3.4.1.2"), Some(aes));
        let des3 = Cipher::Des3 {
            key_len: 24,
            cbc: true,
        };
        assert_eq!(Cipher::by_name(b"des3"), Some(des3));
        assert_eq!(Cipher::by_name(b"des-ede3-cbc"), Some(des3));
        assert_eq!(
            Cipher::by_name(b"des-ede3-ecb"),
            Some(Cipher::Des3 {
                key_len: 24,
                cbc: false
            })
        );
        assert_eq!(
            Cipher::by_name(b"camellia128"),
            Some(Cipher::Unported("CAMELLIA-128-CBC"))
        );
        // print-esp.c strips "-cbc", and libcrypto has no such name.
        assert_eq!(Cipher::by_name(b"aes-128"), None);
        assert_eq!(Cipher::by_name(b"3des"), None);
    }

    /// Made with `openssl enc -nopad` of the build of the original, the key
    /// 000102...1f cut to the key length and the IV f0e0d0...00.
    #[test]
    fn decryption_matches_libcrypto() {
        let mut secret = [0u8; 256];
        for (i, b) in secret.iter_mut().take(32).enumerate() {
            *b = i as u8;
        }
        let iv = hex("f0e0d0c0b0a090807060504030201000");
        let cases = [
            (
                "aes128",
                "9bbb360da006de2611736ac3aad9a40c95ec3a0691c3de276b5ca14042a08c95",
            ),
            (
                "aes192",
                "1c8cda24fb39017fea09930f8566e53063040c9a6c09492ebaa90b3db43f1503",
            ),
            (
                "aes256",
                "4ff940b891a431d59bcc45144396b13c6e2bb22cd375f1de8cbc950a06250430",
            ),
            (
                "aes-128-ecb",
                "f7021c01de43c8147cd2477a7eba55b3698dc29f6db0d5eda4eec682b3393abb",
            ),
            (
                "aes-256-ecb",
                "bce46469e2f7ab6b7ea767bd3252529afc8479b8d96cc17664e5f0b76b9550ea",
            ),
            (
                "des3",
                "71db13729f10fd011636f468010c3c51417e4d50c48f98057049b5c64e316bc1",
            ),
            (
                "des-ede-cbc",
                "645a46a0666a83c468fbd21ef575420b6c4a23e58f21292d6a265fb76f5653b0",
            ),
            (
                "des-ede3",
                "1769dcad83ebde934f5e6af96c5b12d3a2566b52395e5bb7c3115273951d7381",
            ),
            (
                "des-ede",
                "e66f125248f829ab7531c3070055db039493fa57c81408147970d7de8922da5f",
            ),
        ];
        for (name, ct) in cases {
            let cipher = Cipher::by_name(name.as_bytes()).expect(name);
            let pt = cipher.decrypt(&secret, &iv[..cipher.iv_len()], &hex(ct));
            assert_eq!(pt, b"The quick brown fox jumps over t", "{name}");
        }
    }
}
