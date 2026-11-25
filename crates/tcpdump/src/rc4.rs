//! The RC4 stream cipher. The original takes it from libcrypto to decrypt
//! ESP with `-E`. RC4 has no standard of its own. RFC 6229 describes it and
//! gives its test vectors.

/// XORs `data` with the key stream of `key`.
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for (i, &k) in (0..256).zip(key.iter().cycle()) {
        j = j.wrapping_add(s[i]).wrapping_add(k);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|&c| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[usize::from(i)]);
            s.swap(usize::from(i), usize::from(j));
            c ^ s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))]
        })
        .collect()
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

    /// RFC 6229, the key streams at offset 0 of the 40-bit and the 128-bit
    /// keys.
    #[test]
    fn the_key_stream_matches_rfc_6229() {
        assert_eq!(
            rc4(&hex("0102030405"), &[0; 16]),
            hex("b2396305f03dc027ccc3524a0a1118a8")
        );
        assert_eq!(
            rc4(&hex("0102030405060708090a0b0c0d0e0f10"), &[0; 16]),
            hex("9ac7cc9a609d1ef7b2932899cde41b97")
        );
    }
}
