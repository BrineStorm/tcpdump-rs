//! The ChaCha20 stream cipher of RFC 8439. The original takes it from
//! libcrypto to decrypt ESP with `-E`.

use crate::modes::array;

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    let x = |i: usize| s.get(i).copied().unwrap_or_default();
    let (mut va, mut vb, mut vc, mut vd) = (x(a), x(b), x(c), x(d));
    va = va.wrapping_add(vb);
    vd = (vd ^ va).rotate_left(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_left(12);
    va = va.wrapping_add(vb);
    vd = (vd ^ va).rotate_left(8);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_left(7);
    for (i, v) in [(a, va), (b, vb), (c, vc), (d, vd)] {
        if let Some(word) = s.get_mut(i) {
            *word = v;
        }
    }
}

/// One block of key stream for the state.
fn block(state: &[u32; 16]) -> [u8; 64] {
    let mut s = *state;
    for _ in 0..10 {
        quarter_round(&mut s, 0, 4, 8, 12);
        quarter_round(&mut s, 1, 5, 9, 13);
        quarter_round(&mut s, 2, 6, 10, 14);
        quarter_round(&mut s, 3, 7, 11, 15);
        quarter_round(&mut s, 0, 5, 10, 15);
        quarter_round(&mut s, 1, 6, 11, 12);
        quarter_round(&mut s, 2, 7, 8, 13);
        quarter_round(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0; 64];
    for ((bytes, x), y) in out.as_chunks_mut::<4>().0.iter_mut().zip(s).zip(state) {
        *bytes = x.wrapping_add(*y).to_le_bytes();
    }
    out
}

/// XORs `data` with the key stream of a 32-byte key and the 16 bytes of the
/// block counter and the nonce. Like libcrypto, the counter of 32 bits
/// overflows into the first word of the nonce.
pub fn chacha20(key: &[u8], counter: &[u8], data: &[u8]) -> Vec<u8> {
    let word = |b: &[u8], i: usize| u32::from_le_bytes(array(b.get(4 * i..).unwrap_or_default()));
    let mut state: [u32; 16] = std::array::from_fn(|i| match i {
        0..4 => word(b"expand 32-byte k", i),
        4..12 => word(key, i - 4),
        _ => word(counter, i - 12),
    });
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(64) {
        let stream = block(&state);
        out.extend(chunk.iter().zip(stream).map(|(c, k)| c ^ k));
        let [.., c0, c1, _, _] = &mut state;
        *c0 = c0.wrapping_add(1);
        if *c0 == 0 {
            *c1 = c1.wrapping_add(1);
        }
    }
    out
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

    /// RFC 8439, section 2.4.2.
    #[test]
    fn the_key_stream_matches_the_example_of_rfc_8439() {
        let key: Vec<u8> = (0..32).collect();
        let counter = hex("01000000000000000000004a00000000");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let cipher = hex(concat!(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b",
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8",
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736",
            "5af90bbf74a35be6b40b8eedf2785e42874d",
        ));
        assert_eq!(chacha20(&key, &counter, plain), cipher);
    }

    #[test]
    fn the_counter_overflows_into_the_nonce() {
        let key = [7; 32];
        let wrapped = chacha20(&key, &hex("ffffffff000000000000000000000000"), &[0; 128]);
        let next = chacha20(&key, &hex("00000000010000000000000000000000"), &[0; 64]);
        assert_eq!(wrapped[64..], next);
    }
}
