//! The modes of the block ciphers of `-E`, decryption only, as libcrypto
//! runs them in one `EVP_DecryptUpdate` without padding. Each function
//! returns the buffer of print-esp.c, do_decrypt, which has the length of
//! the ciphertext and zeros after the plaintext, or none when libcrypto
//! fails.
//!
//! ECB, CBC, OFB, CTR and CFB with segments of 1, 8 and the block size
//! follow NIST SP 800-38A. GCM follows SP 800-38D, XTS follows IEEE 1619
//! and SP 800-38E, and OCB follows RFC 7253. The key wraps follow RFC 3394,
//! RFC 5649 and, for triple DES, RFC 3217. CCM always fails, since
//! libcrypto needs the length of the message before it decrypts.

#![deny(clippy::indexing_slicing)]

use crate::sha1::sha1;

/// A block cipher with blocks of `N` bytes.
pub trait BlockCipher<const N: usize> {
    fn encrypt(&self, block: &mut [u8; N]);
    fn decrypt(&self, block: &mut [u8; N]);
}

/// The first `N` bytes of `bytes`, with zeros after a shorter slice.
pub fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    for (o, b) in out.iter_mut().zip(bytes) {
        *o = *b;
    }
    out
}

fn xor<const N: usize>(a: [u8; N], b: [u8; N]) -> [u8; N] {
    std::array::from_fn(|i| {
        a.get(i).copied().unwrap_or_default() ^ b.get(i).copied().unwrap_or_default()
    })
}

/// ECB and CBC, for a ciphertext of whole blocks.
pub fn ecb_cbc<const N: usize>(c: &impl BlockCipher<N>, iv: Option<[u8; N]>, ct: &[u8]) -> Vec<u8> {
    let mut previous = iv;
    let mut pt = Vec::with_capacity(ct.len());
    for block in ct.as_chunks::<N>().0 {
        let mut out = *block;
        c.decrypt(&mut out);
        if let Some(p) = previous {
            out = xor(out, p);
            previous = Some(*block);
        }
        pt.extend_from_slice(&out);
    }
    pt
}

/// XORs `ct` with the blocks of a key stream.
fn stream<const N: usize>(ct: &[u8], mut next: impl FnMut() -> [u8; N]) -> Vec<u8> {
    let mut pt = Vec::with_capacity(ct.len());
    for chunk in ct.chunks(N) {
        let key = next();
        pt.extend(chunk.iter().zip(key).map(|(c, k)| c ^ k));
    }
    pt
}

/// OFB.
pub fn ofb<const N: usize>(c: &impl BlockCipher<N>, iv: [u8; N], ct: &[u8]) -> Vec<u8> {
    let mut register = iv;
    stream(ct, || {
        c.encrypt(&mut register);
        register
    })
}

/// CTR with a counter of the whole block, or of its last 32 bits for GCM.
pub fn ctr<const N: usize>(
    c: &impl BlockCipher<N>,
    iv: [u8; N],
    ct: &[u8],
    bits32: bool,
) -> Vec<u8> {
    let mut counter = iv;
    stream(ct, || {
        let mut key = counter;
        c.encrypt(&mut key);
        let skip = if bits32 { N.saturating_sub(4) } else { 0 };
        for b in counter.iter_mut().skip(skip).rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        key
    })
}

/// GCM without additional data and tag, which is CTR from the second
/// counter block of the 12-byte IV. NIST SP 800-38D.
pub fn gcm(c: &impl BlockCipher<16>, iv: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut counter: [u8; 16] = array(iv);
    if let Some(last) = counter.last_mut() {
        *last = 2;
    }
    ctr(c, counter, ct, true)
}

/// CFB with segments of a whole block.
pub fn cfb<const N: usize>(c: &impl BlockCipher<N>, iv: [u8; N], ct: &[u8]) -> Vec<u8> {
    let mut register = iv;
    let mut pt = Vec::with_capacity(ct.len());
    for chunk in ct.chunks(N) {
        let mut key = register;
        c.encrypt(&mut key);
        for ((&b, k), r) in chunk.iter().zip(key).zip(register.iter_mut()) {
            pt.push(b ^ k);
            *r = b;
        }
    }
    pt
}

/// Shifts `register` left by `bits` bits, 1 or 8, and puts `value` in the
/// bits that come free.
fn shift_in<const N: usize>(register: &mut [u8; N], bits: u32, value: u8) {
    let mut carry = value;
    for b in register.iter_mut().rev() {
        let out = u8::try_from(u16::from(*b) >> (8 - bits)).unwrap_or_default();
        *b = u8::try_from((u16::from(*b) << bits) & 0xff).unwrap_or_default() | carry;
        carry = out;
    }
}

/// CFB with segments of 8 bits.
pub fn cfb8<const N: usize>(c: &impl BlockCipher<N>, iv: [u8; N], ct: &[u8]) -> Vec<u8> {
    let mut register = iv;
    ct.iter()
        .map(|&b| {
            let mut key = register;
            c.encrypt(&mut key);
            shift_in(&mut register, 8, b);
            b ^ key.first().copied().unwrap_or_default()
        })
        .collect()
}

/// CFB with segments of 1 bit, the most significant bit of a byte first.
pub fn cfb1<const N: usize>(c: &impl BlockCipher<N>, iv: [u8; N], ct: &[u8]) -> Vec<u8> {
    let mut register = iv;
    ct.iter()
        .map(|&b| {
            (0..8).rev().fold(0u8, |p, bit| {
                let mut key = register;
                c.encrypt(&mut key);
                let cbit = (b >> bit) & 1;
                shift_in(&mut register, 1, cbit);
                p | ((cbit ^ (key.first().copied().unwrap_or_default() >> 7)) << bit)
            })
        })
        .collect()
}

/// Doubling in GF(2^128) of OCB, big-endian.
fn double(block: [u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(block);
    ((v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes()
}

/// OCB of RFC 7253 with a tag of 16 bytes and a nonce of 12, for whole
/// blocks without additional data.
pub fn ocb(c: &impl BlockCipher<16>, nonce: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut l_star = [0u8; 16];
    c.encrypt(&mut l_star);
    let l0 = double(double(l_star));
    let mut top = [0u8; 16];
    top[3] = 1;
    for (t, n) in top.iter_mut().skip(4).zip(nonce) {
        *t = *n;
    }
    let bottom = u32::from(top[15] & 0x3f);
    top[15] &= 0xc0;
    c.encrypt(&mut top);
    let ktop = u128::from_be_bytes(top);
    let stretch = (ktop >> 64) as u64 ^ (ktop >> 56) as u64;
    let mut offset = if bottom == 0 {
        ktop
    } else {
        (ktop << bottom) | u128::from(stretch >> (64 - bottom))
    }
    .to_be_bytes();
    let mut pt = Vec::with_capacity(ct.len());
    for (i, block) in (1u32..).zip(ct.as_chunks::<16>().0) {
        let l = (0..i.trailing_zeros()).fold(l0, |l, _| double(l));
        offset = xor(offset, l);
        let mut out = xor(*block, offset);
        c.decrypt(&mut out);
        pt.extend_from_slice(&xor(out, offset));
    }
    pt
}

/// Multiplication by x in GF(2^128) of XTS, little-endian.
fn times_x(tweak: [u8; 16]) -> [u8; 16] {
    let v = u128::from_le_bytes(tweak);
    ((v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 }).to_le_bytes()
}

/// XTS of IEEE 1619 with ciphertext stealing. libcrypto refuses less than
/// a block.
pub fn xts<B: BlockCipher<16>>(data: &B, tweak: &B, iv: [u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.len() < 16 {
        return None;
    }
    let mut t = iv;
    tweak.encrypt(&mut t);
    let one = |t: [u8; 16], block: [u8; 16]| {
        let mut out = xor(block, t);
        data.decrypt(&mut out);
        xor(out, t)
    };
    let (blocks, tail) = ct.as_chunks::<16>();
    let (regular, last) = match blocks.split_last() {
        Some((last, regular)) if !tail.is_empty() => (regular, Some(*last)),
        _ => (blocks, None),
    };
    let mut pt = Vec::with_capacity(ct.len());
    for block in regular {
        pt.extend_from_slice(&one(t, *block));
        t = times_x(t);
    }
    if let Some(last) = last {
        let stolen = one(times_x(t), last);
        let mut joined = stolen;
        for (j, b) in joined.iter_mut().zip(tail) {
            *j = *b;
        }
        pt.extend_from_slice(&one(t, joined));
        pt.extend(stolen.iter().take(tail.len()));
    }
    Some(pt)
}

/// The rounds of the AES key unwrap of RFC 3394 on `ct`, which has whole
/// blocks of 8 bytes and at least two. The value of the check register and
/// the key data.
fn unwrap_raw(c: &impl BlockCipher<16>, ct: &[u8]) -> ([u8; 8], Vec<[u8; 8]>) {
    let (blocks, _) = ct.as_chunks::<8>();
    let (&a, r) = blocks.split_first().unwrap_or((&[0; 8], &[]));
    let mut a = a;
    let mut r = r.to_vec();
    let mut t = 6 * r.len() as u64;
    for _ in 0..6 {
        for ri in r.iter_mut().rev() {
            let mut b: [u8; 16] = array(&xor(a, t.to_be_bytes()));
            for (x, y) in b.iter_mut().skip(8).zip(*ri) {
                *x = y;
            }
            c.decrypt(&mut b);
            a = array(&b);
            *ri = array(b.get(8..).unwrap_or_default());
            t = t.saturating_sub(1);
        }
    }
    (a, r)
}

/// The key data and zeros up to the length of the ciphertext.
fn buffer(data: &[[u8; 8]], len: usize) -> Vec<u8> {
    let mut out = data.as_flattened().to_vec();
    out.resize(len, 0);
    out
}

/// The AES key unwrap of RFC 3394, checked against the IV. The key wraps
/// of libcrypto take no input without a failure.
pub fn unwrap(c: &impl BlockCipher<16>, iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() {
        return Some(Vec::new());
    }
    if !ct.len().is_multiple_of(8) || ct.len() < 16 {
        return None;
    }
    let (a, r) = unwrap_raw(c, ct);
    (a == array::<8>(iv)).then(|| buffer(&r, ct.len()))
}

/// The AES key unwrap with padding of RFC 5649, checked against the first
/// half of the check register, which the 4-byte IV gives.
pub fn unwrap_pad(c: &impl BlockCipher<16>, iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() {
        return Some(Vec::new());
    }
    if !ct.len().is_multiple_of(8) || ct.len() < 16 {
        return None;
    }
    let (a, r) = if ct.len() == 16 {
        let mut b: [u8; 16] = array(ct);
        c.decrypt(&mut b);
        (array(&b), vec![array(b.get(8..).unwrap_or_default())])
    } else {
        unwrap_raw(c, ct)
    };
    let padded = 8 * r.len();
    let len = usize::try_from(u32::from_be_bytes(array(a.get(4..).unwrap_or_default()))).ok()?;
    let fits = padded - 8 < len && len <= padded;
    let zeros = r
        .as_flattened()
        .get(len.min(padded)..)
        .unwrap_or_default()
        .iter()
        .all(|&b| b == 0);
    (a.get(..4) == Some(&array::<4>(iv)[..]) && fits && zeros).then(|| buffer(&r, ct.len()))
}

/// CBC decryption in place that keeps the chain in `iv`.
fn cbc_chain(c: &impl BlockCipher<8>, iv: &mut [u8; 8], data: &mut [u8]) {
    for block in data.as_chunks_mut::<8>().0 {
        let ct = *block;
        c.decrypt(block);
        *block = xor(*block, *iv);
        *iv = ct;
    }
}

/// The triple DES key unwrap of RFC 3217. libcrypto, e_des3.c,
/// des_ede3_unwrap.
pub fn cms_unwrap(c: &impl BlockCipher<8>, ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() {
        return Some(Vec::new());
    }
    let len = ct.len();
    if len < 24 {
        return None;
    }
    let mut iv = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];
    let mut icv: [u8; 8] = array(ct);
    cbc_chain(c, &mut iv, &mut icv);
    let mut out = ct.get(8..len - 8).unwrap_or_default().to_vec();
    cbc_chain(c, &mut iv, &mut out);
    let mut last: [u8; 8] = array(ct.get(len - 8..).unwrap_or_default());
    cbc_chain(c, &mut iv, &mut last);
    icv.reverse();
    out.reverse();
    last.reverse();
    cbc_chain(c, &mut last, &mut out);
    cbc_chain(c, &mut last, &mut icv);
    (sha1(&out).get(..8) == Some(&icv[..])).then(|| {
        out.resize(len, 0);
        out
    })
}
