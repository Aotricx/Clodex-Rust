//! ChaCha20-Poly1305 AEAD (RFC 8439). Both primitives are naturally constant time (ARX and
//! fixed-limb arithmetic, no tables).

use super::aead::{Aead, TAG_LEN};
use super::ct::{DitGuard, constant_time_eq, value_barrier, wipe};

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// One ChaCha20 block (RFC 8439 section 2.3).
pub(super) fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    init[4..12].copy_from_slice(key);
    init[12] = counter;
    init[13..].copy_from_slice(nonce);
    let mut s = init;
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

fn words<const N: usize>(b: &[u8]) -> [u32; N] {
    let mut w = [0u32; N];
    for (i, c) in b.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_le_bytes(*c);
    }
    w
}

/// XORs the ChaCha20 keystream starting at block `counter` into `data`.
fn chacha20_xor(key: &[u32; 8], counter: u32, nonce: &[u32; 3], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha20_block(key, counter.wrapping_add(i as u32), nonce);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
    }
}

/// Poly1305 one-time authenticator (radix 2^44 limbs).
pub(super) struct Poly1305 {
    r: [u64; 3],
    s: [u64; 2],
    h: [u64; 3],
    pad: [u64; 2],
}

const M44: u64 = 0xfffffffffff;
const M42: u64 = 0x3ffffffffff;

impl Poly1305 {
    pub(super) fn new(key: &[u8; 32]) -> Self {
        let t0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        let r0 = t0 & 0xffc0fffffff;
        let r1 = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
        let r2 = (t1 >> 24) & 0x00ffffffc0f;
        Poly1305 {
            r: [r0, r1, r2],
            s: [r1 * (5 << 2), r2 * (5 << 2)],
            h: [0; 3],
            pad: [
                u64::from_le_bytes(key[16..24].try_into().unwrap()),
                u64::from_le_bytes(key[24..32].try_into().unwrap()),
            ],
        }
    }

    /// Absorbs one 16-byte block; `hibit` is 1<<40 for full blocks (the appended 0x01 byte).
    fn block(&mut self, m: &[u8; 16], hibit: u64) {
        let [r0, r1, r2] = self.r;
        let [s1, s2] = self.s;
        let t0 = u64::from_le_bytes(m[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(m[8..16].try_into().unwrap());
        let mut h0 = self.h[0] + (t0 & M44);
        let mut h1 = self.h[1] + (((t0 >> 44) | (t1 << 20)) & M44);
        let mut h2 = self.h[2] + (((t1 >> 24) & M42) | hibit);
        let m = |a: u64, b: u64| (a as u128) * (b as u128);
        let d0 = m(h0, r0) + m(h1, s2) + m(h2, s1);
        let mut d1 = m(h0, r1) + m(h1, r0) + m(h2, s2);
        let mut d2 = m(h0, r2) + m(h1, r1) + m(h2, r0);
        let mut c = (d0 >> 44) as u64;
        h0 = (d0 as u64) & M44;
        d1 += c as u128;
        c = (d1 >> 44) as u64;
        h1 = (d1 as u64) & M44;
        d2 += c as u128;
        c = (d2 >> 42) as u64;
        h2 = (d2 as u64) & M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        self.h = [h0, h1, h2];
    }

    /// Absorbs `data` zero-padded to a multiple of 16 bytes (the RFC 8439 AEAD construction).
    pub(super) fn update_padded(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for c in chunks {
            self.block(c, 1 << 40);
        }
        if !rem.is_empty() {
            let mut b = [0u8; 16];
            b[..rem.len()].copy_from_slice(rem);
            self.block(&b, 1 << 40);
        }
    }

    /// Raw Poly1305 over an arbitrary message (final partial block gets an explicit 0x01).
    #[cfg(test)]
    fn mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
        let mut p = Poly1305::new(key);
        let (chunks, rem) = msg.as_chunks::<16>();
        for c in chunks {
            p.block(c, 1 << 40);
        }
        if !rem.is_empty() {
            let mut b = [0u8; 16];
            b[..rem.len()].copy_from_slice(rem);
            b[rem.len()] = 1;
            p.block(&b, 0);
        }
        p.finish()
    }

    pub(super) fn finish(self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2] = self.h;
        let mut c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;

        // g = h + 5 - 2^130; select g if it did not underflow (h >= p).
        let mut g0 = h0 + 5;
        c = g0 >> 44;
        g0 &= M44;
        let mut g1 = h1 + c;
        c = g1 >> 44;
        g1 &= M44;
        let g2 = h2.wrapping_add(c).wrapping_sub(1 << 42);
        let mask = value_barrier((g2 >> 63).wrapping_sub(1)); // all ones if no borrow
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);

        // h += s (mod 2^128)
        let [t0, t1] = self.pad;
        h0 += t0 & M44;
        c = h0 >> 44;
        h0 &= M44;
        h1 += (((t0 >> 44) | (t1 << 20)) & M44) + c;
        c = h1 >> 44;
        h1 &= M44;
        h2 += ((t1 >> 24) & M42) + c;
        h2 &= M42;

        let lo = h0 | (h1 << 44);
        let hi = (h1 >> 20) | (h2 << 24);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&lo.to_le_bytes());
        out[8..].copy_from_slice(&hi.to_le_bytes());
        out
    }
}

/// ChaCha20-Poly1305 AEAD (RFC 8439 section 2.8).
pub struct ChaCha20Poly1305 {
    key: [u32; 8],
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        wipe(&mut self.key);
    }
}

impl ChaCha20Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        ChaCha20Poly1305 { key: words(key) }
    }

    fn tag(&self, nonce: &[u32; 3], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let block0 = chacha20_block(&self.key, 0, nonce);
        let mut p = Poly1305::new(block0[..32].try_into().unwrap());
        p.update_padded(aad);
        p.update_padded(ct);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
        p.block(&lens, 1 << 40);
        p.finish()
    }
}

impl Aead for ChaCha20Poly1305 {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let _dit = DitGuard::new();
        let n = words::<3>(nonce);
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        chacha20_xor(&self.key, 1, &n, &mut out);
        let tag = self.tag(&n, aad, &out);
        out.extend_from_slice(&tag);
        out
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
        if ciphertext_and_tag.len() < TAG_LEN {
            return None;
        }
        let _dit = DitGuard::new();
        let n = words::<3>(nonce);
        let (ct, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - TAG_LEN);
        if !constant_time_eq(&self.tag(&n, aad, ct), tag) {
            return None;
        }
        let mut out = ct.to_vec();
        chacha20_xor(&self.key, 1, &n, &mut out);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{h, vectors};
    use crate::encoding::hex_encode;

    // RFC 8439 section 2.3.2.
    #[test]
    fn chacha20_block_vector() {
        let key: [u8; 32] = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = h("000000090000004a00000000").try_into().unwrap();
        let out = chacha20_block(&words(&key), 1, &words(&nonce));
        assert_eq!(
            hex_encode(out),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    // RFC 8439 section 2.4.2.
    #[test]
    fn chacha20_encryption_vector() {
        let key: [u8; 32] = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = h("000000000000004a00000000").try_into().unwrap();
        let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha20_xor(&words(&key), 1, &words(&nonce), &mut data);
        assert_eq!(
            hex_encode(&data),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
        );
    }

    // RFC 8439 section 2.5.2 plus the edge cases from Appendix A.3 (#4..#11 exercise reduction).
    #[test]
    fn poly1305_vectors() {
        let cases = [
            (
                "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
                hex_encode(b"Cryptographic Forum Research Group"),
                "a8061dc1305136c6c22b8baf0c0127a9",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "00".repeat(64),
                "00000000000000000000000000000000",
            ),
            (
                "0200000000000000000000000000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffff".into(),
                "03000000000000000000000000000000",
            ),
            (
                "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
                "02000000000000000000000000000000".into(),
                "03000000000000000000000000000000",
            ),
            (
                "0100000000000000000000000000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffff f0ffffffffffffffffffffffffffffff 11000000000000000000000000000000".replace(' ', ""),
                "05000000000000000000000000000000",
            ),
            (
                "0100000000000000000000000000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffff fbfefefefefefefefefefefefefefefe 01010101010101010101010101010101".replace(' ', ""),
                "00000000000000000000000000000000",
            ),
            (
                "0200000000000000000000000000000000000000000000000000000000000000",
                "fdffffffffffffffffffffffffffffff".into(),
                "faffffffffffffffffffffffffffffff",
            ),
            (
                "0100000000000000040000000000000000000000000000000000000000000000",
                "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000".into(),
                "14000000000000005500000000000000",
            ),
            (
                "0100000000000000040000000000000000000000000000000000000000000000",
                "e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000".into(),
                "13000000000000000000000000000000",
            ),
        ];
        for (key, msg, tag) in cases {
            let key: [u8; 32] = h(key).try_into().unwrap();
            assert_eq!(hex_encode(Poly1305::mac(&key, &h(&msg))), tag, "msg {msg}");
        }
    }

    // RFC 8439 section 2.8.2.
    #[test]
    fn rfc8439_aead() {
        let key: [u8; 32] = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
        let aad = h("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let c = ChaCha20Poly1305::new(&key);
        let sealed = c.seal(&nonce, &aad, pt);
        assert_eq!(
            hex_encode(&sealed),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        );
        assert_eq!(c.open(&nonce, &aad, &sealed).unwrap(), pt);
    }

    #[test]
    fn wycheproof_chacha20_poly1305() {
        let mut n = 0;
        for f in vectors(include_str!(
            "../../testdata/crypto/chacha20_poly1305_test.txt"
        )) {
            let (res, id) = (f[0], f[1]);
            let (key, iv, aad, msg, ct, tag) =
                (h(f[2]), h(f[3]), h(f[4]), h(f[5]), h(f[6]), h(f[7]));
            let c = ChaCha20Poly1305::new(&key.try_into().unwrap());
            let nonce: [u8; 12] = iv.try_into().unwrap();
            let mut ct_tag = ct.clone();
            ct_tag.extend_from_slice(&tag);
            let opened = c.open(&nonce, &aad, &ct_tag);
            if res == "V" {
                assert_eq!(c.seal(&nonce, &aad, &msg), ct_tag, "tcId {id}");
                assert_eq!(opened.as_deref(), Some(&msg[..]), "tcId {id}");
            } else {
                assert!(opened.is_none(), "tcId {id}");
            }
            n += 1;
        }
        assert_eq!(n, 316);
    }
}
