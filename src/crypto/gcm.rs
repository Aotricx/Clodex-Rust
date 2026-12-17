//! AES-GCM (NIST SP 800-38D) with 96-bit nonces and 128-bit tags.
//!
//! GHASH uses the constant-time "ctmul64" approach (BearSSL): carry-less multiplication built
//! from ordinary integer multiplications of operands with 3-bit holes between data bits, so no
//! table lookups depend on H or the data.

use super::aead::{Aead, TAG_LEN};
use super::aes::AesKey;
use super::ct::{DitGuard, constant_time_eq, wipe};

/// Carry-less 64x64 -> low 64 bits multiplication, constant time.
#[inline(always)]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111111111111111;
    const M1: u64 = 0x2222222222222222;
    const M2: u64 = 0x4444444444444444;
    const M3: u64 = 0x8888888888888888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let m = |a: u64, b: u64| a.wrapping_mul(b);
    let z0 = m(x0, y0) ^ m(x1, y3) ^ m(x2, y2) ^ m(x3, y1);
    let z1 = m(x0, y1) ^ m(x1, y0) ^ m(x2, y3) ^ m(x3, y2);
    let z2 = m(x0, y2) ^ m(x1, y1) ^ m(x2, y0) ^ m(x3, y3);
    let z3 = m(x0, y3) ^ m(x1, y2) ^ m(x2, y1) ^ m(x3, y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

#[derive(Clone)]
pub(super) struct Ghash {
    h0: u64,
    h1: u64,
    h2: u64,
    h0r: u64,
    h1r: u64,
    h2r: u64,
    y0: u64,
    y1: u64,
}

impl Ghash {
    pub(super) fn new(h: &[u8; 16]) -> Self {
        let h1 = u64::from_be_bytes(h[..8].try_into().unwrap());
        let h0 = u64::from_be_bytes(h[8..].try_into().unwrap());
        let (h0r, h1r) = (h0.reverse_bits(), h1.reverse_bits());
        Ghash {
            h0,
            h1,
            h2: h0 ^ h1,
            h0r,
            h1r,
            h2r: h0r ^ h1r,
            y0: 0,
            y1: 0,
        }
    }

    fn block(&mut self, b: &[u8; 16]) {
        let mut y1 = self.y1 ^ u64::from_be_bytes(b[..8].try_into().unwrap());
        let mut y0 = self.y0 ^ u64::from_be_bytes(b[8..].try_into().unwrap());
        let (y0r, y1r) = (y0.reverse_bits(), y1.reverse_bits());
        let (y2, y2r) = (y0 ^ y1, y0r ^ y1r);

        let z0 = bmul64(y0, self.h0);
        let z1 = bmul64(y1, self.h1);
        let mut z2 = bmul64(y2, self.h2);
        let mut z0h = bmul64(y0r, self.h0r);
        let mut z1h = bmul64(y1r, self.h1r);
        let mut z2h = bmul64(y2r, self.h2r);
        z2 ^= z0 ^ z1;
        z2h ^= z0h ^ z1h;
        z0h = z0h.reverse_bits() >> 1;
        z1h = z1h.reverse_bits() >> 1;
        z2h = z2h.reverse_bits() >> 1;

        let mut v0 = z0;
        let mut v1 = z0h ^ z2;
        let mut v2 = z1 ^ z2h;
        let mut v3 = z1h;

        v3 = (v3 << 1) | (v2 >> 63);
        v2 = (v2 << 1) | (v1 >> 63);
        v1 = (v1 << 1) | (v0 >> 63);
        v0 <<= 1;

        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);

        y0 = v2;
        y1 = v3;
        self.y0 = y0;
        self.y1 = y1;
    }

    /// Absorbs `data`, zero-padding the final partial block.
    pub(super) fn update_padded(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for c in chunks {
            self.block(c);
        }
        if !rem.is_empty() {
            let mut b = [0u8; 16];
            b[..rem.len()].copy_from_slice(rem);
            self.block(&b);
        }
    }

    pub(super) fn finish(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.y1.to_be_bytes());
        out[8..].copy_from_slice(&self.y0.to_be_bytes());
        out
    }
}

struct Gcm {
    aes: AesKey,
    h: [u8; 16],
}

impl Gcm {
    fn new(key: &[u8]) -> Self {
        let _dit = DitGuard::new();
        let aes = AesKey::new(key);
        let mut h = [0u8; 16];
        aes.encrypt_block(&mut h);
        Gcm { aes, h }
    }

    /// XORs the CTR keystream starting at counter 2 (inc32(J0)) into `data`.
    fn ctr(&self, nonce: &[u8; 12], data: &mut [u8]) {
        let mut ctr: u32 = 2;
        let mut ks = [0u8; 64];
        for chunk in data.chunks_mut(64) {
            for i in 0..4 {
                ks[i * 16..i * 16 + 12].copy_from_slice(nonce);
                ks[i * 16 + 12..i * 16 + 16]
                    .copy_from_slice(&ctr.wrapping_add(i as u32).to_be_bytes());
            }
            ctr = ctr.wrapping_add(4);
            self.aes.encrypt4(&mut ks);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
        }
    }

    fn tag(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut g = Ghash::new(&self.h);
        g.update_padded(aad);
        g.update_padded(ct);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        g.block(&lens);
        let mut s = g.finish();
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        self.aes.encrypt_block(&mut j0);
        for (a, b) in s.iter_mut().zip(j0.iter()) {
            *a ^= b;
        }
        s
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let _dit = DitGuard::new();
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        self.ctr(nonce, &mut out);
        let tag = self.tag(nonce, aad, &out);
        out.extend_from_slice(&tag);
        out
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < TAG_LEN {
            return None;
        }
        let _dit = DitGuard::new();
        let (ct, tag) = data.split_at(data.len() - TAG_LEN);
        if !constant_time_eq(&self.tag(nonce, aad, ct), tag) {
            return None;
        }
        let mut out = ct.to_vec();
        self.ctr(nonce, &mut out);
        Some(out)
    }
}

impl Drop for Gcm {
    fn drop(&mut self) {
        wipe(&mut self.h);
    }
}

/// AES-128-GCM.
pub struct Aes128Gcm(Gcm);

impl Aes128Gcm {
    pub fn new(key: &[u8; 16]) -> Self {
        Aes128Gcm(Gcm::new(key))
    }
}

impl Aead for Aes128Gcm {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        self.0.seal(nonce, aad, plaintext)
    }
    fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
        self.0.open(nonce, aad, ciphertext_and_tag)
    }
}

/// AES-256-GCM.
pub struct Aes256Gcm(Gcm);

impl Aes256Gcm {
    pub fn new(key: &[u8; 32]) -> Self {
        Aes256Gcm(Gcm::new(key))
    }
}

impl Aead for Aes256Gcm {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        self.0.seal(nonce, aad, plaintext)
    }
    fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
        self.0.open(nonce, aad, ciphertext_and_tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{h, vectors};
    use crate::encoding::hex_encode;

    fn aead_for(key: &[u8]) -> Box<dyn Aead> {
        match key.len() {
            16 => Box::new(Aes128Gcm::new(key.try_into().unwrap())),
            32 => Box::new(Aes256Gcm::new(key.try_into().unwrap())),
            n => panic!("key len {n}"),
        }
    }

    /// Bit-at-a-time GF(2^128) multiply straight from SP 800-38D section 6.3.
    fn ref_gmul(x: u128, y: u128) -> u128 {
        let mut z = 0u128;
        let mut v = y;
        for i in 0..128 {
            if (x >> (127 - i)) & 1 == 1 {
                z ^= v;
            }
            let lsb = v & 1;
            v >>= 1;
            if lsb == 1 {
                v ^= 0xe1 << 120;
            }
        }
        z
    }

    #[test]
    fn ghash_matches_reference_multiply() {
        let mut s = 0x0123456789abcdefu128 ^ (0xfedcba9876543210u128 << 64);
        let mut next = || {
            s = s
                .wrapping_mul(0x2545f4914f6cdd1d_9e3779b97f4a7c15)
                .wrapping_add(1442695040888963407);
            s ^ (s >> 61)
        };
        for _ in 0..200 {
            let hv = next();
            let x = next();
            let mut g = Ghash::new(&hv.to_be_bytes());
            g.block(&x.to_be_bytes());
            assert_eq!(u128::from_be_bytes(g.finish()), ref_gmul(x, hv));
        }
    }

    // The original GCM submission to NIST ("The Galois/Counter Mode of Operation"), test cases 1-4 (AES-128) and
    // 13-16 (AES-256), the 96-bit IV ones.
    #[test]
    fn gcm_spec_vectors() {
        let p = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
        let p60 = &p[..120];
        let a = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
        let iv = "cafebabefacedbaddecaf888";
        let k128 = "feffe9928665731c6d6a8f9467308308";
        let k256 = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
        let cases = [
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "",
                "58e2fccefa7e3061367f1d57a4e7455a",
            ),
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "00000000000000000000000000000000",
                "",
                "0388dace60b6a392f328c2b971b2fe78",
                "ab6e47d42cec13bdf53a67b21257bddf",
            ),
            (
                k128,
                iv,
                p,
                "",
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
                "4d5c2af327cd64a62cf35abd2ba6fab4",
            ),
            (
                k128,
                iv,
                p60,
                a,
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                "5bc94fbc3221a5db94fae95ae7121a47",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "",
                "530f8afbc74536b9a963b4f1c4cb738b",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "00000000000000000000000000000000",
                "",
                "cea7403d4d606b6e074ec5d3baf39d18",
                "d0d1c8a799996bf0265b98b5d48ab919",
            ),
            (
                k256,
                iv,
                p,
                "",
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
                "b094dac5d93471bdec1a502270e3cc6c",
            ),
            (
                k256,
                iv,
                p60,
                a,
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                "76fc6ece0f4e1768cddf8853bb2d551b",
            ),
        ];
        for (key, iv, pt, aad, ct, tag) in cases {
            let c = aead_for(&h(key));
            let nonce: [u8; 12] = h(iv).try_into().unwrap();
            let sealed = c.seal(&nonce, &h(aad), &h(pt));
            assert_eq!(hex_encode(&sealed), format!("{ct}{tag}"));
            assert_eq!(c.open(&nonce, &h(aad), &sealed).unwrap(), h(pt));
            let mut bad = sealed.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&nonce, &h(aad), &bad).is_none());
        }
    }

    #[test]
    fn wycheproof_aes_gcm() {
        let mut n = 0;
        for f in vectors(include_str!("../../testdata/crypto/aes_gcm_test.txt")) {
            let (res, id) = (f[0], f[1]);
            let (key, iv, aad, msg, ct, tag) =
                (h(f[2]), h(f[3]), h(f[4]), h(f[5]), h(f[6]), h(f[7]));
            let c = aead_for(&key);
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
        assert_eq!(n, 133);
    }

    #[test]
    fn short_input_rejected() {
        let c = Aes128Gcm::new(&[0; 16]);
        assert!(c.open(&[0; 12], b"", &[0; 15]).is_none());
    }

    #[test]
    #[ignore = "perf sanity check; run with --release --ignored"]
    fn throughput() {
        let c = Aes128Gcm::new(&[7; 16]);
        let data = vec![0x5au8; 1 << 20];
        let start = std::time::Instant::now();
        let mut total = 0usize;
        while start.elapsed().as_millis() < 1000 {
            let s = c.seal(&[1; 12], b"", &data);
            total += s.len();
        }
        let mbps = total as f64 / start.elapsed().as_secs_f64() / 1e6;
        println!("AES-128-GCM seal: {mbps:.1} MB/s");
        assert!(mbps > 50.0, "{mbps}");
    }
}
