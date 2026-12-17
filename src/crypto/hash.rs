//! Hash algorithm selector, HMAC (RFC 2104) and HKDF (RFC 5869).

use super::ct::DitGuard;
use super::{Sha1, Sha256, Sha384, Sha512};

/// Hash functions usable with HMAC/HKDF and signature verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
    /// Legacy; only for verifying old certificate signatures.
    Sha1,
}

#[derive(Clone)]
enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha1(Sha1),
}

impl Hasher {
    fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Hasher::Sha256(Sha256::new()),
            HashAlg::Sha384 => Hasher::Sha384(Sha384::new()),
            HashAlg::Sha512 => Hasher::Sha512(Sha512::new()),
            HashAlg::Sha1 => Hasher::Sha1(Sha1::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
            Hasher::Sha1(h) => h.update(data),
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha384(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
            Hasher::Sha1(h) => h.finalize().to_vec(),
        }
    }
}

impl HashAlg {
    /// Digest length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            HashAlg::Sha256 => Sha256::OUTPUT_LEN,
            HashAlg::Sha384 => Sha384::OUTPUT_LEN,
            HashAlg::Sha512 => Sha512::OUTPUT_LEN,
            HashAlg::Sha1 => Sha1::OUTPUT_LEN,
        }
    }

    /// Internal block length in bytes (HMAC pad size).
    pub fn block_len(self) -> usize {
        match self {
            HashAlg::Sha256 => Sha256::BLOCK_LEN,
            HashAlg::Sha384 => Sha384::BLOCK_LEN,
            HashAlg::Sha512 => Sha512::BLOCK_LEN,
            HashAlg::Sha1 => Sha1::BLOCK_LEN,
        }
    }

    /// One-shot digest.
    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        self.hash_parts(&[data])
    }

    /// Digest of the concatenation of `parts`.
    pub(crate) fn hash_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Hasher::new(self);
        for p in parts {
            h.update(p);
        }
        h.finalize()
    }
}

/// HMAC (RFC 2104) of `data` under `key`.
pub fn hmac(alg: HashAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_parts(alg, key, &[data])
}

/// HMAC over the concatenation of `parts`.
pub(crate) fn hmac_parts(alg: HashAlg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let _dit = DitGuard::new();
    let bl = alg.block_len();
    let mut k = vec![0u8; bl];
    if key.len() > bl {
        let d = alg.hash(key);
        k[..d.len()].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = k.clone();
    let mut opad = k;
    for (i, o) in ipad.iter_mut().zip(opad.iter_mut()) {
        *i ^= 0x36;
        *o ^= 0x5c;
    }
    let mut inner = Hasher::new(alg);
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner = inner.finalize();
    alg.hash_parts(&[&opad, &inner])
}

/// HKDF-Extract (RFC 5869 section 2.2). An empty salt means HashLen zero bytes.
pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if salt.is_empty() {
        hmac(alg, &vec![0u8; alg.output_len()], ikm)
    } else {
        hmac(alg, salt, ikm)
    }
}

/// HKDF-Expand (RFC 5869 section 2.3).
///
/// # Panics
/// Panics if `len > 255 * alg.output_len()`, which RFC 5869 forbids (TLS 1.3 never asks for
/// more than a few dozen bytes).
pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let hl = alg.output_len();
    assert!(len <= 255 * hl, "hkdf_expand: output length too large");
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        t = hmac_parts(alg, prk, &[&t, info, &[counter]]);
        let take = (len - out.len()).min(hl);
        out.extend_from_slice(&t[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{h, vectors};
    use crate::encoding::hex_encode;

    // RFC 4231 test cases 1-7 (case 5 is truncated to 128 bits).
    #[test]
    fn rfc4231() {
        struct Case {
            key: Vec<u8>,
            data: Vec<u8>,
            s256: &'static str,
            s384: &'static str,
            s512: &'static str,
            trunc: Option<usize>,
        }
        let cases = [
            Case {
                key: vec![0x0b; 20],
                data: b"Hi There".to_vec(),
                s256: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                s384: "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
                s512: "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
                trunc: None,
            },
            Case {
                key: b"Jefe".to_vec(),
                data: b"what do ya want for nothing?".to_vec(),
                s256: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                s384: "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
                s512: "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
                trunc: None,
            },
            Case {
                key: vec![0xaa; 20],
                data: vec![0xdd; 50],
                s256: "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                s384: "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
                s512: "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
                trunc: None,
            },
            Case {
                key: (1..=25).collect(),
                data: vec![0xcd; 50],
                s256: "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                s384: "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
                s512: "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
                trunc: None,
            },
            Case {
                key: vec![0x0c; 20],
                data: b"Test With Truncation".to_vec(),
                s256: "a3b6167473100ee06e0c796c2955552b",
                s384: "3abf34c3503b2a23a46efc619baef897",
                s512: "415fad6271580a531d4179bc891d87a6",
                trunc: Some(16),
            },
            Case {
                key: vec![0xaa; 131],
                data: b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                s256: "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                s384: "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
                s512: "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
                trunc: None,
            },
            Case {
                key: vec![0xaa; 131],
                data: b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
                s256: "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                s384: "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
                s512: "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
                trunc: None,
            },
        ];
        for c in &cases {
            for (alg, want) in [
                (HashAlg::Sha256, c.s256),
                (HashAlg::Sha384, c.s384),
                (HashAlg::Sha512, c.s512),
            ] {
                let mut got = hmac(alg, &c.key, &c.data);
                if let Some(n) = c.trunc {
                    got.truncate(n);
                }
                assert_eq!(hex_encode(&got), want, "{alg:?}");
            }
        }
    }

    #[test]
    fn hmac_sha1_rfc2202() {
        assert_eq!(
            hex_encode(hmac(HashAlg::Sha1, &[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex_encode(hmac(
                HashAlg::Sha1,
                b"Jefe",
                b"what do ya want for nothing?"
            )),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    // RFC 5869 Appendix A, test cases 1-3 (SHA-256).
    #[test]
    fn rfc5869() {
        let cases = [
            (
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "000102030405060708090a0b0c",
                "f0f1f2f3f4f5f6f7f8f9",
                42,
                "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                82,
                "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
            ),
            (
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "",
                "",
                42,
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            ),
        ];
        for (ikm, salt, info, len, prk, okm) in cases {
            let p = hkdf_extract(HashAlg::Sha256, &h(salt), &h(ikm));
            assert_eq!(hex_encode(&p), prk);
            assert_eq!(
                hex_encode(hkdf_expand(HashAlg::Sha256, &p, &h(info), len)),
                okm
            );
        }
    }

    #[test]
    #[should_panic(expected = "output length too large")]
    fn hkdf_expand_too_long() {
        hkdf_expand(HashAlg::Sha256, &[0; 32], b"", 255 * 32 + 1);
    }

    #[test]
    fn wycheproof_hmac_sha256() {
        let mut n = 0;
        for f in vectors(include_str!("../../testdata/crypto/hmac_sha256_test.txt")) {
            let (res, id, tag_bits, key, msg, tag) = (f[0], f[1], f[2], f[3], f[4], f[5]);
            let mut mac = hmac(HashAlg::Sha256, &h(key), &h(msg));
            mac.truncate(tag_bits.parse::<usize>().unwrap() / 8);
            let ok = crate::crypto::constant_time_eq(&mac, &h(tag));
            assert_eq!(ok, res == "V", "tcId {id}");
            n += 1;
        }
        assert!(n > 100);
    }

    #[test]
    fn wycheproof_hkdf_sha256() {
        let mut n = 0;
        for f in vectors(include_str!("../../testdata/crypto/hkdf_sha256_test.txt")) {
            let (res, id, ikm, salt, info, size, okm) = (f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
            let size: usize = size.parse().unwrap();
            if res != "V" {
                // Wycheproof's invalid HKDF cases are all over-long outputs.
                assert!(size > 255 * 32, "tcId {id}");
                continue;
            }
            let prk = hkdf_extract(HashAlg::Sha256, &h(salt), &h(ikm));
            let got = hkdf_expand(HashAlg::Sha256, &prk, &h(info), size);
            assert_eq!(hex_encode(got), okm, "tcId {id}");
            n += 1;
        }
        assert!(n > 80);
    }
}
