//! RSA signature verification (RFC 8017): PKCS#1 v1.5 and PSS. Public-key operation only, so
//! nothing here needs to be constant time.

use super::HashAlg;
use super::bigint::{less_than, limbs_from_be, limbs_to_be, mont_mul, mont_n0, mont_r2, trim_be};
use super::ct::constant_time_eq;

/// Accepted modulus sizes. The floor matches Go's crypto/rsa; the ceiling bounds the work a
/// hostile certificate can cause.
const MIN_BITS: usize = 1024;
const MAX_BITS: usize = 16384;

/// Computes `sig^e mod n` as a big-endian string of the modulus length; also returns the modulus
/// bit length. `None` for unusable keys or malformed signatures.
fn public_op(modulus_be: &[u8], exponent_be: &[u8], signature: &[u8]) -> Option<(Vec<u8>, usize)> {
    let n_be = trim_be(modulus_be);
    let e_be = trim_be(exponent_be);
    let bits = (n_be.len() * 8).checked_sub(n_be.first()?.leading_zeros() as usize)?;
    if !(MIN_BITS..=MAX_BITS).contains(&bits) || n_be[n_be.len() - 1] & 1 == 0 {
        return None;
    }
    // As in Go: 2 < e < 2^31 and odd.
    if e_be.len() > 4 {
        return None;
    }
    let e = e_be.iter().fold(0u32, |a, b| (a << 8) | *b as u32);
    if e < 3 || e > i32::MAX as u32 || e & 1 == 0 {
        return None;
    }
    if signature.len() != n_be.len() {
        return None;
    }

    let len = n_be.len().div_ceil(8);
    let mut n = vec![0u64; len];
    limbs_from_be(n_be, &mut n);
    let mut s = vec![0u64; len];
    limbs_from_be(signature, &mut s);
    if !less_than(&s, &n) {
        return None;
    }

    let n0 = mont_n0(n[0]);
    let mut base = vec![0u64; len];
    mont_mul(&mut base, &s, &mont_r2(&n), &n, n0);
    let mut acc = base.clone();
    let mut tmp = vec![0u64; len];
    for i in (0..e.ilog2()).rev() {
        mont_mul(&mut tmp, &acc, &acc, &n, n0);
        std::mem::swap(&mut acc, &mut tmp);
        if (e >> i) & 1 == 1 {
            mont_mul(&mut tmp, &acc, &base, &n, n0);
            std::mem::swap(&mut acc, &mut tmp);
        }
    }
    let mut one = vec![0u64; len];
    one[0] = 1;
    mont_mul(&mut tmp, &acc, &one, &n, n0);
    let out = limbs_to_be(&tmp);
    Some((out[out.len() - n_be.len()..].to_vec(), bits))
}

/// DER prefix of `DigestInfo` up to the digest itself (RFC 8017 section 9.2 note 1).
fn digest_info_prefix(alg: HashAlg) -> &'static [u8] {
    match alg {
        HashAlg::Sha1 => &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ],
        HashAlg::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlg::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        HashAlg::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    }
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over an already computed `message_hash`.
///
/// Integers are unsigned big-endian; leading zero bytes are allowed but not required. The
/// expected encoding is rebuilt and compared in full, so no padding or ASN.1 is ever parsed.
pub fn rsa_verify_pkcs1v15(
    modulus_be: &[u8],
    exponent_be: &[u8],
    alg: HashAlg,
    message_hash: &[u8],
    signature: &[u8],
) -> bool {
    if message_hash.len() != alg.output_len() {
        return false;
    }
    let Some((em, _)) = public_op(modulus_be, exponent_be, signature) else {
        return false;
    };
    let prefix = digest_info_prefix(alg);
    let t_len = prefix.len() + message_hash.len();
    if em.len() < t_len + 11 {
        return false;
    }
    let mut want = vec![0xffu8; em.len()];
    want[0] = 0;
    want[1] = 1;
    let t = em.len() - t_len;
    want[t - 1] = 0;
    want[t..t + prefix.len()].copy_from_slice(prefix);
    want[t + prefix.len()..].copy_from_slice(message_hash);
    constant_time_eq(&em, &want)
}

/// Verifies an RSASSA-PSS signature over an already computed `message_hash`, with MGF1 over the
/// same hash and a salt exactly as long as the hash (the TLS 1.3 `rsa_pss_*` profile).
pub fn rsa_verify_pss(
    modulus_be: &[u8],
    exponent_be: &[u8],
    alg: HashAlg,
    message_hash: &[u8],
    signature: &[u8],
) -> bool {
    let h_len = alg.output_len();
    if message_hash.len() != h_len {
        return false;
    }
    let Some((em, mod_bits)) = public_op(modulus_be, exponent_be, signature) else {
        return false;
    };
    // RFC 8017 section 9.1.2 with sLen = hLen.
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let (lead, em) = em.split_at(em.len() - em_len);
    if lead.iter().any(|b| *b != 0) || em_len < 2 * h_len + 2 || em[em_len - 1] != 0xbc {
        return false;
    }
    let (masked_db, rest) = em.split_at(em_len - h_len - 1);
    let hash = &rest[..h_len];
    let top_mask = 0xffu8 >> (8 * em_len - em_bits);
    if masked_db[0] & !top_mask != 0 {
        return false;
    }
    let mut db = masked_db.to_vec();
    for (counter, chunk) in db.chunks_mut(h_len).enumerate() {
        let mask = alg.hash_parts(&[hash, &(counter as u32).to_be_bytes()]);
        for (d, m) in chunk.iter_mut().zip(mask) {
            *d ^= m;
        }
    }
    db[0] &= top_mask;
    let (padding, salt) = db.split_at(db.len() - h_len);
    let Some((0x01, zeros)) = padding.split_last() else {
        return false;
    };
    if zeros.iter().any(|b| *b != 0) {
        return false;
    }
    constant_time_eq(&alg.hash_parts(&[&[0u8; 8], message_hash, salt]), hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{h, vectors};

    type Verify = fn(&[u8], &[u8], HashAlg, &[u8], &[u8]) -> bool;

    fn wycheproof(text: &str, alg: HashAlg, verify: Verify, want_count: usize) {
        let (mut n, mut e) = (Vec::new(), Vec::new());
        let mut count = 0;
        for f in vectors(text) {
            if f[0] == "K" {
                (n, e) = (h(f[1]), h(f[2]));
                continue;
            }
            let ok = verify(&n, &e, alg, &alg.hash(&h(f[2])), &h(f[3]));
            // "acceptable" here is the legacy DigestInfo without the NULL parameter; like Go,
            // we only accept the canonical encoding.
            assert_eq!(ok, f[0] == "V", "tcId {}", f[1]);
            count += 1;
        }
        assert_eq!(count, want_count);
    }

    #[test]
    fn wycheproof_pkcs1v15() {
        wycheproof(
            include_str!("../../testdata/crypto/rsa_signature_2048_sha256_test.txt"),
            HashAlg::Sha256,
            rsa_verify_pkcs1v15,
            259,
        );
        wycheproof(
            include_str!("../../testdata/crypto/rsa_signature_3072_sha384_test.txt"),
            HashAlg::Sha384,
            rsa_verify_pkcs1v15,
            259,
        );
    }

    #[test]
    fn wycheproof_pss() {
        wycheproof(
            include_str!("../../testdata/crypto/rsa_pss_2048_sha256_mgf1_32_test.txt"),
            HashAlg::Sha256,
            rsa_verify_pss,
            108,
        );
    }

    /// Every hash with both schemes, modulus sizes that are not a multiple of 8 bits (including
    /// 8k+1, where the PSS encoding is one byte shorter than the modulus), and e = 3.
    #[test]
    fn openssl_fixtures() {
        let algs = [
            HashAlg::Sha1,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512,
        ];
        let mut count = 0;
        for f in vectors(include_str!("../../testdata/crypto/rsa_openssl.txt")) {
            let alg = match f[1] {
                "sha1" => HashAlg::Sha1,
                "sha256" => HashAlg::Sha256,
                "sha384" => HashAlg::Sha384,
                "sha512" => HashAlg::Sha512,
                other => panic!("hash {other}"),
            };
            let (verify, other): (Verify, Verify) = match f[0] {
                "pss" => (rsa_verify_pss, rsa_verify_pkcs1v15),
                _ => (rsa_verify_pkcs1v15, rsa_verify_pss),
            };
            let (n, e, msg, sig) = (h(f[3]), h(f[4]), h(f[5]), h(f[6]));
            let hash = alg.hash(&msg);
            let ctx = format!("{} {} {}", f[0], f[1], f[2]);

            assert!(verify(&n, &e, alg, &hash, &sig), "{ctx}");
            // Leading zero bytes on the key integers make no difference.
            assert!(verify(
                &[&[0], &n[..]].concat(),
                trim_be(&e),
                alg,
                &hash,
                &sig
            ));

            assert!(!other(&n, &e, alg, &hash, &sig), "{ctx}: wrong scheme");
            for wrong in algs.into_iter().filter(|a| *a != alg) {
                assert!(!verify(&n, &e, wrong, &wrong.hash(&msg), &sig), "{ctx}");
            }
            let mut bad = hash.clone();
            bad[0] ^= 1;
            assert!(!verify(&n, &e, alg, &bad, &sig), "{ctx}: wrong hash");
            assert!(!verify(&n, &e, alg, &hash[1..], &sig), "{ctx}: short hash");
            let mut bad = sig.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(!verify(&n, &e, alg, &hash, &bad), "{ctx}: wrong sig");
            assert!(!verify(&n, &e, alg, &hash, &sig[1..]), "{ctx}: short sig");
            assert!(!verify(&n, &e, alg, &hash, &[&[0], &sig[..]].concat()));
            assert!(!verify(&n, &e, alg, &hash, &n), "{ctx}: sig = n");
            count += 1;
        }
        assert_eq!(count, 39);
    }

    #[test]
    fn unusable_keys_rejected() {
        let hash = [0u8; 32];
        let check = |n: &[u8], e: &[u8], sig: &[u8]| {
            assert!(!rsa_verify_pkcs1v15(n, e, HashAlg::Sha256, &hash, sig));
            assert!(!rsa_verify_pss(n, e, HashAlg::Sha256, &hash, sig));
        };
        let one = |len: usize| {
            let mut v = vec![0u8; len];
            v[len - 1] = 1;
            v
        };
        let n = vec![0xffu8; 256];
        check(&[], &[3], &[]);
        check(&[0, 0], &[3], &[]);
        check(&[0xff; 64], &[3], &one(64)); // too small
        check(&[0xfe; 256], &[3], &one(256)); // even modulus
        check(&n, &[], &one(256));
        check(&n, &[1], &one(256));
        check(&n, &[4], &one(256));
        check(&n, &[0x80, 0, 0, 1], &one(256));
        check(&n, &[1, 0, 0, 0, 1], &one(256));
    }
}
