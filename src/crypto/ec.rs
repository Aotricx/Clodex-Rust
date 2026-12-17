//! NIST P-256 and P-384: ECDSA verification (FIPS 186-5) and constant-time P-256 ECDH.
//!
//! Field elements are in Montgomery form with fixed-size limb arrays. Points are homogeneous
//! projective and use the complete addition law for a = -3 (eprint
//! 2015/1060, algorithm 4), which is also valid for doubling and the point at infinity, so there
//! are no exceptional cases to get wrong. Field arithmetic is branch-free; only `ecdsa_verify`
//! (public inputs) branches on scalars.

use super::bigint::{
    add_masked, less_than, limbs_from_be, limbs_to_be, mont_mul, mont_n0, mont_r2, reduce_once,
    sub_assign,
};
use super::ct::{DitGuard, value_barrier, wipe};
use std::sync::OnceLock;

/// Supported ECDSA curves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

/// An odd prime modulus with its Montgomery constants.
struct Modulus<const N: usize> {
    m: [u64; N],
    n0: u64,
    r2: [u64; N],
    one: [u64; N],
}

impl<const N: usize> Modulus<N> {
    fn new(m: [u64; N]) -> Self {
        let n0 = mont_n0(m[0]);
        let r2: [u64; N] = mont_r2(&m).try_into().unwrap();
        let mut md = Modulus {
            m,
            n0,
            r2,
            one: [0; N],
        };
        let mut one = [0; N];
        one[0] = 1;
        md.one = md.enter(&one);
        md
    }

    #[inline(always)]
    fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut out = [0; N];
        mont_mul(&mut out, a, b, &self.m, self.n0);
        out
    }

    #[inline(always)]
    fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut out = *a;
        let carry = add_masked(&mut out, b, u64::MAX);
        reduce_once(&mut out, carry, &self.m);
        out
    }

    #[inline(always)]
    fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut out = *a;
        let borrow = sub_assign(&mut out, b);
        add_masked(&mut out, &self.m, 0u64.wrapping_sub(borrow));
        out
    }

    /// Converts into Montgomery form.
    fn enter(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, &self.r2)
    }

    /// Converts out of Montgomery form.
    fn leave(&self, a: &[u64; N]) -> [u64; N] {
        let mut one = [0; N];
        one[0] = 1;
        self.mul(a, &one)
    }

    /// `a^(m-2)`: the inverse for prime `m` (0 maps to 0). The exponent is public.
    fn invert(&self, a: &[u64; N]) -> [u64; N] {
        let mut e = self.m;
        e[0] -= 2; // both curves' p and n end in a limb >= 2
        let mut acc = self.one;
        for i in (0..64 * N).rev() {
            acc = self.mul(&acc, &acc);
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = self.mul(&acc, a);
            }
        }
        acc
    }
}

#[derive(Clone, Copy)]
struct Point<const N: usize> {
    x: [u64; N],
    y: [u64; N],
    z: [u64; N],
}

struct CurveParams<const N: usize> {
    p: Modulus<N>,
    n: Modulus<N>,
    b: [u64; N],
    g: Point<N>,
}

fn limbs_hex<const N: usize>(hex: &str) -> [u64; N] {
    assert_eq!(hex.len(), N * 16);
    std::array::from_fn(|i| {
        let end = hex.len() - 16 * i;
        u64::from_str_radix(&hex[end - 16..end], 16).expect("curve constant")
    })
}

// Domain parameters from SP 800-186.
fn p256() -> &'static CurveParams<4> {
    static C: OnceLock<CurveParams<4>> = OnceLock::new();
    C.get_or_init(|| {
        CurveParams::new(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        )
    })
}

fn p384() -> &'static CurveParams<6> {
    static C: OnceLock<CurveParams<6>> = OnceLock::new();
    C.get_or_init(|| {
        CurveParams::new(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        )
    })
}

impl<const N: usize> CurveParams<N> {
    fn new(p: &str, n: &str, b: &str, gx: &str, gy: &str) -> Self {
        let p = Modulus::new(limbs_hex(p));
        let g = Point {
            x: p.enter(&limbs_hex(gx)),
            y: p.enter(&limbs_hex(gy)),
            z: p.one,
        };
        CurveParams {
            b: p.enter(&limbs_hex(b)),
            n: Modulus::new(limbs_hex(n)),
            g,
            p,
        }
    }

    fn infinity(&self) -> Point<N> {
        Point {
            x: [0; N],
            y: self.p.one,
            z: [0; N],
        }
    }

    /// Complete addition (also doubles).
    fn add(&self, a: &Point<N>, b: &Point<N>) -> Point<N> {
        let f = &self.p;
        let triple = |v: &[u64; N]| f.add(&f.add(v, v), v);
        let xx = f.mul(&a.x, &b.x);
        let yy = f.mul(&a.y, &b.y);
        let zz = f.mul(&a.z, &b.z);
        // Cross terms: u1*v2 + u2*v1 = (u1+v1)(u2+v2) - u1*u2 - v1*v2.
        let cross = |u1, v1, u2, v2, uu, vv| {
            let t = f.mul(&f.add(u1, v1), &f.add(u2, v2));
            f.sub(&t, &f.add(uu, vv))
        };
        let xy = cross(&a.x, &a.y, &b.x, &b.y, &xx, &yy);
        let yz = cross(&a.y, &a.z, &b.y, &b.z, &yy, &zz);
        let xz = cross(&a.x, &a.z, &b.x, &b.z, &xx, &zz);

        let t = triple(&f.sub(&xz, &f.mul(&self.b, &zz))); // 3(xz - b zz)
        let plus = f.add(&yy, &t);
        let minus = f.sub(&yy, &t);
        let zz3 = triple(&zz);
        let w = triple(&f.sub(&f.sub(&f.mul(&self.b, &xz), &zz3), &xx)); // 3(b xz - 3zz - xx)
        let v = f.sub(&triple(&xx), &zz3); // 3xx - 3zz
        Point {
            x: f.sub(&f.mul(&xy, &plus), &f.mul(&yz, &w)),
            y: f.add(&f.mul(&plus, &minus), &f.mul(&v, &w)),
            z: f.add(&f.mul(&yz, &minus), &f.mul(&xy, &v)),
        }
    }

    /// Affine coordinates out of Montgomery form; `None` for the point at infinity.
    fn affine(&self, pt: &Point<N>) -> Option<([u64; N], [u64; N])> {
        // OR all limbs instead of `==` (an early-exit `bcmp` on the secret-derived Z).
        if value_barrier(pt.z.iter().fold(0, |acc, l| acc | l)) == 0 {
            return None;
        }
        let zi = self.p.invert(&pt.z);
        let coord = |c| self.p.leave(&self.p.mul(c, &zi));
        Some((coord(&pt.x), coord(&pt.y)))
    }

    /// Parses an uncompressed SEC1 point, checking coordinate ranges and the curve equation
    /// (both curves have cofactor 1, so this is full public-key validation).
    fn parse_point(&self, sec1: &[u8]) -> Option<Point<N>> {
        let (tag, coords) = sec1.split_first()?;
        if *tag != 4 || coords.len() != 16 * N {
            return None;
        }
        let f = &self.p;
        let coord = |bytes: &[u8]| {
            let mut v = [0; N];
            limbs_from_be(bytes, &mut v);
            less_than(&v, &f.m).then(|| f.enter(&v))
        };
        let x = coord(&coords[..8 * N])?;
        let y = coord(&coords[8 * N..])?;
        let x3 = f.mul(&f.mul(&x, &x), &x);
        let rhs = f.add(&f.sub(&x3, &f.add(&f.add(&x, &x), &x)), &self.b);
        (f.mul(&y, &y) == rhs).then_some(Point { x, y, z: f.one })
    }

    /// Constant-time scalar multiplication: double-and-add-always with a masked select.
    ///
    /// The scalar is first replaced by `k + n` or `k + 2n`, whichever has bit `64 N` set (one of
    /// them does, because `k < 2^(64 N) < 2n` for these full-width orders). That value is
    /// congruent to `k` but always exactly `64 N + 1` bits long, so the ladder starts at `pt`
    /// instead of the point at infinity and the leading zero bits of `k` cannot show in the
    /// timing (the dudect harness measured exactly that leak on Apple silicon without DIT).
    fn mul_ct(&self, k: &[u64; N], pt: &Point<N>) -> Point<N> {
        let n = &self.n.m;
        let mut k1 = *k;
        let carry = add_masked(&mut k1, n, u64::MAX); // k + n
        let mut k2 = k1;
        add_masked(&mut k2, n, u64::MAX); // k + 2n, which carries whenever k + n did not
        let use_k1 = value_barrier(0u64.wrapping_sub(carry));
        let mut kf: [u64; N] = std::array::from_fn(|i| (k1[i] & use_k1) | (k2[i] & !use_k1));
        wipe(&mut k1);
        wipe(&mut k2);
        // Bit 64 N of the padded scalar is set: start from `pt` and walk the bits below it.
        let mut acc = *pt;
        let k = &kf;
        for i in (0..64 * N).rev() {
            acc = self.add(&acc, &acc);
            let sum = self.add(&acc, pt);
            let mask = value_barrier(0u64.wrapping_sub((k[i / 64] >> (i % 64)) & 1));
            for (a, s) in [
                (&mut acc.x, &sum.x),
                (&mut acc.y, &sum.y),
                (&mut acc.z, &sum.z),
            ] {
                for (a, s) in a.iter_mut().zip(s) {
                    *a ^= mask & (*a ^ s);
                }
            }
        }
        wipe(&mut kf);
        acc
    }

    /// `u1 * G + u2 * q` with interleaved doublings (variable time; public scalars only).
    fn mul_add_vartime(&self, u1: &[u64; N], u2: &[u64; N], q: &Point<N>) -> Point<N> {
        let gq = self.add(&self.g, q);
        let mut acc = self.infinity();
        for i in (0..64 * N).rev() {
            acc = self.add(&acc, &acc);
            let bit = |u: &[u64; N]| (u[i / 64] >> (i % 64)) & 1 == 1;
            match (bit(u1), bit(u2)) {
                (true, true) => acc = self.add(&acc, &gq),
                (true, false) => acc = self.add(&acc, &self.g),
                (false, true) => acc = self.add(&acc, q),
                (false, false) => {}
            }
        }
        acc
    }

    fn verify(&self, public_key: &[u8], hash: &[u8], sig_der: &[u8]) -> bool {
        let Some(q) = self.parse_point(public_key) else {
            return false;
        };
        let Some((r, s)) = parse_der_signature(sig_der) else {
            return false;
        };
        let n = &self.n;
        // 1 <= r, s < n.
        let scalar = |bytes: &[u8]| {
            if bytes.len() > 8 * N {
                return None;
            }
            let mut v = [0; N];
            limbs_from_be(bytes, &mut v);
            (v != [0; N] && less_than(&v, &n.m)).then_some(v)
        };
        let (Some(r), Some(s)) = (scalar(r), scalar(s)) else {
            return false;
        };
        // Leftmost bits of the hash; n is full width, so one subtraction reduces mod n.
        let mut e = [0; N];
        limbs_from_be(&hash[..hash.len().min(8 * N)], &mut e);
        reduce_once(&mut e, 0, &n.m);

        // w is in Montgomery form, so multiplying by a plain value yields a plain value.
        let w = n.invert(&n.enter(&s));
        let u1 = n.mul(&e, &w);
        let u2 = n.mul(&r, &w);
        let Some((mut x, _)) = self.affine(&self.mul_add_vartime(&u1, &u2, &q)) else {
            return false;
        };
        reduce_once(&mut x, 0, &n.m); // p < 2n
        x == r
    }
}

/// Parses `SEQUENCE { r INTEGER, s INTEGER }` as strict DER and returns the magnitudes of r and s
/// (leading zero removed). Rejects negative or non-minimal integers and trailing data.
fn parse_der_signature(sig: &[u8]) -> Option<(&[u8], &[u8])> {
    let (body, rest) = der_element(0x30, sig)?;
    let (r, body) = der_element(0x02, body)?;
    let (s, tail) = der_element(0x02, body)?;
    if !rest.is_empty() || !tail.is_empty() {
        return None;
    }
    Some((der_unsigned(r)?, der_unsigned(s)?))
}

/// Splits one DER element with the given tag off `b`: `(content, remainder)`. P-384 signatures
/// are at most 104 bytes, so any valid length is in the short form.
fn der_element(tag: u8, b: &[u8]) -> Option<(&[u8], &[u8])> {
    let [t, len, rest @ ..] = b else {
        return None;
    };
    if *t != tag || *len >= 0x80 {
        return None;
    }
    rest.split_at_checked(*len as usize)
}

fn der_unsigned(b: &[u8]) -> Option<&[u8]> {
    match b {
        [] => None,
        [0, next, ..] if *next < 0x80 => None, // not minimal
        [0, rest @ ..] => Some(rest),
        [first, ..] if *first >= 0x80 => None, // negative
        _ => Some(b),
    }
}

/// Verifies an ASN.1 DER ECDSA signature over an already computed `message_hash` (truncated to
/// the curve size when longer). The key must be an uncompressed SEC1 point (`04 || X || Y`); it is
/// fully validated.
pub fn ecdsa_verify(
    curve: Curve,
    public_key_sec1_uncompressed: &[u8],
    message_hash: &[u8],
    signature_der: &[u8],
) -> bool {
    match curve {
        Curve::P256 => p256().verify(public_key_sec1_uncompressed, message_hash, signature_der),
        Curve::P384 => p384().verify(public_key_sec1_uncompressed, message_hash, signature_der),
    }
}

/// Constant-time P-256 ECDH: the 32-byte big-endian X coordinate of `scalar * peer`. `None` if
/// the peer key is not a valid uncompressed point or the scalar is a multiple of the group order.
/// Any random 32 bytes are a usable scalar.
pub fn p256_ecdh(scalar: &[u8; 32], peer_sec1: &[u8]) -> Option<[u8; 32]> {
    let c = p256();
    let peer = c.parse_point(peer_sec1)?;
    let (x, _) = p256_mul(c, scalar, &peer)?;
    limbs_to_be(&x).try_into().ok()
}

/// The uncompressed SEC1 public key (`04 || X || Y`) for `scalar`.
///
/// # Panics
/// Panics if the scalar is a multiple of the group order (probability 2^-255 for random bytes).
pub fn p256_public(scalar: &[u8; 32]) -> [u8; 65] {
    let c = p256();
    let (x, y) = p256_mul(c, scalar, &c.g).expect("P-256 scalar is zero modulo the group order");
    let mut out = [4u8; 65];
    out[1..33].copy_from_slice(&limbs_to_be(&x));
    out[33..].copy_from_slice(&limbs_to_be(&y));
    out
}

fn p256_mul(c: &CurveParams<4>, k: &[u8; 32], pt: &Point<4>) -> Option<([u64; 4], [u64; 4])> {
    let _dit = DitGuard::new();
    let mut limbs = [0u64; 4];
    limbs_from_be(k, &mut limbs);
    let r = c.mul_ct(&limbs, pt);
    wipe(&mut limbs);
    c.affine(&r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{h, vectors};
    use crate::crypto::{HashAlg, sha256};
    use crate::encoding::hex_encode;

    fn wycheproof(text: &str, curve: Curve, alg: HashAlg, want_count: usize) {
        let mut key = Vec::new();
        let mut count = 0;
        for f in vectors(text) {
            if f[0] == "K" {
                key = h(f[1]);
                continue;
            }
            let ok = ecdsa_verify(curve, &key, &alg.hash(&h(f[2])), &h(f[3]));
            assert_eq!(ok, f[0] == "V", "{curve:?} {alg:?} tcId {}", f[1]);
            count += 1;
        }
        assert_eq!(count, want_count);
    }

    #[test]
    fn wycheproof_p256_sha256() {
        wycheproof(
            include_str!("../../testdata/crypto/ecdsa_secp256r1_sha256_test.txt"),
            Curve::P256,
            HashAlg::Sha256,
            484,
        );
    }

    #[test]
    fn wycheproof_p384_sha384() {
        wycheproof(
            include_str!("../../testdata/crypto/ecdsa_secp384r1_sha384_test.txt"),
            Curve::P384,
            HashAlg::Sha384,
            504,
        );
    }

    #[test]
    fn wycheproof_p384_sha256() {
        wycheproof(
            include_str!("../../testdata/crypto/ecdsa_secp384r1_sha256_test.txt"),
            Curve::P384,
            HashAlg::Sha256,
            472,
        );
    }

    #[test]
    fn wycheproof_p256_ecdh() {
        let mut count = 0;
        for f in vectors(include_str!(
            "../../testdata/crypto/ecdh_secp256r1_ecpoint_test.txt"
        )) {
            let got = p256_ecdh(&h(f[2]).try_into().unwrap(), &h(f[3]));
            // The one "acceptable" case is a compressed point, which TLS 1.3 forbids.
            let want = (f[0] == "V").then(|| f[4].to_string());
            assert_eq!(got.map(hex_encode), want, "tcId {}", f[1]);
            count += 1;
        }
        assert_eq!(count, 355);
    }

    // RFC 6979 A.2.5 key pair and its SHA-256 "sample" signature, plus malformed variants.
    #[test]
    fn rfc6979_p256_and_malformed_inputs() {
        let d = h("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let key = p256_public(&d.try_into().unwrap());
        assert_eq!(
            hex_encode(key),
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
        );
        let hash = sha256(b"sample");
        let sig = h(
            "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        );
        assert!(ecdsa_verify(Curve::P256, &key, &hash, &sig));
        assert!(!ecdsa_verify(Curve::P256, &key, &sha256(b"test"), &sig));
        assert!(!ecdsa_verify(Curve::P384, &key, &hash, &sig));
        for len in 0..sig.len() {
            assert!(!ecdsa_verify(Curve::P256, &key, &hash, &sig[..len]));
        }
        for len in 0..key.len() {
            assert!(!ecdsa_verify(Curve::P256, &key[..len], &hash, &sig));
        }
        for i in 0..key.len() {
            let mut bad = key;
            bad[i] ^= 1;
            assert!(!ecdsa_verify(Curve::P256, &bad, &hash, &sig), "byte {i}");
        }
        // Coordinates must be reduced: x = p is rejected.
        let mut bad = key;
        bad[1..33].copy_from_slice(&limbs_to_be(&p256().p.m));
        assert!(p256_ecdh(&[1; 32], &bad).is_none());
    }

    #[test]
    fn scalar_edge_cases() {
        let c = p256();
        let g = p256_public(&{
            let mut one = [0u8; 32];
            one[31] = 1;
            one
        });
        let n: [u8; 32] = limbs_to_be(&c.n.m).try_into().unwrap();
        assert!(p256_ecdh(&[0; 32], &g).is_none());
        assert!(p256_ecdh(&n, &g).is_none());
        // (n + 1) * G = G: unreduced scalars are fine.
        let mut n1 = n;
        n1[31] += 1;
        assert_eq!(p256_public(&n1), g);
        // (n - 1) * G = -G: same x, different y.
        let mut nm1 = n;
        nm1[31] -= 1;
        let neg = p256_public(&nm1);
        assert_eq!(neg[..33], g[..33]);
        assert_ne!(neg[33..], g[33..]);
    }

    /// Empty hash and zero hash must not panic or verify a nonsense signature.
    #[test]
    fn odd_hash_lengths() {
        let key = p256_public(&[7; 32]);
        let sig = h("3006020101020101");
        for len in [0, 1, 20, 32, 48, 64, 100] {
            assert!(!ecdsa_verify(Curve::P256, &key, &vec![0xab; len], &sig));
        }
    }
}
