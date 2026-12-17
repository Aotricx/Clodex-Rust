//! X25519 Diffie-Hellman (RFC 7748). Constant-time Montgomery ladder over GF(2^255 - 19) with
//! five 51-bit limbs.

use super::ct::{DitGuard, value_barrier, wipe};

const MASK: u64 = (1 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// Decodes 32 little-endian bytes, ignoring the top bit (RFC 7748 section 5).
    fn from_bytes(b: &[u8; 32]) -> Fe {
        let w = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Fe([
            w(0) & MASK,
            (w(6) >> 3) & MASK,
            (w(12) >> 6) & MASK,
            (w(19) >> 1) & MASK,
            (w(24) >> 12) & MASK,
        ])
    }

    /// Encodes the unique representative in [0, p).
    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.carry().carry().0;
        // q = 1 iff h >= p, computed by propagating the carry of h + 19.
        let mut q = (h[0] + 19) >> 51;
        for limb in &h[1..] {
            q = (limb + q) >> 51;
        }
        h[0] += 19 * q;
        for i in 0..4 {
            h[i + 1] += h[i] >> 51;
            h[i] &= MASK;
        }
        h[4] &= MASK;
        let words = [
            h[0] | (h[1] << 51),
            (h[1] >> 13) | (h[2] << 38),
            (h[2] >> 26) | (h[3] << 25),
            (h[3] >> 39) | (h[4] << 12),
        ];
        let mut out = [0u8; 32];
        for (o, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *o = w.to_le_bytes();
        }
        out
    }

    #[inline(always)]
    fn carry(self) -> Fe {
        let mut h = self.0;
        for i in 0..4 {
            h[i + 1] += h[i] >> 51;
            h[i] &= MASK;
        }
        h[0] += 19 * (h[4] >> 51);
        h[4] &= MASK;
        Fe(h)
    }

    #[inline(always)]
    fn add(self, o: Fe) -> Fe {
        Fe(std::array::from_fn(|i| self.0[i] + o.0[i])).carry()
    }

    #[inline(always)]
    fn sub(self, o: Fe) -> Fe {
        // Add 4p first so no limb underflows.
        const P4: [u64; 5] = [
            0x1fffffffffffb4,
            0x1ffffffffffffc,
            0x1ffffffffffffc,
            0x1ffffffffffffc,
            0x1ffffffffffffc,
        ];
        Fe(std::array::from_fn(|i| self.0[i] + P4[i] - o.0[i])).carry()
    }

    #[inline(always)]
    fn reduce(mut r: [u128; 5]) -> Fe {
        let mut h = [0u64; 5];
        for i in 0..4 {
            r[i + 1] += r[i] >> 51;
            h[i] = (r[i] as u64) & MASK;
        }
        h[4] = (r[4] as u64) & MASK;
        h[0] += 19 * ((r[4] >> 51) as u64);
        h[1] += h[0] >> 51;
        h[0] &= MASK;
        Fe(h)
    }

    #[inline(always)]
    fn mul(self, o: Fe) -> Fe {
        let (a, b) = (self.0, o.0);
        let m = |x: u64, y: u64| (x as u128) * (y as u128);
        let (b1, b2, b3, b4) = (19 * b[1], 19 * b[2], 19 * b[3], 19 * b[4]);
        Fe::reduce([
            m(a[0], b[0]) + m(a[1], b4) + m(a[2], b3) + m(a[3], b2) + m(a[4], b1),
            m(a[0], b[1]) + m(a[1], b[0]) + m(a[2], b4) + m(a[3], b3) + m(a[4], b2),
            m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]) + m(a[3], b4) + m(a[4], b3),
            m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + m(a[4], b4),
            m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]),
        ])
    }

    #[inline(always)]
    fn square(self) -> Fe {
        self.mul(self)
    }

    fn square_n(self, n: usize) -> Fe {
        (0..n).fold(self, |x, _| x.square())
    }

    fn mul_small(self, k: u32) -> Fe {
        Fe::reduce(std::array::from_fn(|i| (self.0[i] as u128) * (k as u128)))
    }

    /// z^(p-2), i.e. the inverse (0 maps to 0).
    fn invert(self) -> Fe {
        let z2 = self.square();
        let z9 = z2.square_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9);
        let z_10_0 = z_5_0.square_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.square_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.square_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.square_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.square_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.square_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.square_n(50).mul(z_50_0);
        z_250_0.square_n(5).mul(z11)
    }
}

/// Swaps `a` and `b` iff `bit` is 1, without branching.
#[inline(always)]
fn cswap(bit: u64, a: &mut Fe, b: &mut Fe) {
    let mask = value_barrier(0u64.wrapping_sub(bit));
    for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
        let t = mask & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}

/// X25519(scalar, u). The scalar is clamped internally. The result is all zero when `u` is a
/// small-order point; protocols such as TLS 1.3 (RFC 8446 section 7.4.2) must reject that.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let _dit = DitGuard::new();
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = Fe::from_bytes(u);
    let (mut x2, mut z2) = (Fe::ONE, Fe::ZERO);
    let (mut x3, mut z3) = (x1, Fe::ONE);
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = bit;

        let a = x2.add(z2);
        let aa = a.square();
        let b = x2.sub(z2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(121665)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);
    wipe(&mut k);
    x2.mul(z2.invert()).to_bytes()
}

/// The public key for `scalar`: X25519(scalar, 9).
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{h, vectors};
    use crate::encoding::hex_encode;

    fn h32(s: &str) -> [u8; 32] {
        h(s).try_into().unwrap()
    }

    // RFC 7748 section 5.2.
    #[test]
    fn rfc7748_vectors() {
        assert_eq!(
            hex_encode(x25519(
                &h32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                &h32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
            )),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
        assert_eq!(
            hex_encode(x25519(
                &h32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                &h32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
            )),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    // RFC 7748 section 5.2, iterated test (1 and 1000 iterations).
    #[test]
    fn rfc7748_iterated() {
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for i in 1..=1000 {
            let r = x25519(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(
                    hex_encode(k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
        }
        assert_eq!(
            hex_encode(k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    // RFC 7748 section 6.1.
    #[test]
    fn rfc7748_diffie_hellman() {
        let a = h32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = h32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let (pa, pb) = (x25519_base(&a), x25519_base(&b));
        assert_eq!(
            hex_encode(pa),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex_encode(pb),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(hex_encode(x25519(&a, &pb)), shared);
        assert_eq!(hex_encode(x25519(&b, &pa)), shared);
    }

    // "acceptable" cases (low-order points, non-canonical u, ...) still have a defined output.
    #[test]
    fn wycheproof_x25519() {
        let mut n = 0;
        for f in vectors(include_str!("../../testdata/crypto/x25519_test.txt")) {
            assert_eq!(
                hex_encode(x25519(&h32(f[2]), &h32(f[3]))),
                f[4],
                "tcId {}",
                f[1]
            );
            n += 1;
        }
        assert_eq!(n, 518);
    }
}
