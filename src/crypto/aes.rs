//! AES block cipher (FIPS 197), encryption direction only (GCM and CTR never decrypt blocks).
//!
//! Constant-time design: a 64-bit bitsliced implementation after BearSSL's
//! `aes_ct64`. Four blocks are processed at once; the S-box is a boolean circuit
//! (no table lookups), so there are no secret-dependent memory accesses or branches anywhere,
//! including the key schedule.

use super::ct::wipe;

/// Expanded AES key: one bitsliced round key (8 words) per round, 11 or 15 rounds.
#[derive(Clone)]
pub(crate) struct AesKey {
    sk: [u64; 120],
    rounds: usize,
}

impl Drop for AesKey {
    fn drop(&mut self) {
        wipe(&mut self.sk);
    }
}

const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

impl AesKey {
    /// Expands a 16-, 24- or 32-byte key. Panics on any other length.
    pub(crate) fn new(key: &[u8]) -> Self {
        let rounds = match key.len() {
            16 => 10,
            24 => 12,
            32 => 14,
            n => panic!("invalid AES key length {n}"),
        };
        let nk = key.len() / 4;
        let total = (rounds + 1) * 4;
        let mut w = [0u32; 60];
        for (i, c) in key.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_le_bytes(*c);
        }
        let mut tmp = w[nk - 1];
        let (mut j, mut k) = (0, 0);
        for i in nk..total {
            if j == 0 {
                tmp = tmp.rotate_right(8);
                tmp = sub_word(tmp) ^ RCON[k];
            } else if nk > 6 && j == 4 {
                tmp = sub_word(tmp);
            }
            tmp ^= w[i - nk];
            w[i] = tmp;
            j += 1;
            if j == nk {
                j = 0;
                k += 1;
            }
        }
        let mut sk = [0u64; 120];
        for r in 0..=rounds {
            let mut q = [0u64; 8];
            let (a, b) = interleave_in(&w[r * 4..r * 4 + 4]);
            for i in 0..4 {
                q[i] = a;
                q[i + 4] = b;
            }
            ortho(&mut q);
            sk[r * 8..r * 8 + 8].copy_from_slice(&q);
        }
        wipe(&mut w);
        AesKey { sk, rounds }
    }

    /// Encrypts four 16-byte blocks in place.
    pub(crate) fn encrypt4(&self, blocks: &mut [u8; 64]) {
        let mut w = [0u32; 16];
        for (i, c) in blocks.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_le_bytes(*c);
        }
        let mut q = [0u64; 8];
        for i in 0..4 {
            let (a, b) = interleave_in(&w[i * 4..i * 4 + 4]);
            q[i] = a;
            q[i + 4] = b;
        }
        ortho(&mut q);
        self.encrypt_bitsliced(&mut q);
        ortho(&mut q);
        for i in 0..4 {
            interleave_out(&mut w[i * 4..i * 4 + 4], q[i], q[i + 4]);
        }
        for (i, c) in blocks.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *c = w[i].to_le_bytes();
        }
    }

    /// Encrypts a single block (uses the four-way core with three dummy blocks).
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = [0u8; 64];
        b[..16].copy_from_slice(block);
        self.encrypt4(&mut b);
        block.copy_from_slice(&b[..16]);
    }

    fn encrypt_bitsliced(&self, q: &mut [u64; 8]) {
        add_round_key(q, &self.sk[0..8]);
        for r in 1..self.rounds {
            sbox(q);
            shift_rows(q);
            mix_columns(q);
            add_round_key(q, &self.sk[r * 8..r * 8 + 8]);
        }
        sbox(q);
        shift_rows(q);
        add_round_key(q, &self.sk[self.rounds * 8..self.rounds * 8 + 8]);
    }
}

fn sub_word(x: u32) -> u32 {
    let mut q = [0u64; 8];
    q[0] = x as u64;
    ortho(&mut q);
    sbox(&mut q);
    ortho(&mut q);
    q[0] as u32
}

#[inline(always)]
fn add_round_key(q: &mut [u64; 8], sk: &[u64]) {
    for (a, b) in q.iter_mut().zip(sk) {
        *a ^= b;
    }
}

#[inline(always)]
fn swapn(q: &mut [u64; 8], cl: u64, ch: u64, s: u32, x: usize, y: usize) {
    let a = q[x];
    let b = q[y];
    q[x] = (a & cl) | ((b & cl) << s);
    q[y] = ((a & ch) >> s) | (b & ch);
}

/// Transposes between byte-oriented and bitsliced representations (an involution).
#[inline(always)]
fn ortho(q: &mut [u64; 8]) {
    const C2: (u64, u64) = (0x5555555555555555, 0xAAAAAAAAAAAAAAAA);
    const C4: (u64, u64) = (0x3333333333333333, 0xCCCCCCCCCCCCCCCC);
    const C8: (u64, u64) = (0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0);
    for (x, y) in [(0, 1), (2, 3), (4, 5), (6, 7)] {
        swapn(q, C2.0, C2.1, 1, x, y);
    }
    for (x, y) in [(0, 2), (1, 3), (4, 6), (5, 7)] {
        swapn(q, C4.0, C4.1, 2, x, y);
    }
    for (x, y) in [(0, 4), (1, 5), (2, 6), (3, 7)] {
        swapn(q, C8.0, C8.1, 4, x, y);
    }
}

#[inline(always)]
fn interleave_in(w: &[u32]) -> (u64, u64) {
    let mut x = [w[0] as u64, w[1] as u64, w[2] as u64, w[3] as u64];
    for v in x.iter_mut() {
        *v |= *v << 16;
        *v &= 0x0000FFFF0000FFFF;
        *v |= *v << 8;
        *v &= 0x00FF00FF00FF00FF;
    }
    (x[0] | (x[2] << 8), x[1] | (x[3] << 8))
}

#[inline(always)]
fn interleave_out(w: &mut [u32], q0: u64, q1: u64) {
    let mut x = [
        q0 & 0x00FF00FF00FF00FF,
        q1 & 0x00FF00FF00FF00FF,
        (q0 >> 8) & 0x00FF00FF00FF00FF,
        (q1 >> 8) & 0x00FF00FF00FF00FF,
    ];
    for (i, v) in x.iter_mut().enumerate() {
        *v |= *v >> 8;
        *v &= 0x0000FFFF0000FFFF;
        w[i] = (*v as u32) | ((*v >> 16) as u32);
    }
}

#[inline(always)]
fn shift_rows(q: &mut [u64; 8]) {
    for x in q.iter_mut() {
        let v = *x;
        *x = (v & 0x000000000000FFFF)
            | ((v & 0x00000000FFF00000) >> 4)
            | ((v & 0x00000000000F0000) << 12)
            | ((v & 0x0000FF0000000000) >> 8)
            | ((v & 0x000000FF00000000) << 8)
            | ((v & 0xF000000000000000) >> 12)
            | ((v & 0x0FFF000000000000) << 4);
    }
}

#[inline(always)]
fn mix_columns(q: &mut [u64; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let r = |x: u64| x.rotate_right(16);
    let rot32 = |x: u64| x.rotate_right(32);
    let (r0, r1, r2, r3, r4, r5, r6, r7) = (r(q0), r(q1), r(q2), r(q3), r(q4), r(q5), r(q6), r(q7));
    q[0] = q7 ^ r7 ^ r0 ^ rot32(q0 ^ r0);
    q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rot32(q1 ^ r1);
    q[2] = q1 ^ r1 ^ r2 ^ rot32(q2 ^ r2);
    q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rot32(q3 ^ r3);
    q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rot32(q4 ^ r4);
    q[5] = q4 ^ r4 ^ r5 ^ rot32(q5 ^ r5);
    q[6] = q5 ^ r5 ^ r6 ^ rot32(q6 ^ r6);
    q[7] = q6 ^ r6 ^ r7 ^ rot32(q7 ^ r7);
}

/// Bitsliced AES S-box: the circuit from "A new combinational logic minimization
/// technique with applications to cryptology" (eprint 2009/191). x0 is the high bit.
#[inline(always)]
fn sbox(q: &mut [u64; 8]) {
    let (x0, x1, x2, x3, x4, x5, x6, x7) = (q[7], q[6], q[5], q[4], q[3], q[2], q[1], q[0]);

    // Top linear transformation.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Non-linear section.
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Bottom linear transformation.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::h;
    use crate::encoding::hex_encode;

    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }

    /// Reference S-box from its definition: inverse in GF(2^8), then the affine map.
    fn ref_sbox(x: u8) -> u8 {
        let mut inv = 1u8;
        for _ in 0..254 {
            inv = gf_mul(inv, x);
        }
        if x == 0 {
            inv = 0;
        }
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    #[test]
    fn sbox_circuit_matches_definition() {
        for b in 0..=255u8 {
            let x = u32::from_le_bytes([b, b.wrapping_add(1), b.wrapping_mul(3), !b]);
            let want = u32::from_le_bytes([
                ref_sbox(b),
                ref_sbox(b.wrapping_add(1)),
                ref_sbox(b.wrapping_mul(3)),
                ref_sbox(!b),
            ]);
            assert_eq!(sub_word(x), want, "byte {b:#x}");
        }
    }

    fn enc(key: &str, pt: &str) -> String {
        let k = AesKey::new(&h(key));
        let mut b: [u8; 16] = h(pt).try_into().unwrap();
        k.encrypt_block(&mut b);
        hex_encode(b)
    }

    // FIPS 197 Appendix C.
    #[test]
    fn fips197() {
        let pt = "00112233445566778899aabbccddeeff";
        assert_eq!(
            enc("000102030405060708090a0b0c0d0e0f", pt),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        assert_eq!(
            enc("000102030405060708090a0b0c0d0e0f1011121314151617", pt),
            "dda97ca4864cdfe06eaf70a0ec0d7191"
        );
        assert_eq!(
            enc(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                pt
            ),
            "8ea2b7ca516745bfeafc49904b496089"
        );
        // FIPS 197 Appendix B.
        assert_eq!(
            enc(
                "2b7e151628aed2a6abf7158809cf4f3c",
                "3243f6a8885a308d313198a2e0370734"
            ),
            "3925841d02dc09fbdc118597196a0b32"
        );
    }

    #[test]
    fn four_lanes_independent() {
        let k = AesKey::new(&h("2b7e151628aed2a6abf7158809cf4f3c"));
        // NIST SP 800-38A F.1.1 ECB-AES128 vectors, all four at once.
        let mut b: [u8; 64] = h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710").try_into().unwrap();
        k.encrypt4(&mut b);
        assert_eq!(
            hex_encode(b),
            "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"
        );
    }
}
