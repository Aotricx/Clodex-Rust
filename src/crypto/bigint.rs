//! Little-endian 64-bit-limb arithmetic shared by the NIST curves (fixed sizes) and RSA
//! (variable sizes).

use super::ct::value_barrier;

/// Returns `(low, high)` of `a + b * c + carry`, which always fits in 128 bits.
#[inline(always)]
fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

/// `a -= b`; returns the borrow (0 or 1).
#[inline(always)]
pub(super) fn sub_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut borrow = 0;
    for (x, y) in a.iter_mut().zip(b) {
        let (d, b1) = x.overflowing_sub(*y);
        let (d, b2) = d.overflowing_sub(borrow);
        *x = d;
        borrow = (b1 | b2) as u64;
    }
    borrow
}

/// `a += b & mask`; returns the carry (0 or 1). `mask` is 0 or all ones and is usually secret,
/// so it goes through a value barrier to keep the add branch-free.
#[inline(always)]
pub(super) fn add_masked(a: &mut [u64], b: &[u64], mask: u64) -> u64 {
    let mask = value_barrier(mask);
    let mut carry = 0;
    for (x, y) in a.iter_mut().zip(b) {
        let (s, c1) = x.overflowing_add(*y & mask);
        let (s, c2) = s.overflowing_add(carry);
        *x = s;
        carry = (c1 | c2) as u64;
    }
    carry
}

/// Reduces `hi * 2^(64 len) + a` (known to be below `2m`) into `[0, m)` without branching.
#[inline(always)]
pub(super) fn reduce_once(a: &mut [u64], hi: u64, m: &[u64]) {
    let borrow = sub_assign(a, m);
    // Undo the subtraction iff the full value was below m (borrowed with no high word).
    add_masked(a, m, 0u64.wrapping_sub(borrow & (hi ^ 1)));
}

/// `a < b` (variable time; public values only).
pub(super) fn less_than(a: &[u64], b: &[u64]) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

/// `-m^-1 mod 2^64` for odd `m`.
pub(super) const fn mont_n0(m0: u64) -> u64 {
    // Newton iteration doubles the number of correct low bits: 3, 6, 12, 24, 48, 96.
    let mut inv = m0;
    let mut i = 0;
    while i < 5 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

/// Montgomery product `out = a * b * 2^(-64 len) mod m` (CIOS). `a`, `b` < `m`, all slices have
/// equal length. No secret-dependent branches or memory accesses.
#[inline(always)]
pub(super) fn mont_mul(out: &mut [u64], a: &[u64], b: &[u64], m: &[u64], n0: u64) {
    let n = m.len();
    assert!(out.len() == n && a.len() == n && b.len() == n && n > 0);
    out.fill(0);
    let mut top = 0u64;
    for &bi in b {
        let mut c = 0;
        for j in 0..n {
            (out[j], c) = mac(out[j], a[j], bi, c);
        }
        let (t, o1) = top.overflowing_add(c);
        let q = out[0].wrapping_mul(n0);
        let (_, mut c) = mac(out[0], q, m[0], 0);
        for j in 1..n {
            (out[j - 1], c) = mac(out[j], q, m[j], c);
        }
        let (t, o2) = t.overflowing_add(c);
        out[n - 1] = t;
        top = (o1 as u64) + (o2 as u64);
    }
    reduce_once(out, top, m);
}

/// `2^(128 len) mod m` (the to-Montgomery constant), for odd `m` with a nonzero top limb.
pub(super) fn mont_r2(m: &[u64]) -> Vec<u64> {
    let n = m.len();
    let mut x = vec![0u64; n];
    x[0] = 1;
    for _ in 0..128 * n {
        let mut carry = 0;
        for w in x.iter_mut() {
            let next = *w >> 63;
            *w = (*w << 1) | carry;
            carry = next;
        }
        reduce_once(&mut x, carry, m);
    }
    x
}

/// Parses big-endian bytes into exactly `n` limbs. The value must fit.
pub(super) fn limbs_from_be(bytes: &[u8], out: &mut [u64]) {
    out.fill(0);
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= (*b as u64) << (8 * (i % 8));
    }
}

/// Big-endian encoding of all limbs (8 bytes each).
pub(super) fn limbs_to_be(limbs: &[u64]) -> Vec<u8> {
    limbs.iter().rev().flat_map(|w| w.to_be_bytes()).collect()
}

/// Strips leading zero bytes.
pub(super) fn trim_be(mut b: &[u8]) -> &[u8] {
    while let [0, rest @ ..] = b {
        b = rest;
    }
    b
}
