//! Constant-time helpers.

/// Compares two byte strings in time that depends only on their lengths. Returns false when the
/// lengths differ (lengths are treated as public).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let _dit = DitGuard::new();
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // Keep the optimizer from turning the loop into an early-exit comparison.
    std::hint::black_box(diff) == 0
}

/// Returns `x` unchanged while hiding its value from the optimizer.
///
/// Masks derived from secrets (`0` or `u64::MAX`) must pass through this before use: once LLVM
/// can prove a value is one of two constants it may turn `y & mask` into a conditional branch
/// (it did exactly that for the final modular reduction of a P-256 point addition on x86_64).
/// The empty `asm!` keeps the value in a register, so unlike `black_box` it costs no memory
/// round trip in hot loops.
#[inline(always)]
pub(crate) fn value_barrier(x: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut x = x;
        // SAFETY: an empty instruction sequence; it only claims to read and rewrite `x`.
        unsafe {
            std::arch::asm!("/* {0} */", inout(reg) x, options(pure, nomem, nostack, preserves_flags))
        };
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        std::hint::black_box(x)
    }
}

/// Keeps the CPU in data-independent-timing mode while alive (Arm FEAT_DIT, PSTATE.DIT), then
/// restores the previous mode. A no-op on other architectures and on Arm cores without DIT.
///
/// Branch-free code is not enough on its own: without DIT, Apple silicon runs some instructions
/// faster for particular operand values. The dudect harness measured this on an M5 for X25519
/// and P-256 with low-weight scalars (|t| near 100) and for SHA-256 over all-zero blocks; all of
/// it disappears with DIT set. Every entry point that computes on secrets holds one of these
/// (the Go equivalent is `crypto/subtle.WithDataIndependentTiming`).
#[must_use]
pub(crate) struct DitGuard {
    #[cfg(target_arch = "aarch64")]
    restore: Option<u64>,
}

impl DitGuard {
    #[inline]
    pub(crate) fn new() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            // DIT is bit 24 of the DIT system register (S3_3_C4_C2_5); the generic name keeps
            // assemblers that do not know the `dit` mnemonic happy.
            const DIT: u64 = 1 << 24;
            if !std::arch::is_aarch64_feature_detected!("dit") {
                return DitGuard { restore: None };
            }
            let old: u64;
            // SAFETY: FEAT_DIT is present (checked above), so the register is readable at EL0.
            unsafe {
                std::arch::asm!("mrs {}, s3_3_c4_c2_5", out(reg) old, options(nomem, nostack, preserves_flags))
            };
            if old & DIT != 0 {
                return DitGuard { restore: None };
            }
            // SAFETY: as above; writing DIT only changes instruction timing guarantees. No
            // `nomem`, so the compiler keeps the guarded memory accesses after it.
            unsafe {
                std::arch::asm!("msr s3_3_c4_c2_5, {}", in(reg) old | DIT, options(nostack, preserves_flags))
            };
            DitGuard { restore: Some(old) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        DitGuard {}
    }
}

impl Drop for DitGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        if let Some(old) = self.restore {
            // SAFETY: restores the value read in `new` on the same thread (DIT is per thread).
            unsafe {
                std::arch::asm!("msr s3_3_c4_c2_5, {}", in(reg) old, options(nostack, preserves_flags))
            };
        }
    }
}

/// Best-effort zeroization of key material that the optimizer may not elide.
pub(crate) fn wipe<T: Copy + Default>(buf: &mut [T]) {
    for v in buf.iter_mut() {
        // SAFETY: `v` is a valid, aligned, exclusive reference and `T: Copy` has no destructor.
        unsafe { std::ptr::write_volatile(v, T::default()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_cases() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(&[0x80], &[0x00]));
    }
}
