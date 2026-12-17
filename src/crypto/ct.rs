//! Constant-time helpers.

/// Compares two byte strings in time that depends only on their lengths. Returns false when the
/// lengths differ (lengths are treated as public).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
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
