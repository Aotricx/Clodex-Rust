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
