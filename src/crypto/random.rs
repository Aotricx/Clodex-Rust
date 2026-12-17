//! Cryptographically secure randomness from the OS (std only).
//! Unix: `getentropy(2)` (macOS, Linux glibc>=2.25/musl, BSDs). Windows: `ProcessPrng`
//! (bcryptprimitives.dll, Windows 10+).

/// Fills `buf` with OS randomness. Panics only if the OS CSPRNG is unavailable (as Go's
/// crypto/rand does).
pub fn fill_random(buf: &mut [u8]) {
    imp::fill(buf).expect("OS random number generator failed");
}

/// Returns `n` random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill_random(&mut v);
    v
}

#[cfg(unix)]
mod imp {
    unsafe extern "C" {
        fn getentropy(buf: *mut core::ffi::c_void, len: usize) -> core::ffi::c_int;
    }
    pub fn fill(buf: &mut [u8]) -> std::io::Result<()> {
        for chunk in buf.chunks_mut(256) {
            // SAFETY: chunk is a valid writable buffer of chunk.len() <= 256 bytes.
            let rc = unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" {
        fn ProcessPrng(pbdata: *mut u8, cbdata: usize) -> i32;
    }
    pub fn fill(buf: &mut [u8]) -> std::io::Result<()> {
        // SAFETY: buf is valid for buf.len() bytes; ProcessPrng always returns TRUE.
        unsafe { ProcessPrng(buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn produces_distinct_output() {
        let a = super::random_bytes(32);
        let b = super::random_bytes(300);
        assert_eq!(a.len(), 32);
        assert_ne!(a, b[..32].to_vec());
        assert!(a.iter().any(|&x| x != 0));
    }
}
