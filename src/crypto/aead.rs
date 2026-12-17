//! The AEAD interface shared by AES-GCM and ChaCha20-Poly1305.

/// Authenticated encryption with associated data, 96-bit nonce and 128-bit tag.
pub trait Aead {
    /// Encrypts `plaintext`, returning `ciphertext || tag`.
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8>;
    /// Verifies and decrypts `ciphertext || tag`; `None` if authentication fails (the tag check
    /// is constant time and no plaintext is released on failure).
    fn open(&self, nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>>;
}

/// Tag length of every AEAD here.
pub const TAG_LEN: usize = 16;
