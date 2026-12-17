//! In-house cryptography (std only). This module is owned by the crypto/TLS workstream; the
//! functions below are the stable entry points other modules may rely on.

mod aead;
mod aes;
mod bigint;
mod chacha20poly1305;
mod ct;
#[cfg(test)]
pub(crate) mod dudect;
mod ec;
mod gcm;
mod hash;
pub mod random;
mod rsa;
mod sha1;
mod sha256;
mod sha512;
#[cfg(test)]
mod testutil;
mod x25519;

pub use aead::Aead;
pub use chacha20poly1305::ChaCha20Poly1305;
pub use ct::constant_time_eq;
pub use ec::{Curve, ecdsa_verify, p256_ecdh, p256_public};
pub use gcm::{Aes128Gcm, Aes256Gcm};
pub use hash::{HashAlg, hkdf_expand, hkdf_extract, hmac};
pub use random::{fill_random, random_bytes};
pub use rsa::{rsa_verify_pkcs1v15, rsa_verify_pss};
pub use sha1::{Sha1, sha1};
pub use sha256::{Sha256, sha256};
pub use sha512::{Sha384, Sha512, sha384, sha512};
pub use x25519::{x25519, x25519_base};
