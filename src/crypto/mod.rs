//! In-house cryptography (std only). This module is owned by the crypto/TLS workstream; the
//! functions below are the stable entry points other modules may rely on.

pub mod random;
mod sha256;

pub use random::{fill_random, random_bytes};
pub use sha256::{Sha256, sha256};
