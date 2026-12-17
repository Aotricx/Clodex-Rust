//! TLS 1.3 cipher suites and key schedule (RFC 8446 section 7).

use crate::crypto::{self, Aead, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, HashAlg};

/// A TLS 1.3 cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl CipherSuite {
    /// Client preference order.
    pub const ALL: [CipherSuite; 3] = [
        CipherSuite::Aes128GcmSha256,
        CipherSuite::Aes256GcmSha384,
        CipherSuite::Chacha20Poly1305Sha256,
    ];

    pub fn id(self) -> u16 {
        match self {
            CipherSuite::Aes128GcmSha256 => 0x1301,
            CipherSuite::Aes256GcmSha384 => 0x1302,
            CipherSuite::Chacha20Poly1305Sha256 => 0x1303,
        }
    }

    pub fn from_id(id: u16) -> Option<CipherSuite> {
        CipherSuite::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn hash(self) -> HashAlg {
        match self {
            CipherSuite::Aes256GcmSha384 => HashAlg::Sha384,
            _ => HashAlg::Sha256,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            CipherSuite::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            CipherSuite::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            CipherSuite::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            CipherSuite::Chacha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }

    /// Builds the AEAD for a traffic key of `key_len()` bytes.
    pub(crate) fn aead(self, key: &[u8]) -> Box<dyn Aead + Send + Sync> {
        match self {
            CipherSuite::Aes128GcmSha256 => {
                let k: &[u8; 16] = key.try_into().expect("AES-128 key length");
                Box::new(Aes128Gcm::new(k))
            }
            CipherSuite::Aes256GcmSha384 => {
                let k: &[u8; 32] = key.try_into().expect("AES-256 key length");
                Box::new(Aes256Gcm::new(k))
            }
            CipherSuite::Chacha20Poly1305Sha256 => {
                let k: &[u8; 32] = key.try_into().expect("ChaCha20 key length");
                Box::new(ChaCha20Poly1305::new(k))
            }
        }
    }
}

/// HKDF-Expand-Label (RFC 8446 section 7.1).
pub(crate) fn expand_label(
    hash: HashAlg,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    crypto::hkdf_expand(hash, secret, &info, len)
}

/// Derive-Secret(secret, label, transcript_hash).
pub(crate) fn derive_secret(
    hash: HashAlg,
    secret: &[u8],
    label: &str,
    transcript_hash: &[u8],
) -> Vec<u8> {
    expand_label(hash, secret, label, transcript_hash, hash.output_len())
}

/// Traffic key and IV for a traffic secret.
pub(crate) fn traffic_key_iv(suite: CipherSuite, secret: &[u8]) -> (Vec<u8>, [u8; 12]) {
    let hash = suite.hash();
    let key = expand_label(hash, secret, "key", &[], suite.key_len());
    let iv_v = expand_label(hash, secret, "iv", &[], 12);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_v);
    (key, iv)
}

/// verify_data for a Finished message.
pub(crate) fn finished_verify_data(
    hash: HashAlg,
    base_key: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let finished_key = expand_label(hash, base_key, "finished", &[], hash.output_len());
    crypto::hmac(hash, &finished_key, transcript_hash)
}

/// Next-generation application traffic secret (KeyUpdate).
pub(crate) fn next_traffic_secret(hash: HashAlg, secret: &[u8]) -> Vec<u8> {
    expand_label(hash, secret, "traffic upd", &[], hash.output_len())
}

/// Secrets derived during the handshake.
pub(crate) struct HandshakeSecrets {
    pub client_hs: Vec<u8>,
    pub server_hs: Vec<u8>,
    /// Master secret, kept to derive application secrets once the server Finished arrives.
    pub master: Vec<u8>,
    #[cfg(test)]
    pub handshake_secret: Vec<u8>,
}

/// Runs the key schedule from the (EC)DHE shared secret up to the handshake traffic secrets.
/// `hello_hash` is Transcript-Hash(ClientHello..ServerHello). PSK is not used (all-zero IKM).
pub(crate) fn handshake_secrets(
    hash: HashAlg,
    shared: &[u8],
    hello_hash: &[u8],
) -> HandshakeSecrets {
    let zeros = vec![0u8; hash.output_len()];
    let empty_hash = hash.hash(&[]);
    let early = crypto::hkdf_extract(hash, &zeros, &zeros);
    let derived = derive_secret(hash, &early, "derived", &empty_hash);
    let hs = crypto::hkdf_extract(hash, &derived, shared);
    let client_hs = derive_secret(hash, &hs, "c hs traffic", hello_hash);
    let server_hs = derive_secret(hash, &hs, "s hs traffic", hello_hash);
    let derived2 = derive_secret(hash, &hs, "derived", &empty_hash);
    let master = crypto::hkdf_extract(hash, &derived2, &zeros);
    HandshakeSecrets {
        client_hs,
        server_hs,
        master,
        #[cfg(test)]
        handshake_secret: hs,
    }
}

/// Application traffic secrets (client, server) from Transcript-Hash(ClientHello..server Finished).
pub(crate) fn application_secrets(hash: HashAlg, master: &[u8], th: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (
        derive_secret(hash, master, "c ap traffic", th),
        derive_secret(hash, master, "s ap traffic", th),
    )
}
