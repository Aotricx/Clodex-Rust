//! TLS 1.3 record protection (RFC 8446 section 5).

use super::keyschedule::{CipherSuite, traffic_key_iv};
use crate::crypto::Aead;

pub(crate) const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const CT_ALERT: u8 = 21;
pub(crate) const CT_HANDSHAKE: u8 = 22;
pub(crate) const CT_APPLICATION_DATA: u8 = 23;

/// Maximum plaintext fragment (2^14).
pub(crate) const MAX_PLAINTEXT: usize = 1 << 14;
/// Maximum TLSCiphertext.length (2^14 + 256).
pub(crate) const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
pub(crate) const HEADER_LEN: usize = 5;
const TAG_LEN: usize = 16;

/// One direction's AEAD state.
pub(crate) struct RecordCipher {
    aead: Box<dyn Aead + Send + Sync>,
    iv: [u8; 12],
    seq: u64,
}

/// Failure to open a protected record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// AEAD authentication failed (bad_record_mac).
    BadMac,
    /// Inner plaintext over 2^14 bytes (record_overflow).
    Overflow,
    /// No non-zero content type byte (unexpected_message).
    NoContentType,
    /// The 64-bit sequence number would wrap.
    SequenceExhausted,
}

impl RecordCipher {
    pub fn new(suite: CipherSuite, secret: &[u8]) -> Self {
        let (key, iv) = traffic_key_iv(suite, secret);
        RecordCipher {
            aead: suite.aead(&key),
            iv,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        n
    }

    /// Protects one fragment (at most 2^14 bytes) and returns the complete record.
    pub fn seal(&mut self, content_type: u8, fragment: &[u8]) -> Result<Vec<u8>, OpenError> {
        debug_assert!(fragment.len() <= MAX_PLAINTEXT);
        if self.seq == u64::MAX {
            return Err(OpenError::SequenceExhausted);
        }
        let mut inner = Vec::with_capacity(fragment.len() + 1);
        inner.extend_from_slice(fragment);
        inner.push(content_type);
        let len = inner.len() + TAG_LEN;
        let header = [CT_APPLICATION_DATA, 0x03, 0x03, (len >> 8) as u8, len as u8];
        let ct = self.aead.seal(&self.nonce(), &header, &inner);
        debug_assert_eq!(ct.len(), len);
        self.seq += 1;
        let mut rec = Vec::with_capacity(HEADER_LEN + ct.len());
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&ct);
        Ok(rec)
    }

    /// Removes protection from a record (`header` is the 5-byte record header) and returns
    /// (inner content type, content).
    pub fn open(&mut self, header: &[u8], body: &[u8]) -> Result<(u8, Vec<u8>), OpenError> {
        if self.seq == u64::MAX {
            return Err(OpenError::SequenceExhausted);
        }
        if body.len() < TAG_LEN {
            return Err(OpenError::BadMac);
        }
        let mut pt = self
            .aead
            .open(&self.nonce(), header, body)
            .ok_or(OpenError::BadMac)?;
        self.seq += 1;
        let Some(pos) = pt.iter().rposition(|&b| b != 0) else {
            return Err(OpenError::NoContentType);
        };
        let ct = pt[pos];
        pt.truncate(pos);
        if pt.len() > MAX_PLAINTEXT {
            return Err(OpenError::Overflow);
        }
        Ok((ct, pt))
    }
}

/// Builds an unprotected record.
pub(crate) fn plaintext_record(content_type: u8, legacy_version: u16, fragment: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(HEADER_LEN + fragment.len());
    rec.push(content_type);
    rec.extend_from_slice(&legacy_version.to_be_bytes());
    rec.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    rec.extend_from_slice(fragment);
    rec
}
