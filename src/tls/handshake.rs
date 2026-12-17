//! TLS 1.3 handshake message encoding and decoding (RFC 8446 section 4).

use super::codec::{Reader, put_u16, put_u24, put_vec8, put_vec16};
use super::x509::SignatureKind;
use crate::crypto::{Curve, HashAlg};

pub(crate) const HT_CLIENT_HELLO: u8 = 1;
pub(crate) const HT_SERVER_HELLO: u8 = 2;
pub(crate) const HT_NEW_SESSION_TICKET: u8 = 4;
pub(crate) const HT_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HT_CERTIFICATE: u8 = 11;
pub(crate) const HT_CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const HT_CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const HT_FINISHED: u8 = 20;
pub(crate) const HT_KEY_UPDATE: u8 = 24;
pub(crate) const HT_MESSAGE_HASH: u8 = 254;

pub(crate) const EXT_SERVER_NAME: u16 = 0;
pub(crate) const EXT_MAX_FRAGMENT_LENGTH: u16 = 1;
pub(crate) const EXT_SUPPORTED_GROUPS: u16 = 10;
pub(crate) const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub(crate) const EXT_ALPN: u16 = 16;
pub(crate) const EXT_RECORD_SIZE_LIMIT: u16 = 28;
pub(crate) const EXT_EARLY_DATA: u16 = 42;
pub(crate) const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub(crate) const EXT_COOKIE: u16 = 44;
pub(crate) const EXT_KEY_SHARE: u16 = 51;

pub(crate) const GROUP_SECP256R1: u16 = 0x0017;
pub(crate) const GROUP_X25519: u16 = 0x001d;

pub(crate) const TLS13: u16 = 0x0304;
pub(crate) const TLS12: u16 = 0x0303;

/// SHA-256("HelloRetryRequest"), the ServerHello.random of a HelloRetryRequest.
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Signature schemes we accept in CertificateVerify, in preference order.
pub(crate) const CV_SCHEMES: [u16; 5] = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806];
/// Additional schemes we accept in certificates only (rsa_pkcs1_sha256/384/512).
pub(crate) const CERT_ONLY_SCHEMES: [u16; 3] = [0x0401, 0x0501, 0x0601];

/// Groups we support, in preference order.
pub(crate) const SUPPORTED_GROUPS: [u16; 2] = [GROUP_X25519, GROUP_SECP256R1];

/// How to verify a CertificateVerify signature scheme: (kind, hash, required EC curve).
pub(crate) fn cv_scheme(scheme: u16) -> Option<(SignatureKind, HashAlg, Option<Curve>)> {
    Some(match scheme {
        0x0403 => (SignatureKind::Ecdsa, HashAlg::Sha256, Some(Curve::P256)),
        0x0503 => (SignatureKind::Ecdsa, HashAlg::Sha384, Some(Curve::P384)),
        0x0804 => (SignatureKind::RsaPss, HashAlg::Sha256, None),
        0x0805 => (SignatureKind::RsaPss, HashAlg::Sha384, None),
        0x0806 => (SignatureKind::RsaPss, HashAlg::Sha512, None),
        _ => return None,
    })
}

/// Wraps a handshake body in its 4-byte header.
pub(crate) fn message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    put_u24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn put_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    put_u16(out, ext_type);
    put_vec16(out, body);
}

/// Inputs for a ClientHello.
pub(crate) struct ClientHelloSpec<'a> {
    pub random: &'a [u8; 32],
    pub session_id: &'a [u8],
    pub sni: Option<&'a str>,
    pub alpn: &'a [Vec<u8>],
    /// (group, key_exchange) pairs to send in key_share.
    pub key_shares: &'a [(u16, Vec<u8>)],
    pub cookie: Option<&'a [u8]>,
}

/// Encodes a complete ClientHello message (with header).
pub(crate) fn client_hello(spec: &ClientHelloSpec<'_>) -> Option<Vec<u8>> {
    let mut b = Vec::with_capacity(512);
    put_u16(&mut b, TLS12); // legacy_version
    b.extend_from_slice(spec.random);
    put_vec8(&mut b, spec.session_id);
    let mut suites = Vec::new();
    for s in super::keyschedule::CipherSuite::ALL {
        put_u16(&mut suites, s.id());
    }
    put_vec16(&mut b, &suites);
    put_vec8(&mut b, &[0]); // legacy_compression_methods: null

    let mut exts = Vec::new();
    if let Some(host) = spec.sni {
        let mut list = vec![0u8]; // host_name
        put_vec16(&mut list, host.as_bytes());
        let mut body = Vec::new();
        put_vec16(&mut body, &list);
        put_ext(&mut exts, EXT_SERVER_NAME, &body);
    }
    {
        let mut groups = Vec::new();
        for g in SUPPORTED_GROUPS {
            put_u16(&mut groups, g);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &groups);
        put_ext(&mut exts, EXT_SUPPORTED_GROUPS, &body);
    }
    {
        let mut schemes = Vec::new();
        for s in CV_SCHEMES.iter().chain(&CERT_ONLY_SCHEMES) {
            put_u16(&mut schemes, *s);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &schemes);
        put_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS, &body);
    }
    if !spec.alpn.is_empty() {
        let mut list = Vec::new();
        for p in spec.alpn {
            if p.is_empty() || p.len() > 255 || list.len() + 1 + p.len() > 65533 {
                return None;
            }
            put_vec8(&mut list, p);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &list);
        put_ext(&mut exts, EXT_ALPN, &body);
    }
    put_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]);
    if let Some(cookie) = spec.cookie {
        let mut body = Vec::new();
        if cookie.len() > 65533 {
            return None;
        }
        put_vec16(&mut body, cookie);
        put_ext(&mut exts, EXT_COOKIE, &body);
    }
    {
        let mut shares = Vec::new();
        for (group, key) in spec.key_shares {
            put_u16(&mut shares, *group);
            put_vec16(&mut shares, key);
        }
        let mut body = Vec::new();
        put_vec16(&mut body, &shares);
        put_ext(&mut exts, EXT_KEY_SHARE, &body);
    }
    u16::try_from(exts.len()).ok()?;
    put_vec16(&mut b, &exts);
    Some(message(HT_CLIENT_HELLO, &b))
}

/// Fields of a ClientHello we need to remember (parsed from whatever we actually sent).
#[derive(Debug, Default)]
pub(crate) struct SentHello {
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub extensions: Vec<u16>,
}

/// Parses our own ClientHello back (used to know exactly what was offered).
pub(crate) fn parse_client_hello(msg: &[u8]) -> Option<SentHello> {
    let mut r = Reader::new(msg.get(4..)?);
    r.u16()?;
    r.take(32)?;
    let session_id = r.vec8()?.to_vec();
    let mut sr = Reader::new(r.vec16()?);
    let mut suites = Vec::new();
    while !sr.is_empty() {
        suites.push(sr.u16()?);
    }
    r.vec8()?;
    let mut er = Reader::new(r.vec16()?);
    let mut extensions = Vec::new();
    while !er.is_empty() {
        extensions.push(er.u16()?);
        er.vec16()?;
    }
    Some(SentHello {
        session_id,
        suites,
        extensions,
    })
}

/// A decoded ServerHello or HelloRetryRequest.
#[derive(Debug)]
pub(crate) struct ServerHello<'a> {
    pub legacy_version: u16,
    pub random: &'a [u8],
    pub session_id: &'a [u8],
    pub cipher_suite: u16,
    pub compression: u8,
    pub extensions: Vec<(u16, &'a [u8])>,
}

impl ServerHello<'_> {
    pub fn is_hrr(&self) -> bool {
        self.random == HRR_RANDOM
    }

    pub fn ext(&self, t: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(ty, _)| *ty == t)
            .map(|(_, b)| *b)
    }
}

/// Parses an extension block; `None` on malformed input or duplicates.
pub(crate) fn parse_extensions(block: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut r = Reader::new(block);
    let mut out: Vec<(u16, &[u8])> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while !r.is_empty() {
        let t = r.u16()?;
        let body = r.vec16()?;
        if !seen.insert(t) {
            return None;
        }
        out.push((t, body));
    }
    Some(out)
}

/// Parses a ServerHello body (without the 4-byte header).
pub(crate) fn parse_server_hello(body: &[u8]) -> Option<ServerHello<'_>> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let random = r.take(32)?;
    let session_id = r.vec8()?;
    let cipher_suite = r.u16()?;
    let compression = r.u8()?;
    let extensions = if r.is_empty() {
        Vec::new()
    } else {
        parse_extensions(r.vec16()?)?
    };
    if !r.is_empty() {
        return None;
    }
    Some(ServerHello {
        legacy_version,
        random,
        session_id,
        cipher_suite,
        compression,
        extensions,
    })
}

/// The content signed by a server CertificateVerify.
pub(crate) fn server_cv_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut m = vec![0x20u8; 64];
    m.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    m.push(0);
    m.extend_from_slice(transcript_hash);
    m
}

/// The synthetic message_hash message replacing ClientHello1 after a HelloRetryRequest.
pub(crate) fn message_hash(hash_of_ch1: &[u8]) -> Vec<u8> {
    message(HT_MESSAGE_HASH, hash_of_ch1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hrr_random_is_sha256_of_label() {
        assert_eq!(crate::crypto::sha256(b"HelloRetryRequest"), HRR_RANDOM);
    }

    #[test]
    fn client_hello_roundtrip() {
        let random = [7u8; 32];
        let alpn = vec![b"http/1.1".to_vec()];
        let shares = vec![(GROUP_X25519, vec![9u8; 32])];
        let ch = client_hello(&ClientHelloSpec {
            random: &random,
            session_id: &[1; 32],
            sni: Some("example.com"),
            alpn: &alpn,
            key_shares: &shares,
            cookie: Some(b"c"),
        })
        .unwrap();
        assert_eq!(ch[0], HT_CLIENT_HELLO);
        let sent = parse_client_hello(&ch).unwrap();
        assert_eq!(sent.session_id, vec![1; 32]);
        assert_eq!(sent.suites, vec![0x1301, 0x1302, 0x1303]);
        assert_eq!(
            sent.extensions,
            vec![
                EXT_SERVER_NAME,
                EXT_SUPPORTED_GROUPS,
                EXT_SIGNATURE_ALGORITHMS,
                EXT_ALPN,
                EXT_SUPPORTED_VERSIONS,
                EXT_COOKIE,
                EXT_KEY_SHARE
            ]
        );
    }

    #[test]
    fn rejects_duplicate_extensions() {
        assert!(parse_extensions(&[0, 1, 0, 0, 0, 1, 0, 0]).is_none());
        assert!(parse_extensions(&[0, 1, 0, 0, 0, 2, 0, 0]).is_some());
        assert!(parse_extensions(&[0, 1, 0, 5]).is_none());
    }
}
