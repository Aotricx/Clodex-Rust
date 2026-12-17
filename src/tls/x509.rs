//! X.509 v3 certificate parsing (RFC 5280) and server hostname matching (RFC 6125).

use super::der::{self, Der, DerError, context_cons, context_prim};
use crate::crypto::{self, Curve, HashAlg};
use std::fmt;
use std::net::IpAddr;

// Object identifiers (DER contents bytes).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

const OID_EXT_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EXT_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_EXT_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EXT_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_EXT_AUTHORITY_INFO_ACCESS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

/// keyUsage bits (RFC 5280 4.2.1.3), as a mask over bit numbers.
pub const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
pub const KU_KEY_CERT_SIGN: u16 = 1 << 5;

/// A certificate parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x509: {}", self.0)
    }
}

impl std::error::Error for ParseError {}

impl From<DerError> for ParseError {
    fn from(e: DerError) -> Self {
        ParseError(format!("malformed certificate: {}", e.0))
    }
}

fn perr(msg: impl Into<String>) -> ParseError {
    ParseError(msg.into())
}

/// A subject public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA modulus and public exponent, big-endian without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// An uncompressed SEC 1 point on a supported curve.
    Ec { curve: Curve, point: Vec<u8> },
    /// A key algorithm this implementation cannot use (dotted OID).
    Unsupported(String),
}

impl PublicKey {
    /// RSA modulus size in bits (0 for non-RSA keys).
    pub fn rsa_bits(&self) -> usize {
        match self {
            PublicKey::Rsa { n, .. } => match n.first() {
                Some(&b) => n.len() * 8 - b.leading_zeros() as usize,
                None => 0,
            },
            _ => 0,
        }
    }
}

/// How a signature is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureKind {
    RsaPkcs1,
    RsaPss,
    Ecdsa,
}

/// A certificate signature algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Known { kind: SignatureKind, hash: HashAlg },
    Unsupported(String),
}

/// Verifies `sig` over `msg` with `key` using the given algorithm. Returns false for any
/// mismatch between key type and algorithm.
pub fn verify_signature(
    kind: SignatureKind,
    hash: HashAlg,
    key: &PublicKey,
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let digest = hash.hash(msg);
    match (kind, key) {
        (SignatureKind::RsaPkcs1, PublicKey::Rsa { n, e }) => {
            crypto::rsa_verify_pkcs1v15(n, e, hash, &digest, sig)
        }
        (SignatureKind::RsaPss, PublicKey::Rsa { n, e }) => {
            crypto::rsa_verify_pss(n, e, hash, &digest, sig)
        }
        (SignatureKind::Ecdsa, PublicKey::Ec { curve, point }) => {
            crypto::ecdsa_verify(*curve, point, &digest, sig)
        }
        _ => false,
    }
}

/// A parsed X.509 certificate.
#[derive(Clone, Debug)]
pub struct Certificate {
    raw: Vec<u8>,
    tbs: std::ops::Range<usize>,
    spki: std::ops::Range<usize>,
    pub version: u8,
    pub serial: Vec<u8>,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
    /// DER encoding of the issuer Name.
    pub raw_issuer: Vec<u8>,
    /// DER encoding of the subject Name.
    pub raw_subject: Vec<u8>,
    /// Validity window, seconds since the Unix epoch (inclusive).
    pub not_before: i64,
    pub not_after: i64,
    pub public_key: PublicKey,
    pub subject_common_name: Option<String>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    /// `Some((is_ca, path_len))` when basicConstraints is present.
    pub basic_constraints: Option<(bool, Option<u32>)>,
    /// keyUsage bit mask (see `KU_*`) when present.
    pub key_usage: Option<u16>,
    /// extKeyUsage when present: (has serverAuth, has anyExtendedKeyUsage).
    pub ext_key_usage: Option<(bool, bool)>,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<Vec<u8>>,
    pub name_constraints: Option<NameConstraints>,
    /// Critical extensions this implementation does not understand (dotted OIDs).
    pub unhandled_critical: Vec<String>,
}

/// Permitted/excluded subtrees for dNSName and iPAddress (RFC 5280 4.2.1.10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameConstraints {
    pub permitted_dns: Vec<String>,
    pub excluded_dns: Vec<String>,
    pub permitted_ip: Vec<(Vec<u8>, Vec<u8>)>,
    pub excluded_ip: Vec<(Vec<u8>, Vec<u8>)>,
    /// True if a constraint of another name form was present (we cannot enforce those).
    pub has_unsupported_forms: bool,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for Certificate {}

impl Certificate {
    /// Parses one DER-encoded certificate.
    pub fn from_der(der: &[u8]) -> Result<Certificate, ParseError> {
        let mut outer = Der::new(der);
        let cert_tlv = outer.expect_tlv(der::TAG_SEQUENCE)?;
        outer.finish()?;
        let mut cert = Der::new(cert_tlv.contents);
        let tbs_tlv = cert.expect_tlv(der::TAG_SEQUENCE)?;
        let outer_alg = cert.expect_tlv(der::TAG_SEQUENCE)?.raw;
        let signature = cert.bit_string_bytes()?.to_vec();
        cert.finish()?;

        let tbs_start = tbs_tlv.raw.as_ptr() as usize - der.as_ptr() as usize;
        let tbs = tbs_start..tbs_start + tbs_tlv.raw.len();

        let mut t = Der::new(tbs_tlv.contents);
        let version = match t.optional(context_cons(0))? {
            Some(v) => {
                let mut v = Der::new(v);
                let n = v.small_uint()?;
                v.finish()?;
                if n > 2 {
                    return Err(perr("unsupported certificate version"));
                }
                n as u8 + 1
            }
            None => 1,
        };
        let serial = {
            // Serial numbers are positive, but tolerate (and keep) any INTEGER encoding.
            let c = t.expect(der::TAG_INTEGER)?;
            if c.is_empty() {
                return Err(perr("empty serial number"));
            }
            c.to_vec()
        };
        let inner_alg = t.expect_tlv(der::TAG_SEQUENCE)?.raw;
        if inner_alg != outer_alg {
            return Err(perr("signature algorithm mismatch"));
        }
        let issuer = t.expect_tlv(der::TAG_SEQUENCE)?;
        let mut validity = t.sequence()?;
        let nb = validity.read()?;
        let not_before = der::parse_time(nb.tag, nb.contents)?;
        let na = validity.read()?;
        let not_after = der::parse_time(na.tag, na.contents)?;
        validity.finish()?;
        let subject = t.expect_tlv(der::TAG_SEQUENCE)?;
        let spki_tlv = t.expect_tlv(der::TAG_SEQUENCE)?;
        let spki_start = spki_tlv.raw.as_ptr() as usize - der.as_ptr() as usize;
        let spki = spki_start..spki_start + spki_tlv.raw.len();
        let public_key = parse_spki(spki_tlv.contents)?;
        // issuerUniqueID / subjectUniqueID (v2/v3 only)
        t.optional(context_prim(1))?;
        t.optional(context_prim(2))?;

        let mut c = Certificate {
            raw: der.to_vec(),
            tbs,
            spki,
            version,
            serial,
            signature_algorithm: parse_signature_algorithm(&mut Der::new(outer_alg))?,
            signature,
            raw_issuer: issuer.raw.to_vec(),
            raw_subject: subject.raw.to_vec(),
            not_before,
            not_after,
            public_key,
            subject_common_name: common_name(subject.contents)?,
            dns_names: Vec::new(),
            ip_addresses: Vec::new(),
            basic_constraints: None,
            key_usage: None,
            ext_key_usage: None,
            subject_key_id: None,
            authority_key_id: None,
            name_constraints: None,
            unhandled_critical: Vec::new(),
        };
        if let Some(exts) = t.optional(context_cons(3))? {
            if version != 3 {
                return Err(perr("extensions in non-v3 certificate"));
            }
            let mut wrapper = Der::new(exts);
            let mut list = wrapper.sequence()?;
            wrapper.finish()?;
            let mut seen = std::collections::HashSet::new();
            while !list.is_empty() {
                let mut ext = list.sequence()?;
                let oid = ext.expect(der::TAG_OID)?;
                let critical = if ext.peek_tag() == Some(der::TAG_BOOLEAN) {
                    ext.boolean()?
                } else {
                    false
                };
                let value = ext.expect(der::TAG_OCTET_STRING)?;
                ext.finish()?;
                if !seen.insert(oid) {
                    return Err(perr("duplicate extension"));
                }
                c.parse_extension(oid, critical, value)?;
            }
        }
        t.finish()?;
        Ok(c)
    }

    /// The DER encoding.
    pub fn der(&self) -> &[u8] {
        &self.raw
    }

    /// The signed TBSCertificate bytes.
    pub fn tbs_der(&self) -> &[u8] {
        &self.raw[self.tbs.clone()]
    }

    /// The DER SubjectPublicKeyInfo (Go `RawSubjectPublicKeyInfo`).
    pub fn raw_subject_public_key_info(&self) -> &[u8] {
        &self.raw[self.spki.clone()]
    }

    /// Whether this certificate may act as a CA.
    pub fn is_ca(&self) -> bool {
        matches!(self.basic_constraints, Some((true, _)))
    }

    /// Checks that `issuer` signed this certificate.
    pub fn check_signature_from(&self, issuer: &Certificate) -> Result<(), String> {
        match &self.signature_algorithm {
            SignatureAlgorithm::Known { kind, hash } => {
                if *hash == HashAlg::Sha1 {
                    return Err(
                        "insecure algorithm SHA1-RSA/ECDSA-SHA1 (certificate signed with SHA-1)"
                            .into(),
                    );
                }
                if let PublicKey::Rsa { .. } = issuer.public_key
                    && issuer.public_key.rsa_bits() < 1024
                {
                    return Err("issuer RSA key is too small".into());
                }
                if verify_signature(
                    *kind,
                    *hash,
                    &issuer.public_key,
                    self.tbs_der(),
                    &self.signature,
                ) {
                    Ok(())
                } else {
                    Err(
                        "crypto/rsa or ecdsa: verification error (bad certificate signature)"
                            .into(),
                    )
                }
            }
            SignatureAlgorithm::Unsupported(oid) => {
                Err(format!("unsupported certificate signature algorithm {oid}"))
            }
        }
    }

    fn parse_extension(
        &mut self,
        oid: &[u8],
        critical: bool,
        value: &[u8],
    ) -> Result<(), ParseError> {
        let mut d = Der::new(value);
        match oid {
            OID_EXT_SUBJECT_ALT_NAME => {
                let mut names = d.sequence()?;
                d.finish()?;
                while !names.is_empty() {
                    let gn = names.read()?;
                    match gn.tag {
                        t if t == context_prim(2) => {
                            let s = std::str::from_utf8(gn.contents)
                                .ok()
                                .filter(|s| s.is_ascii() && s.len() <= 254)
                                .ok_or_else(|| perr("SAN dNSName is malformed"))?;
                            self.dns_names.push(s.to_string());
                        }
                        t if t == context_prim(7) => match gn.contents.len() {
                            4 => {
                                let b: [u8; 4] = gn.contents.try_into().unwrap_or_default();
                                self.ip_addresses.push(IpAddr::from(b));
                            }
                            16 => {
                                let b: [u8; 16] = gn.contents.try_into().unwrap_or_default();
                                self.ip_addresses.push(IpAddr::from(b));
                            }
                            _ => return Err(perr("SAN iPAddress has invalid length")),
                        },
                        _ => {}
                    }
                }
            }
            OID_EXT_BASIC_CONSTRAINTS => {
                let mut s = d.sequence()?;
                d.finish()?;
                let is_ca = if s.peek_tag() == Some(der::TAG_BOOLEAN) {
                    s.boolean()?
                } else {
                    false
                };
                let path_len = if s.peek_tag() == Some(der::TAG_INTEGER) {
                    Some(
                        u32::try_from(s.small_uint()?)
                            .map_err(|_| perr("path length too large"))?,
                    )
                } else {
                    None
                };
                s.finish()?;
                self.basic_constraints = Some((is_ca, path_len));
            }
            OID_EXT_KEY_USAGE => {
                let c = d.expect(der::TAG_BIT_STRING)?;
                d.finish()?;
                let (_, bytes) = der::bit_string_flags(c)?;
                let mut mask = 0u16;
                for bit in 0..16usize {
                    if let Some(&b) = bytes.get(bit / 8)
                        && b & (0x80 >> (bit % 8)) != 0
                    {
                        mask |= 1 << bit;
                    }
                }
                self.key_usage = Some(mask);
            }
            OID_EXT_EXT_KEY_USAGE => {
                let mut s = d.sequence()?;
                d.finish()?;
                let (mut server, mut any) = (false, false);
                while !s.is_empty() {
                    match s.expect(der::TAG_OID)? {
                        OID_EKU_SERVER_AUTH => server = true,
                        OID_EKU_ANY => any = true,
                        _ => {}
                    }
                }
                self.ext_key_usage = Some((server, any));
            }
            // RFC 5280 requires these to be non-critical; Go rejects them otherwise.
            OID_EXT_SUBJECT_KEY_ID | OID_EXT_AUTHORITY_KEY_ID | OID_EXT_AUTHORITY_INFO_ACCESS
                if critical =>
            {
                return Err(perr(match oid {
                    OID_EXT_SUBJECT_KEY_ID => "subject key identifier incorrectly marked critical",
                    OID_EXT_AUTHORITY_KEY_ID => {
                        "authority key identifier incorrectly marked critical"
                    }
                    _ => "authority info access incorrectly marked critical",
                }));
            }
            OID_EXT_SUBJECT_KEY_ID => {
                self.subject_key_id = Some(d.expect(der::TAG_OCTET_STRING)?.to_vec());
                d.finish()?;
            }
            OID_EXT_AUTHORITY_KEY_ID => {
                let mut s = d.sequence()?;
                d.finish()?;
                if let Some(id) = s.optional(context_prim(0))? {
                    self.authority_key_id = Some(id.to_vec());
                }
            }
            OID_EXT_NAME_CONSTRAINTS => {
                let mut s = d.sequence()?;
                d.finish()?;
                let mut nc = NameConstraints::default();
                if let Some(p) = s.optional(context_cons(0))? {
                    parse_subtrees(p, &mut nc, true)?;
                }
                if let Some(e) = s.optional(context_cons(1))? {
                    parse_subtrees(e, &mut nc, false)?;
                }
                s.finish()?;
                self.name_constraints = Some(nc);
            }
            // Unsupported policy extensions must fail closed when critical.
            _ => {
                if critical {
                    self.unhandled_critical.push(der::oid_to_string(oid));
                }
            }
        }
        Ok(())
    }
}

fn parse_subtrees(
    body: &[u8],
    nc: &mut NameConstraints,
    permitted: bool,
) -> Result<(), ParseError> {
    let mut d = Der::new(body);
    while !d.is_empty() {
        let mut subtree = d.sequence()?;
        let base = subtree.read()?;
        // minimum [0] / maximum [1] must be absent/default in the web PKI profile.
        if !subtree.is_empty() {
            nc.has_unsupported_forms = true;
        }
        if base.tag == context_prim(2) {
            let s = std::str::from_utf8(base.contents)
                .map_err(|_| perr("name constraint dNSName is malformed"))?
                .to_ascii_lowercase();
            if !s.is_ascii() || s.len() > 255 {
                return Err(perr("invalid DNS constraint"));
            }
            if permitted {
                nc.permitted_dns.push(s);
            } else {
                nc.excluded_dns.push(s);
            }
        } else if base.tag == context_prim(7) {
            let n = base.contents.len();
            if n != 8 && n != 32 {
                return Err(perr("name constraint iPAddress has invalid length"));
            }
            let (ip, mask) = base.contents.split_at(n / 2);
            let pair = (ip.to_vec(), mask.to_vec());
            if permitted {
                nc.permitted_ip.push(pair);
            } else {
                nc.excluded_ip.push(pair);
            }
        } else {
            nc.has_unsupported_forms = true;
        }
    }
    Ok(())
}

fn parse_hash_oid(oid: &[u8]) -> Option<HashAlg> {
    match oid {
        OID_SHA256 => Some(HashAlg::Sha256),
        OID_SHA384 => Some(HashAlg::Sha384),
        OID_SHA512 => Some(HashAlg::Sha512),
        _ => None,
    }
}

/// Parses an AlgorithmIdentifier used for a certificate signature.
fn parse_signature_algorithm(d: &mut Der<'_>) -> Result<SignatureAlgorithm, ParseError> {
    let tlv = d.expect_tlv(der::TAG_SEQUENCE)?;
    let mut s = Der::new(tlv.contents);
    let oid = s.expect(der::TAG_OID)?;
    let params = if s.is_empty() { None } else { Some(s.read()?) };
    s.finish()?;
    let null_or_absent = params.is_none_or(|p| p.tag == der::TAG_NULL && p.contents.is_empty());
    let known = |kind, hash| SignatureAlgorithm::Known { kind, hash };
    Ok(match oid {
        OID_SHA256_WITH_RSA if null_or_absent => known(SignatureKind::RsaPkcs1, HashAlg::Sha256),
        OID_SHA384_WITH_RSA if null_or_absent => known(SignatureKind::RsaPkcs1, HashAlg::Sha384),
        OID_SHA512_WITH_RSA if null_or_absent => known(SignatureKind::RsaPkcs1, HashAlg::Sha512),
        OID_SHA1_WITH_RSA if null_or_absent => known(SignatureKind::RsaPkcs1, HashAlg::Sha1),
        OID_ECDSA_SHA256 if params.is_none() => known(SignatureKind::Ecdsa, HashAlg::Sha256),
        OID_ECDSA_SHA384 if params.is_none() => known(SignatureKind::Ecdsa, HashAlg::Sha384),
        OID_ECDSA_SHA512 if params.is_none() => known(SignatureKind::Ecdsa, HashAlg::Sha512),
        OID_ECDSA_SHA1 if params.is_none() => known(SignatureKind::Ecdsa, HashAlg::Sha1),
        OID_RSASSA_PSS => match params
            .filter(|p| p.tag == der::TAG_SEQUENCE)
            .and_then(|p| parse_pss_params(p.contents))
        {
            Some(hash) => known(SignatureKind::RsaPss, hash),
            None => {
                SignatureAlgorithm::Unsupported("RSASSA-PSS with unsupported parameters".into())
            }
        },
        _ => SignatureAlgorithm::Unsupported(der::oid_to_string(oid)),
    })
}

/// Accepts RSASSA-PSS-params with SHA-256/384/512, MGF1 with the same hash, salt length equal to
/// the hash length and the default trailer (the profile used by the web PKI and Go).
fn parse_pss_params(body: &[u8]) -> Option<HashAlg> {
    let mut d = Der::new(body);
    let hash_alg = |b: &[u8]| -> Option<HashAlg> {
        let mut a = Der::new(b);
        let mut s = a.sequence().ok()?;
        let h = parse_hash_oid(s.expect(der::TAG_OID).ok()?)?;
        a.finish().ok()?;
        if !s.is_empty() && !s.expect(der::TAG_NULL).ok()?.is_empty() {
            return None;
        }
        s.finish().ok()?;
        Some(h)
    };
    let hash = hash_alg(d.optional(context_cons(0)).ok()??)?;
    let mut mgf_outer = Der::new(d.optional(context_cons(1)).ok()??);
    let mut mgf = mgf_outer.sequence().ok()?;
    if mgf.expect(der::TAG_OID).ok()? != OID_MGF1 {
        return None;
    }
    let mgf_tlv = mgf.expect_tlv(der::TAG_SEQUENCE).ok()?;
    if hash_alg(mgf_tlv.raw)? != hash {
        return None;
    }
    mgf.finish().ok()?;
    mgf_outer.finish().ok()?;
    let mut salt = Der::new(d.optional(context_cons(2)).ok()??);
    if salt.small_uint().ok()? != hash.output_len() as u64 {
        return None;
    }
    salt.finish().ok()?;
    if let Some(t) = d.optional(context_cons(3)).ok()? {
        let mut t = Der::new(t);
        if t.small_uint().ok()? != 1 {
            return None;
        }
        t.finish().ok()?;
    }
    d.finish().ok()?;
    Some(hash)
}

/// Parses SubjectPublicKeyInfo contents.
pub(crate) fn parse_spki(body: &[u8]) -> Result<PublicKey, ParseError> {
    let mut d = Der::new(body);
    let mut alg = d.sequence()?;
    let key_bits = d.bit_string_bytes()?;
    d.finish()?;
    let oid = alg.expect(der::TAG_OID)?;
    match oid {
        OID_RSA_ENCRYPTION => {
            let params = alg.read()?;
            if params.tag != der::TAG_NULL || !params.contents.is_empty() {
                return Err(perr("RSA key missing NULL parameters"));
            }
            alg.finish()?;
            let mut k = Der::new(key_bits);
            let mut seq = k.sequence()?;
            k.finish()?;
            let n = seq.unsigned_integer()?.to_vec();
            let e = seq.unsigned_integer()?.to_vec();
            seq.finish()?;
            if n.is_empty() || e.is_empty() || e.len() > 4 {
                return Err(perr("invalid RSA public key"));
            }
            Ok(PublicKey::Rsa { n, e })
        }
        OID_EC_PUBLIC_KEY => {
            let curve_oid = alg.expect(der::TAG_OID)?;
            alg.finish()?;
            let (curve, coord) = match curve_oid {
                OID_P256 => (Curve::P256, 32),
                OID_P384 => (Curve::P384, 48),
                other => return Ok(PublicKey::Unsupported(der::oid_to_string(other))),
            };
            if key_bits.len() != 1 + 2 * coord || key_bits[0] != 0x04 {
                return Err(perr("invalid elliptic curve public key"));
            }
            Ok(PublicKey::Ec {
                curve,
                point: key_bits.to_vec(),
            })
        }
        other => Ok(PublicKey::Unsupported(der::oid_to_string(other))),
    }
}

/// Extracts the last commonName from a Name (for diagnostics only).
fn common_name(name: &[u8]) -> Result<Option<String>, ParseError> {
    let mut d = Der::new(name);
    let mut cn = None;
    while !d.is_empty() {
        let mut rdn = Der::new(d.expect(der::TAG_SET)?);
        while !rdn.is_empty() {
            let mut atv = rdn.sequence()?;
            let oid = atv.expect(der::TAG_OID)?;
            let v = atv.read()?;
            if oid == OID_COMMON_NAME {
                cn = decode_directory_string(v.tag, v.contents);
            }
        }
    }
    Ok(cn)
}

fn decode_directory_string(tag: u8, c: &[u8]) -> Option<String> {
    match tag {
        der::TAG_UTF8_STRING | der::TAG_PRINTABLE_STRING | der::TAG_IA5_STRING => {
            String::from_utf8(c.to_vec()).ok()
        }
        der::TAG_T61_STRING => Some(c.iter().map(|&b| char::from(b)).collect()),
        der::TAG_BMP_STRING if c.len().is_multiple_of(2) => {
            let units: Vec<u16> = c
                .chunks(2)
                .map(|p| u16::from_be_bytes([p[0], p[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }
        der::TAG_UNIVERSAL_STRING if c.len().is_multiple_of(4) => c
            .chunks(4)
            .map(|p| char::from_u32(u32::from_be_bytes([p[0], p[1], p[2], p[3]])))
            .collect(),
        _ => None,
    }
}

/// Normalizes a host name for comparison: ASCII lowercase, trailing dot removed.
fn normalize_host(h: &str) -> String {
    h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()
}

/// Reports whether a presented DNS identifier `pattern` matches `host` (RFC 6125 section 6.4).
/// A wildcard is only honoured as the entire left-most label and matches exactly one label.
pub fn match_hostname(pattern: &str, host: &str) -> bool {
    let pattern = normalize_host(pattern);
    let host = normalize_host(host);
    if pattern.is_empty() || host.is_empty() || host.contains('*') {
        return false;
    }
    let plabels: Vec<&str> = pattern.split('.').collect();
    let hlabels: Vec<&str> = host.split('.').collect();
    if plabels.len() != hlabels.len() || hlabels.iter().any(|l| l.is_empty()) {
        return false;
    }
    for (i, (p, h)) in plabels.iter().zip(&hlabels).enumerate() {
        if i == 0 && *p == "*" {
            // "*.tld" style patterns are too broad to honour.
            if plabels.len() < 3 {
                return false;
            }
            continue;
        }
        if p.contains('*') || p != h {
            return false;
        }
    }
    true
}

/// Error returned when the leaf certificate does not cover the requested server name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostnameError(pub String);

impl fmt::Display for HostnameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostnameError {}

/// Verifies that `cert` is valid for `host` (an IP literal or DNS name). Only the
/// subjectAltName extension is consulted, as in Go and current browsers.
pub fn verify_hostname(cert: &Certificate, host: &str) -> Result<(), HostnameError> {
    let identity = host.strip_suffix('.').unwrap_or(host);
    let bare = identity
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(identity);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if cert
            .ip_addresses
            .iter()
            .any(|a| canonical_ip(*a) == canonical_ip(ip))
        {
            return Ok(());
        }
        return Err(HostnameError(format!(
            "x509: certificate is valid for {}, not {host}",
            describe_names(cert)
        )));
    }
    if cert.dns_names.iter().any(|p| match_hostname(p, host)) {
        return Ok(());
    }
    if cert.dns_names.is_empty() && cert.ip_addresses.is_empty() {
        return Err(HostnameError(
            "x509: certificate relies on legacy Common Name field, use SANs instead".into(),
        ));
    }
    Err(HostnameError(format!(
        "x509: certificate is valid for {}, not {host}",
        describe_names(cert)
    )))
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn describe_names(cert: &Certificate) -> String {
    let mut names: Vec<String> = cert.dns_names.clone();
    names.extend(cert.ip_addresses.iter().map(IpAddr::to_string));
    if names.is_empty() {
        "no names".into()
    } else {
        names.join(", ")
    }
}

/// Checks a DNS name against a name-constraint subtree (RFC 5280 4.2.1.10): the constraint
/// matches the name itself and any subdomain; a leading dot matches only subdomains.
pub(crate) fn dns_in_subtree(name: &str, constraint: &str) -> bool {
    let name = normalize_host(name);
    let c = normalize_host(constraint);
    if c.is_empty() {
        return true;
    }
    if let Some(stripped) = c.strip_prefix('.') {
        return name.ends_with(&c) && name.len() > stripped.len() + 1;
    }
    name == c || (name.ends_with(&c) && name.as_bytes()[name.len() - c.len() - 1] == b'.')
}

/// Checks an IP address against an (address, mask) constraint.
pub(crate) fn ip_in_subtree(ip: IpAddr, net: &(Vec<u8>, Vec<u8>)) -> bool {
    // Host matching identifies mapped IPv6 addresses with their IPv4 equivalent.
    let ip = if net.0.len() == 4 {
        canonical_ip(ip)
    } else {
        ip
    };
    let bytes: Vec<u8> = match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    };
    bytes.len() == net.0.len()
        && bytes
            .iter()
            .zip(net.0.iter().zip(&net.1))
            .all(|(b, (n, m))| b & m == n & m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_identifiers_and_aia_must_not_be_critical() {
        let pem = include_bytes!("testdata/chatgpt.com.pem");
        let der = &crate::tls::pem::parse_certificates_pem(pem)[0];
        let mut c = Certificate::from_der(der).unwrap();
        let aia = [0x30, 0x00];
        for (oid, value, what) in [
            (
                OID_EXT_SUBJECT_KEY_ID,
                &[4, 1, 7][..],
                "subject key identifier",
            ),
            (
                OID_EXT_AUTHORITY_KEY_ID,
                &[0x30, 3, 0x80, 1, 7],
                "authority key identifier",
            ),
            (
                &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01],
                &aia,
                "authority info access",
            ),
        ] {
            assert!(c.parse_extension(oid, false, value).is_ok(), "{what}");
            let err = c.parse_extension(oid, true, value).unwrap_err().to_string();
            assert_eq!(err, format!("x509: {what} incorrectly marked critical"));
        }
    }

    #[test]
    fn hostname_matching() {
        let ok = [
            ("example.com", "example.com"),
            ("Example.COM", "example.com"),
            ("example.com.", "example.com"),
            ("example.com", "EXAMPLE.com."),
            ("*.example.com", "www.example.com"),
            ("*.example.com", "WWW.Example.Com"),
            ("*.chatgpt.com", "ab.chatgpt.com"),
        ];
        for (p, h) in ok {
            assert!(match_hostname(p, h), "{p} should match {h}");
        }
        let bad = [
            ("*.example.com", "example.com"),
            ("*.example.com", "a.b.example.com"),
            ("www.*.com", "www.example.com"),
            ("w*.example.com", "www.example.com"),
            ("*.com", "example.com"),
            ("*", "localhost"),
            ("example.com", "www.example.com"),
            ("example.com", "example.org"),
            ("*.example.com", "*.example.com"),
            ("", "example.com"),
            ("example.com", ""),
            ("a..com", "a..com"),
        ];
        for (p, h) in bad {
            assert!(!match_hostname(p, h), "{p} should not match {h}");
        }
    }

    #[test]
    fn subtree_matching() {
        assert!(dns_in_subtree("example.com", "example.com"));
        assert!(dns_in_subtree("www.example.com", "example.com"));
        assert!(!dns_in_subtree("wwwexample.com", "example.com"));
        assert!(dns_in_subtree("www.example.com", ".example.com"));
        assert!(!dns_in_subtree("example.com", ".example.com"));
        assert!(dns_in_subtree("anything.org", ""));
        let net = (vec![10, 0, 0, 0], vec![255, 0, 0, 0]);
        assert!(ip_in_subtree("10.1.2.3".parse().unwrap(), &net));
        assert!(!ip_in_subtree("11.1.2.3".parse().unwrap(), &net));
        assert!(!ip_in_subtree("::1".parse().unwrap(), &net));
    }

    #[test]
    fn pss_requires_complete_nested_identifiers() {
        fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
            [&[tag, bytes.len() as u8][..], bytes].concat()
        }
        let hash = tlv(48, &[tlv(6, OID_SHA256), tlv(5, &[])].concat());
        let mgf = tlv(48, &[tlv(6, OID_MGF1), hash.clone()].concat());
        let known = |tag, extra: &[u8]| {
            let params = [
                tlv(160, &hash),
                tlv(161, &mgf),
                tlv(162, &[&[2, 1, 32][..], extra].concat()),
            ]
            .concat();
            let alg = tlv(48, &[tlv(6, OID_RSASSA_PSS), tlv(tag, &params)].concat());
            matches!(
                parse_signature_algorithm(&mut Der::new(&alg)),
                Ok(SignatureAlgorithm::Known {
                    kind: SignatureKind::RsaPss,
                    hash: HashAlg::Sha256
                })
            )
        };
        assert!(known(48, &[]));
        assert!(!known(4, &[]));
        assert!(!known(48, &[5, 0]));
    }

    #[test]
    fn critical_policy_extensions_are_not_silently_ignored() {
        let der =
            crate::tls::pem::parse_certificates_pem(include_bytes!("testdata/chatgpt.com.pem"));
        let mut leaf = Certificate::from_der(&der[0]).unwrap();
        for last in [32, 36, 54] {
            leaf.parse_extension(&[85, 29, last], true, &[48, 0])
                .unwrap();
            assert!(leaf.unhandled_critical.contains(&format!("2.5.29.{last}")));
        }
    }
}
