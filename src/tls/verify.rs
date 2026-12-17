//! In-house certificate path building and validation (RFC 5280 section 6, web PKI profile),
//! used on Linux/other Unix, for explicitly configured roots, and for `SSL_CERT_FILE` extras.

use super::x509::{self, Certificate, KU_KEY_CERT_SIGN};
use std::collections::HashMap;

/// Maximum certificates in a path (leaf + intermediates + root).
const MAX_PATH_LEN: usize = 10;
/// Upper bound on signature checks while searching, to bound work on hostile chains.
const MAX_SIGNATURE_CHECKS: usize = 100;

/// A set of trust anchors.
#[derive(Clone, Debug, Default)]
pub struct RootStore {
    certs: Vec<Certificate>,
    by_subject: HashMap<Vec<u8>, Vec<usize>>,
}

impl RootStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.certs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// Adds a DER certificate. Duplicates are ignored.
    pub fn add_der(&mut self, der: &[u8]) -> Result<(), x509::ParseError> {
        let cert = Certificate::from_der(der)?;
        self.add(cert);
        Ok(())
    }

    /// Adds a parsed certificate. Duplicates are ignored.
    pub fn add(&mut self, cert: Certificate) {
        if let Some(idx) = self.by_subject.get(&cert.raw_subject)
            && idx.iter().any(|&i| self.certs[i] == cert)
        {
            return;
        }
        self.by_subject
            .entry(cert.raw_subject.clone())
            .or_default()
            .push(self.certs.len());
        self.certs.push(cert);
    }

    /// Adds every parseable CERTIFICATE block in `pem`; returns how many were added.
    pub fn add_pem(&mut self, pem: &[u8]) -> usize {
        let before = self.certs.len();
        for der in super::pem::parse_certificates_pem(pem) {
            // Bundles sometimes carry certificates we cannot parse; skip them like Go does.
            let _ = self.add_der(&der);
        }
        self.certs.len() - before
    }

    fn by_subject(&self, subject: &[u8]) -> impl Iterator<Item = &Certificate> {
        self.by_subject
            .get(subject)
            .into_iter()
            .flatten()
            .map(|&i| &self.certs[i])
    }

    pub fn contains(&self, cert: &Certificate) -> bool {
        self.by_subject(&cert.raw_subject).any(|c| c == cert)
    }
}

/// Why a chain was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The leaf does not match the server name.
    Hostname(String),
    /// A certificate is outside its validity window.
    Expired(String),
    /// No path to a trusted root.
    UnknownAuthority(String),
    /// Some other constraint failed (signature, EKU, CA flag, ...).
    Invalid(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Hostname(m)
            | VerifyError::Expired(m)
            | VerifyError::UnknownAuthority(m)
            | VerifyError::Invalid(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verifies `chain` (leaf first, then intermediates in any order) for `host` at Unix time
/// `now` against `roots`. On success returns the validated path, leaf first, root last.
pub fn verify_chain(
    chain: &[Certificate],
    roots: &RootStore,
    host: &str,
    now: i64,
) -> Result<Vec<Certificate>, VerifyError> {
    verify_chain_with(chain, roots, host, now, &DISTRUSTED_SPKI_SHA256)
}

/// SHA-256 hashes of SubjectPublicKeyInfos that Go's `Verify` never accepts in a chain
/// (crypto/x509 `distrustedSPKIHashes`).
const DISTRUSTED_SPKI_SHA256: [&str; 8] = [
    "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
    "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
    "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
    "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
    "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
    "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
    "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
    "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
];

pub(super) fn verify_chain_with(
    chain: &[Certificate],
    roots: &RootStore,
    host: &str,
    now: i64,
    distrusted: &[&str],
) -> Result<Vec<Certificate>, VerifyError> {
    let leaf = chain
        .first()
        .ok_or_else(|| VerifyError::Invalid("tls: server sent no certificates".into()))?;
    // Go's order: critical extensions and validity (isValid), then the hostname.
    if let Some(oid) = leaf.unhandled_critical.first() {
        return Err(VerifyError::Invalid(format!(
            "x509: unhandled critical extension {oid}"
        )));
    }
    check_validity(leaf, now)?;
    x509::verify_hostname(leaf, host).map_err(|e| VerifyError::Hostname(e.0))?;
    check_leaf_usage(leaf)?;

    let mut search = Search {
        host,
        intermediates: &chain[1..],
        roots,
        now,
        distrusted,
        checks: 0,
        last_err: None,
    };
    let mut path = vec![leaf];
    if search.extend(&mut path) {
        return Ok(path.into_iter().cloned().collect());
    }
    Err(search.last_err.unwrap_or_else(|| {
        VerifyError::UnknownAuthority("x509: certificate signed by unknown authority".to_string())
    }))
}

struct Search<'a> {
    host: &'a str,
    intermediates: &'a [Certificate],
    roots: &'a RootStore,
    now: i64,
    distrusted: &'a [&'a str],
    checks: usize,
    last_err: Option<VerifyError>,
}

impl<'a> Search<'a> {
    /// Depth-first search for an issuer of the last certificate in `path`, ending at a root.
    fn extend(&mut self, path: &mut Vec<&'a Certificate>) -> bool {
        let child = *path.last().expect("path is never empty");
        // A presented certificate that is itself a trust anchor ends the path.
        if path.len() > 1 && self.roots.contains(child) {
            return self.check_path(path).is_ok();
        }
        if path.len() >= MAX_PATH_LEN {
            return false;
        }
        let roots = self.roots.by_subject(&child.raw_issuer).map(|c| (c, true));
        let inters = self
            .intermediates
            .iter()
            .filter(|c| c.raw_subject == child.raw_issuer)
            .map(|c| (c, false));
        let mut candidates: Vec<(&'a Certificate, bool)> = roots.chain(inters).collect();
        // Like Go's findPotentialParents: matching key IDs first, then candidates where only
        // one side has a key ID, then mismatches (still tried), each group roots first.
        candidates.sort_by_key(|(cand, is_root)| {
            let akid = child.authority_key_id.as_deref().unwrap_or_default();
            let skid = cand.subject_key_id.as_deref().unwrap_or_default();
            let rank = if akid == skid {
                0
            } else if akid.is_empty() || skid.is_empty() {
                1
            } else {
                2
            };
            (!is_root, rank)
        });
        for (cand, is_root) in candidates {
            if path.contains(&cand) {
                continue;
            }
            if self.checks >= MAX_SIGNATURE_CHECKS {
                return false;
            }
            self.checks += 1;
            if let Err(e) = child.check_signature_from(cand) {
                self.last_err = Some(VerifyError::Invalid(format!("x509: {e}")));
                continue;
            }
            path.push(cand);
            if is_root {
                match self.check_path(path) {
                    Ok(()) => return true,
                    Err(e) => self.last_err = Some(e),
                }
            } else if self.extend(path) {
                return true;
            }
            path.pop();
        }
        false
    }

    /// Validates CA constraints along a complete path (leaf first, anchor last).
    fn check_path(&self, path: &[&Certificate]) -> Result<(), VerifyError> {
        let mut budget = 250_000usize;
        for (i, ca) in path.iter().enumerate().skip(1) {
            let is_anchor = i == path.len() - 1;
            check_validity(ca, self.now)?;
            if let Some(oid) = ca.unhandled_critical.first() {
                return Err(VerifyError::Invalid(format!(
                    "x509: unhandled critical extension {oid}"
                )));
            }
            // Legacy v1 trust anchors carry no basicConstraints; accept them only as anchors.
            let v1_anchor = is_anchor && ca.version == 1 && ca.basic_constraints.is_none();
            if !ca.is_ca() && !v1_anchor {
                return Err(VerifyError::Invalid(
                    "x509: a certificate in the chain is not authorized to sign other certificates"
                        .into(),
                ));
            }
            if let Some(ku) = ca.key_usage
                && ku & KU_KEY_CERT_SIGN == 0
            {
                return Err(VerifyError::Invalid(
                    "x509: a CA certificate lacks the keyCertSign key usage".into(),
                ));
            }
            if let Some((_, Some(max))) = ca.basic_constraints {
                // Every certificate between the leaf and this CA counts, self-issued or not
                // (Go's isValid; stricter than RFC 5280).
                if i - 1 > max as usize {
                    return Err(VerifyError::Invalid(
                        "x509: too many intermediates for path length constraint".into(),
                    ));
                }
            }
            if let Some((server, any)) = ca.ext_key_usage
                && !server
                && !any
            {
                return Err(VerifyError::Invalid(
                    "x509: certificate specifies an incompatible key usage".into(),
                ));
            }
            if let Some(nc) = &ca.name_constraints {
                // Go checks every certificate below the constraint, including self-issued
                // ones (stricter than RFC 5280).
                for (j, sub) in path[..i].iter().enumerate() {
                    check_name_constraints(sub, nc, (j == 0).then_some(self.host), &mut budget)?;
                }
            }
        }
        let distrusted = path.iter().any(|c| {
            let hash =
                crate::encoding::hex_encode(crate::crypto::sha256(c.raw_subject_public_key_info()));
            self.distrusted.contains(&hash.as_str())
        });
        if distrusted {
            return Err(VerifyError::Invalid("x509: no valid chains built".into()));
        }
        Ok(())
    }
}

fn check_validity(c: &Certificate, now: i64) -> Result<(), VerifyError> {
    if now < c.not_before {
        return Err(VerifyError::Expired(format!(
            "x509: certificate has expired or is not yet valid: current time {} is before {}",
            crate::util::format_unix_seconds(now),
            crate::util::format_unix_seconds(c.not_before)
        )));
    }
    if now > c.not_after {
        return Err(VerifyError::Expired(format!(
            "x509: certificate has expired or is not yet valid: current time {} is after {}",
            crate::util::format_unix_seconds(now),
            crate::util::format_unix_seconds(c.not_after)
        )));
    }
    Ok(())
}

pub(super) fn check_leaf_usage(leaf: &Certificate) -> Result<(), VerifyError> {
    if leaf
        .key_usage
        .is_some_and(|ku| ku & x509::KU_DIGITAL_SIGNATURE == 0)
    {
        return Err(VerifyError::Invalid(
            "x509: server certificate lacks digitalSignature usage".into(),
        ));
    }
    if let Some((server, any)) = leaf.ext_key_usage
        && !server
        && !any
    {
        return Err(VerifyError::Invalid(
            "x509: certificate specifies an incompatible key usage".into(),
        ));
    }
    if matches!(leaf.public_key, x509::PublicKey::Unsupported(_)) {
        return Err(VerifyError::Invalid(
            "x509: unsupported leaf public key algorithm".into(),
        ));
    }
    Ok(())
}

fn check_name_constraints(
    cert: &Certificate,
    nc: &x509::NameConstraints,
    host: Option<&str>,
    budget: &mut usize,
) -> Result<(), VerifyError> {
    let violation = || {
        Err(VerifyError::Invalid(
            "x509: a certificate in the chain violates its issuer's name constraints".into(),
        ))
    };
    if nc.has_unsupported_forms {
        return Err(VerifyError::Invalid(
            "x509: unsupported name constraint form in chain".into(),
        ));
    }
    // A wildcard SAN can cover an excluded host even if the literal pattern
    // does not fall in that subtree. Check the requested identity as well.
    let dns_host = host.filter(|h| {
        h.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_err()
    });
    let dns_count = nc.excluded_dns.len() + nc.permitted_dns.len();
    let ip_count = nc.excluded_ip.len() + nc.permitted_ip.len();
    let work = (cert.dns_names.len() + 1)
        .saturating_mul(dns_count)
        .saturating_add(cert.ip_addresses.len().saturating_mul(ip_count));
    *budget = budget
        .checked_sub(work)
        .ok_or_else(|| VerifyError::Invalid("x509: too many name constraint comparisons".into()))?;
    for name in cert.dns_names.iter().map(String::as_str).chain(dns_host) {
        if nc
            .excluded_dns
            .iter()
            .any(|c| x509::dns_in_subtree(name, c))
        {
            return violation();
        }
        if !nc.permitted_dns.is_empty()
            && !nc
                .permitted_dns
                .iter()
                .any(|c| x509::dns_in_subtree(name, c))
        {
            return violation();
        }
    }
    for &ip in &cert.ip_addresses {
        if nc.excluded_ip.iter().any(|n| x509::ip_in_subtree(ip, n)) {
            return violation();
        }
        if !nc.permitted_ip.is_empty()
            && !nc.permitted_ip.iter().any(|n| x509::ip_in_subtree(ip, n))
        {
            return violation();
        }
    }
    Ok(())
}

/// Current Unix time in seconds.
pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    #[test]
    fn formats_time() {
        assert_eq!(crate::util::format_unix_seconds(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            crate::util::format_unix_seconds(1709208000),
            "2024-02-29T12:00:00Z"
        );
        assert_eq!(
            crate::util::format_unix_seconds(2524607999),
            "2049-12-31T23:59:59Z"
        );
    }
}
