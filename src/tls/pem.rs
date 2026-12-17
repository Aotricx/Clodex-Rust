//! PEM decoding (RFC 7468) for certificate bundles.

use crate::encoding;

/// One PEM block: its label (e.g. "CERTIFICATE") and decoded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemBlock {
    pub label: String,
    pub der: Vec<u8>,
}

/// Decodes every well-formed PEM block in `data`, skipping text between blocks (bundles often
/// carry comments) and any block whose base64 does not decode. Blocks with headers
/// (`Proc-Type:` etc.) are skipped, since they denote encrypted content.
pub fn parse_pem(data: &[u8]) -> Vec<PemBlock> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut b64 = String::new();
        let mut ok = false;
        let mut has_headers = false;
        for body in lines.by_ref() {
            let body = body.trim();
            if body == end {
                ok = true;
                break;
            }
            if body.contains(':') {
                has_headers = true;
            }
            b64.push_str(body);
        }
        if !ok || has_headers {
            continue;
        }
        if let Ok(der) = encoding::STD_ENCODING.decode(b64.as_bytes()) {
            out.push(PemBlock {
                label: label.to_string(),
                der,
            });
        }
    }
    out
}

/// Returns the DER of every CERTIFICATE block in `data`.
pub fn parse_certificates_pem(data: &[u8]) -> Vec<Vec<u8>> {
    parse_pem(data)
        .into_iter()
        .filter(|b| b.label == "CERTIFICATE" || b.label == "TRUSTED CERTIFICATE")
        .map(|b| b.der)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_blocks_with_comments() {
        let pem = "# comment\nsubject=foo\n-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n\
                   junk\n-----BEGIN PRIVATE KEY-----\nBAU=\n-----END PRIVATE KEY-----\n\
                   -----BEGIN CERTIFICATE-----\r\n/w==\r\n-----END CERTIFICATE-----\r\n";
        let blocks = parse_pem(pem.as_bytes());
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].der, vec![0, 1, 2, 3]);
        assert_eq!(blocks[1].label, "PRIVATE KEY");
        assert_eq!(
            parse_certificates_pem(pem.as_bytes()),
            vec![vec![0, 1, 2, 3], vec![0xff]]
        );
    }

    #[test]
    fn skips_bad_blocks() {
        let pem = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nAAEC\n";
        assert!(parse_pem(pem.as_bytes()).is_empty());
    }
}
