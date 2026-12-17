//! Port of Go package `internal/notices`: licenses and attributions bundled
//! with Clodex.

/// The byte-identical embedded copy of the canonical root
/// `THIRD_PARTY_NOTICES.md` file.
const THIRD_PARTY_NOTICES: &str = include_str!("notices/THIRD_PARTY_NOTICES.md");

/// Returns the complete third-party notices document.
pub fn text() -> &'static str {
    THIRD_PARTY_NOTICES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256;
    use crate::encoding::hex_encode;

    #[test]
    fn third_party_notices_canonical_and_complete() {
        let embedded = text();
        let canonical_path = concat!(env!("CARGO_MANIFEST_DIR"), "/THIRD_PARTY_NOTICES.md");
        let canonical = std::fs::read_to_string(canonical_path)
            .unwrap_or_else(|err| panic!("read canonical notices: {err}"));
        assert!(
            embedded == canonical,
            "embedded notices differ from canonical THIRD_PARTY_NOTICES.md"
        );

        let mut failures = Vec::new();
        let required = [
            "used by the Go package for `clodex licenses` output.",
            "raine/claude-code-proxy",
            "0b79fbc231a8c5a45f035c56e9f7ed89ab5d64c4",
            "Copyright © 2026 Raine Virta",
            "OpenAI Codex",
            "rust-v0.144.6",
            "5d1fbf26c43abc65a203928b2e31561cb039e06d",
            "Copyright 2025 OpenAI",
            "9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915",
            "github.com/tiktoken-go/tokenizer",
            "v0.8.1",
            "ca39f5c7bff9edfc9d70012c5dfdf23b44f7971e",
            "github.com/dlclark/regexp2/v2",
            "v2.5.1",
            "0ec61737c1e8483bb16083a916fa9a3bd21f91bb",
            "golang.org/x/image",
            "v0.46.0",
            "b06f1de3f4900ff828b8f114c37eb9ea10dfed90",
        ];
        for marker in required {
            if !embedded.contains(marker) {
                failures.push(format!("notices missing {marker:?}"));
            }
        }

        for (marker, want) in [
            ("Permission is hereby granted, free of charge", 3),
            ("THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY", 3),
        ] {
            let got = embedded.matches(marker).count();
            if got != want {
                failures.push(format!(
                    "license marker {marker:?} count = {got}, want {want}"
                ));
            }
        }
        for marker in [
            "Apache License",
            "Version 2.0, January 2004",
            "1.  Definitions.",
            "2.  Grant of Copyright License.",
            "3.  Grant of Patent License.",
            "4.  Redistribution.",
            "5.  Submission of Contributions.",
            "6.  Trademarks.",
            "7.  Disclaimer of Warranty.",
            "8.  Limitation of Liability.",
            "9.  Accepting Warranty or Additional Liability.",
            "END OF TERMS AND CONDITIONS",
            "APPENDIX: How to apply the Apache License to your work.",
        ] {
            if !embedded.contains(marker) {
                failures.push(format!("Apache-2.0 text missing marker {marker:?}"));
            }
        }
        for (heading, want) in [
            (
                "### raine/claude-code-proxy license text",
                "dfc0be306ac621b63914bf0f4854538a2e0a8d09ad24f20e7edd9a80ece241b2",
            ),
            (
                "### OpenAI Codex license text",
                "d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc",
            ),
            (
                "### tiktoken-go license text",
                "84b1679fd28b98c8e02f2f1a1cab41ac230b0e9841695462ad6369663d32473a",
            ),
            (
                "### regexp2 license text",
                "9be5d04bb4d706914d5bf943710da4afeb42048f7c529902fb57c82762a991a9",
            ),
            (
                "### golang.org/x/image license text",
                "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad",
            ),
        ] {
            let license = fenced_license(embedded, heading);
            let got = hex_encode(sha256(license.as_bytes()));
            if got != want {
                failures.push(format!("{heading} SHA-256 = {got}, want {want}"));
            }
        }

        for forbidden in [
            "Bearer ",
            "access_token",
            "refresh_token",
            "id_token",
            "sk-",
            "ghp_",
            "github_pat_",
        ] {
            if embedded.contains(forbidden) {
                failures.push(format!("notices contain secret-like marker {forbidden:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    fn fenced_license<'a>(document: &'a str, heading: &str) -> &'a str {
        let (_, section) = document
            .split_once(heading)
            .unwrap_or_else(|| panic!("notices missing license heading {heading:?}"));
        let (_, block) = section
            .split_once("```text\n")
            .unwrap_or_else(|| panic!("{heading} missing text fence"));
        let (license, _) = block
            .split_once("```")
            .unwrap_or_else(|| panic!("{heading} has unterminated text fence"));
        license
    }
}
