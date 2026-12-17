//! Helpers for the crypto test-vector tests.

/// Decodes hex; "-" (the fixture files' marker for an empty field) and "" decode to empty.
pub fn h(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    crate::encoding::hex_decode(s).unwrap_or_else(|| panic!("bad hex in test vector: {s}"))
}

/// Iterates over the whitespace-separated fields of each non-comment line of a fixture file.
pub fn vectors(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split(' ').collect())
}
